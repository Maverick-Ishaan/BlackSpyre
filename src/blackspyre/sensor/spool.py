"""Crash-safe, bounded, ACK-gated durable sensor disk spool (no pickle, no sqlite3).

Uses validated JSON-lines segments plus an atomically replaced manifest file so
events survive sensor restarts and are removed only after explicit Core ACK.
"""

import base64
import json
import os
import threading
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from blackspyre.domain.origins import OriginMode

SpoolPriority = Literal["LOW", "NORMAL", "HIGH", "CRITICAL"]
_PRIORITY_RANK: dict[SpoolPriority, int] = {
    "LOW": 1,
    "NORMAL": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class SpoolRecord(BaseModel):
    """Strict validated wire-ready record persisted in the sensor spool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    sequence_number: int = Field(ge=1)
    sensor_timestamp_utc: str = Field(min_length=1)
    endpoint_id: str = Field(min_length=1, max_length=128)
    sensor_id: str = Field(min_length=1, max_length=128)
    sensor_version: str = Field(min_length=1, max_length=32)
    session_id: str = Field(min_length=1, max_length=128)
    origin_mode: OriginMode
    priority: SpoolPriority = "NORMAL"
    schema_version: str = "1.0.0"
    collector_type: str = Field(min_length=1, max_length=64)
    channel: str = Field(min_length=1, max_length=256)
    provider: str = Field(min_length=1, max_length=256)
    source_record_id: str = Field(min_length=1, max_length=128)
    content_type: str = "application/xml"
    payload_b64: str
    payload_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")

    def payload_bytes(self) -> bytes:
        return base64.b64decode(self.payload_b64.encode("ascii"))

    def serialized_bytes(self) -> bytes:
        return (self.model_dump_json() + "\n").encode("utf-8")


class SpoolManifest(BaseModel):
    """Atomically persisted spool sequence & drop/replay accounting."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0.0"
    session_id: str
    next_sequence_number: int = 1
    dropped_event_count: int = 0
    replayed_event_count: int = 0
    acked_event_count: int = 0


class DurableSpool:
    """Thread-safe bounded disk spool with ACK-gated deletion and overflow accounting."""

    def __init__(
        self,
        spool_dir: Path,
        *,
        session_id: str,
        max_bytes: int = 134_217_728,
        max_events: int = 250_000,
        overflow_policy: Literal[
            "drop_oldest_low_priority", "drop_newest_low_priority"
        ] = "drop_oldest_low_priority",
    ) -> None:
        self._dir = spool_dir.resolve()
        self._dir.mkdir(parents=True, exist_ok=True)
        self._queue_file = self._dir / "spool.jsonl"
        self._manifest_file = self._dir / "manifest.json"
        self._max_bytes = max(1024, max_bytes)
        self._max_events = max(1, max_events)
        self._overflow_policy = overflow_policy
        self._lock = threading.RLock()

        self._records: list[SpoolRecord] = []
        self._bytes_used = 0
        self._manifest = SpoolManifest(session_id=session_id)
        self._load(session_id=session_id)

    def _load(self, *, session_id: str) -> None:
        with self._lock:
            if self._manifest_file.is_file():
                raw = json.loads(self._manifest_file.read_text(encoding="utf-8"))
                self._manifest = SpoolManifest.model_validate(raw)
                if self._manifest.session_id != session_id:
                    # Preserve prior monotonic counter while advancing session ID cleanly.
                    self._manifest.session_id = session_id
            if self._queue_file.is_file():
                max_seq = 0
                loaded: list[SpoolRecord] = []
                total_bytes = 0
                for line in self._queue_file.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        rec = SpoolRecord.model_validate_json(line)
                    except ValueError:
                        # Tolerate truncated final line after abrupt crash without losing prior rows
                        self._manifest.dropped_event_count += 1
                        continue
                    loaded.append(rec)
                    total_bytes += len(rec.serialized_bytes())
                    if rec.sequence_number > max_seq:
                        max_seq = rec.sequence_number
                self._records = loaded
                self._bytes_used = total_bytes
                if max_seq >= self._manifest.next_sequence_number:
                    self._manifest.next_sequence_number = max_seq + 1
            self._persist_manifest()

    def _persist_manifest(self) -> None:
        tmp = self._manifest_file.with_suffix(".json.tmp")
        data = self._manifest.model_dump_json(indent=2).encode("utf-8")
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(self._manifest_file)

    def _rewrite_queue_atomic(self) -> None:
        tmp = self._queue_file.with_suffix(".jsonl.tmp")
        total = 0
        with tmp.open("wb") as fh:
            for rec in self._records:
                chunk = rec.serialized_bytes()
                fh.write(chunk)
                total += len(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(self._queue_file)
        self._bytes_used = total

    def next_sequence(self) -> int:
        with self._lock:
            seq = self._manifest.next_sequence_number
            self._manifest.next_sequence_number += 1
            self._persist_manifest()
            return seq

    def enqueue(self, record: SpoolRecord) -> bool:
        """Durably persist a record. Returns False if dropped due to overflow policy."""
        chunk = record.serialized_bytes()
        chunk_len = len(chunk)

        with self._lock:
            rewritten = False
            while (
                len(self._records) >= self._max_events
                or self._bytes_used + chunk_len > self._max_bytes
            ):
                if not self._records:
                    # Single record exceeds max_bytes limit; never silently discard.
                    self._manifest.dropped_event_count += 1
                    self._persist_manifest()
                    return False

                if self._overflow_policy == "drop_newest_low_priority":
                    if _PRIORITY_RANK[record.priority] <= _PRIORITY_RANK["NORMAL"]:
                        self._manifest.dropped_event_count += 1
                        self._persist_manifest()
                        return False
                    drop_idx = self._find_oldest_evictable_index()
                else:
                    drop_idx = self._find_oldest_evictable_index()

                if drop_idx is None:
                    # Only HIGH/CRITICAL records remain; avoid evicting protected health/canary rows
                    if _PRIORITY_RANK[record.priority] <= _PRIORITY_RANK["NORMAL"]:
                        self._manifest.dropped_event_count += 1
                        self._persist_manifest()
                        return False
                    drop_idx = 0

                removed = self._records.pop(drop_idx)
                self._bytes_used -= len(removed.serialized_bytes())
                self._manifest.dropped_event_count += 1
                rewritten = True

            self._records.append(record)
            if record.sequence_number >= self._manifest.next_sequence_number:
                self._manifest.next_sequence_number = record.sequence_number + 1

            if rewritten:
                self._rewrite_queue_atomic()
            else:
                with self._queue_file.open("ab") as fh:
                    fh.write(chunk)
                    fh.flush()
                    os.fsync(fh.fileno())
                self._bytes_used += chunk_len
            self._persist_manifest()
            return True

    def _find_oldest_evictable_index(self) -> int | None:
        for priority_target in ("LOW", "NORMAL"):
            for idx, rec in enumerate(self._records):
                if rec.priority == priority_target:
                    return idx
        return None

    def pending(self, *, limit: int = 100) -> list[SpoolRecord]:
        """Return unacknowledged records in ascending sequence_number order."""
        with self._lock:
            ordered = sorted(self._records, key=lambda r: r.sequence_number)
            return ordered[: max(1, limit)]

    def acknowledge(self, event_ids: set[str]) -> int:
        """Remove explicitly acknowledged records from the spool durably."""
        if not event_ids:
            return 0
        with self._lock:
            before = len(self._records)
            self._records = [r for r in self._records if r.event_id not in event_ids]
            removed_count = before - len(self._records)
            if removed_count > 0:
                self._manifest.acked_event_count += removed_count
                self._rewrite_queue_atomic()
                self._persist_manifest()
            return removed_count

    def record_replayed(self, count: int) -> None:
        if count <= 0:
            return
        with self._lock:
            self._manifest.replayed_event_count += count
            self._persist_manifest()

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "depth": len(self._records),
                "bytes_used": self._bytes_used,
                "bytes_limit": self._max_bytes,
                "max_events": self._max_events,
                "dropped_event_count": self._manifest.dropped_event_count,
                "replayed_event_count": self._manifest.replayed_event_count,
                "acked_event_count": self._manifest.acked_event_count,
                "next_sequence_number": self._manifest.next_sequence_number,
            }
