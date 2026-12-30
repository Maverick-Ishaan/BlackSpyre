"""Deterministic LAB/REPLAY fixture driver using the real ingestion/normalization path.

Every replayed record is strictly stamped ORIGIN_MODE_LAB_REPLAY so it can never be
mistaken for LIVE endpoint telemetry.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from blackspyre import __version__
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.domain.deception import (
    DeceptionAsset,
    DeceptionAssetType,
    DeceptionHealthState,
    DeceptionLifecycleState,
    compute_marker_sha256,
    make_deception_asset_id,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink


def ensure_lab_deception_assets(
    repo: SqliteDeceptionRepository,
    *,
    endpoint_id: str = "lab-replay-endpoint",
) -> list[DeceptionAsset]:
    """Seed synthetic LAB_REPLAY-only canary inventory rows (no host filesystem writes)."""
    ts = datetime.now(UTC)
    out: list[DeceptionAsset] = []
    for rel, disp in (
        ("lab_finance_canary.txt", "LAB Finance Canary"),
        ("lab_backup_canary.txt", "LAB Backup Canary"),
    ):
        aid = make_deception_asset_id(
            endpoint_id, rel, generation=1, origin_mode=OriginMode.LAB_REPLAY
        )
        msha = compute_marker_sha256(f"LAB_MARKER:{aid}")
        asset = DeceptionAsset(
            deception_asset_id=aid,
            asset_type=DeceptionAssetType.CANARY_FILE,
            endpoint_id=endpoint_id,
            display_name=disp,
            relative_name=rel,
            managed_path=f"C:\\BlackSpyreLab\\deception\\{rel}",
            root_path="C:\\BlackSpyreLab\\deception",
            lifecycle_state=DeceptionLifecycleState.ACTIVE,
            health_state=DeceptionHealthState.HEALTHY,
            health_detail="LAB_REPLAY synthetic inventory record",
            config_version="deception-v1.0.0",
            config_hash=compute_marker_sha256("lab-config"),
            marker_sha256=msha,
            created_at_utc=ts,
            updated_at_utc=ts,
            last_verified_utc=ts,
            provenance=ProvenanceLink(
                collector_type="deception_manager",
                channel="lab-replay",
                provider="BlackSpyre.DeceptionManager",
                source_record_id=aid,
                raw_payload_sha256=msha,
            ),
            origin_mode=OriginMode.LAB_REPLAY,
        )
        repo.upsert_asset(asset)
        out.append(asset)
    return out


@dataclass(frozen=True)
class ReplaySummary:
    total: int
    accepted: int
    duplicates: int
    rejected: int


def replay_fixture_file(
    fixture_path: Path,
    ingestion: TelemetryIngestionService,
    *,
    endpoint_id: str = "lab-replay-endpoint",
    sensor_id: str = "lab-replay-sensor",
    session_id: str = "lab-replay-session",
) -> ReplaySummary:
    """Replay a deterministic fixture (JSONL manifest or raw XML file) as LAB_REPLAY."""
    if not fixture_path.is_file():
        raise FileNotFoundError(f"Replay fixture not found: {fixture_path}")

    accepted = 0
    duplicates = 0
    rejected = 0
    total = 0

    suffix = fixture_path.suffix.lower()
    if suffix == ".xml":
        raw_bytes = fixture_path.read_bytes()
        collector_type = "sysmon" if "sysmon" in fixture_path.name.lower() else "winevent"
        env = _build_replay_envelope(
            raw_bytes=raw_bytes,
            collector_type=collector_type,
            channel="lab-replay",
            provider="lab-fixture",
            source_record_id=fixture_path.stem,
            endpoint_id=endpoint_id,
            sensor_id=sensor_id,
            session_id=session_id,
            sequence_number=1,
            content_type="application/xml",
        )
        total = 1
        ack = ingestion.ingest_envelope(env, is_replay=True)
        if ack.status == envelope_pb2.ACK_STATUS_ACCEPTED:
            accepted += 1
        elif ack.status == envelope_pb2.ACK_STATUS_DUPLICATE:
            duplicates += 1
        else:
            rejected += 1
        return ReplaySummary(
            total=total, accepted=accepted, duplicates=duplicates, rejected=rejected
        )

    # JSONL fixture manifest lines contain collector_type, channel, provider, record_id, payload.
    for idx, line in enumerate(fixture_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        item = json.loads(line)
        payload_str = str(item.get("payload", ""))
        raw_bytes = payload_str.encode("utf-8")
        env = _build_replay_envelope(
            raw_bytes=raw_bytes,
            collector_type=str(item.get("collector_type", "sysmon")),
            channel=str(item.get("channel", "lab-replay")),
            provider=str(item.get("provider", "lab-fixture")),
            source_record_id=str(item.get("source_record_id", f"rec-{idx}")),
            endpoint_id=endpoint_id,
            sensor_id=sensor_id,
            session_id=session_id,
            sequence_number=int(item.get("sequence_number", idx)),
            sensor_timestamp_utc=str(
                item.get("sensor_timestamp_utc") or datetime.now(UTC).isoformat()
            ),
            content_type=str(item.get("content_type", "application/xml")),
        )
        total += 1
        ack = ingestion.ingest_envelope(env, is_replay=True)
        if ack.status == envelope_pb2.ACK_STATUS_ACCEPTED:
            accepted += 1
        elif ack.status == envelope_pb2.ACK_STATUS_DUPLICATE:
            duplicates += 1
        else:
            rejected += 1

    return ReplaySummary(total=total, accepted=accepted, duplicates=duplicates, rejected=rejected)


def _build_replay_envelope(
    *,
    raw_bytes: bytes,
    collector_type: str,
    channel: str,
    provider: str,
    source_record_id: str,
    endpoint_id: str,
    sensor_id: str,
    session_id: str,
    sequence_number: int,
    content_type: str,
    sensor_timestamp_utc: str | None = None,
) -> envelope_pb2.TelemetryEnvelope:
    digest = hashlib.sha256(raw_bytes).hexdigest()
    evt_key = (
        f"LAB_REPLAY\x00{endpoint_id}\x00{collector_type}\x00"
        f"{channel}\x00{source_record_id}\x00{digest}"
    )
    event_id = f"lab-{hashlib.sha256(evt_key.encode('utf-8')).hexdigest()[:32]}"
    return envelope_pb2.TelemetryEnvelope(
        event_id=event_id,
        sequence_number=sequence_number,
        sensor_timestamp_utc=sensor_timestamp_utc or datetime.now(UTC).isoformat(),
        endpoint_id=endpoint_id,
        sensor_id=sensor_id,
        sensor_version=__version__,
        session_id=session_id,
        origin_mode=envelope_pb2.ORIGIN_MODE_LAB_REPLAY,
        priority=envelope_pb2.PRIORITY_NORMAL,
        schema_version="1.0.0",
        source=envelope_pb2.SourceMetadata(
            collector_type=collector_type,
            channel=channel,
            provider=provider,
            source_record_id=source_record_id,
            schema_version="1.0.0",
        ),
        raw=envelope_pb2.RawPayload(
            content_type=content_type,
            payload=raw_bytes,
            payload_sha256=digest,
        ),
    )
