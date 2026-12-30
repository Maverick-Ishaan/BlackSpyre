"""Monotonic cursor SSE hub with Last-Event-ID replay, resync_required & bounded queues."""

import asyncio
import contextlib
import json
import threading
from collections.abc import AsyncIterator
from typing import Any

from blackspyre.core.storage.cursor_repo import SqliteCursorStreamRepository


class SseEventHub:
    """Fan-out hub backed by bounded SQLite cursor log (never drops silently)."""

    def __init__(
        self,
        cursor_repo: SqliteCursorStreamRepository,
        *,
        client_queue_size: int = 128,
        heartbeat_seconds: float = 10.0,
    ) -> None:
        self._repo = cursor_repo
        self._queue_size = max(8, client_queue_size)
        self._heartbeat_seconds = max(1.0, heartbeat_seconds)
        self._lock = threading.Lock()
        self._subscribers: list[
            tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]
        ] = []

    def publish(self, event_type: str, origin_mode: str, payload: dict[str, Any]) -> int:
        """Persist monotonic SSE cursor and fan out non-blockingly to connected clients."""
        cursor_id = self._repo.append_event(
            {"event_type": event_type, "origin_mode": origin_mode, "payload": payload}
        )
        envelope = {
            "cursor_id": cursor_id,
            "event_type": event_type,
            "origin_mode": origin_mode,
            "payload": payload,
        }
        with self._lock:
            subs = list(self._subscribers)
        for loop, q in subs:
            loop.call_soon_threadsafe(self._enqueue_nonblocking, q, envelope)
        return cursor_id

    @staticmethod
    def _enqueue_nonblocking(q: asyncio.Queue[dict[str, Any]], item: dict[str, Any]) -> None:
        try:
            q.put_nowait(item)
        except asyncio.QueueFull:
            # Slow client: signal explicit resync rather than silently skipping or blocking Core.
            with contextlib.suppress(asyncio.QueueEmpty):
                _ = q.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(
                    {
                        "cursor_id": item["cursor_id"],
                        "event_type": "resync_required",
                        "origin_mode": item["origin_mode"],
                        "payload": {"reason": "Client queue overflow; resync snapshot required."},
                    }
                )

    @staticmethod
    def _format_sse(*, event_type: str, data: dict[str, Any], event_id: int | None = None) -> str:
        lines: list[str] = []
        if event_id is not None:
            lines.append(f"id: {event_id}")
        lines.append(f"event: {event_type}")
        lines.append(f"data: {json.dumps(data, sort_keys=True)}")
        return "\n".join(lines) + "\n\n"

    async def subscribe(
        self,
        *,
        last_event_id: int | None = None,
        max_events: int | None = None,
    ) -> AsyncIterator[str]:
        """Yield SSE frames with Last-Event-ID replay or explicit resync_required."""
        sent = 0
        latest_sent = 0

        if last_event_id is not None:
            oldest = self._repo.oldest_available_cursor()
            if oldest is not None and last_event_id < (oldest - 1):
                yield self._format_sse(
                    event_type="resync_required",
                    data={
                        "reason": "Requested Last-Event-ID is older than retained cursor window.",
                        "oldest_available_cursor": oldest,
                        "latest_cursor": self._repo.latest_cursor(),
                    },
                    event_id=self._repo.latest_cursor(),
                )
                sent += 1
                if max_events is not None and sent >= max_events:
                    return
                latest_sent = self._repo.latest_cursor()
            else:
                missed = self._repo.read_after(last_event_id, limit=200)
                for row in missed:
                    cid = int(row["cursor_id"])
                    yield self._format_sse(
                        event_type=str(row["event_type"]),
                        data={
                            "cursor_id": cid,
                            "origin_mode": str(row["origin_mode"]),
                            "payload": row["payload"],
                        },
                        event_id=cid,
                    )
                    latest_sent = cid
                    sent += 1
                    if max_events is not None and sent >= max_events:
                        return
        else:
            latest_sent = self._repo.latest_cursor()
            yield self._format_sse(
                event_type="connected",
                data={"latest_cursor": latest_sent, "status": "CONNECTED"},
                event_id=latest_sent,
            )
            sent += 1
            if max_events is not None and sent >= max_events:
                return

        loop = asyncio.get_running_loop()
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._queue_size)
        with self._lock:
            self._subscribers.append((loop, q))
        try:
            while True:
                try:
                    item = await asyncio.wait_for(q.get(), timeout=self._heartbeat_seconds)
                except TimeoutError:
                    yield self._format_sse(
                        event_type="heartbeat",
                        data={"latest_cursor": latest_sent},
                    )
                    sent += 1
                    if max_events is not None and sent >= max_events:
                        return
                    continue

                cid = int(item["cursor_id"])
                if item["event_type"] != "resync_required" and cid <= latest_sent:
                    continue
                latest_sent = max(latest_sent, cid)
                yield self._format_sse(
                    event_type=str(item["event_type"]),
                    data={
                        "cursor_id": cid,
                        "origin_mode": str(item["origin_mode"]),
                        "payload": item["payload"],
                    },
                    event_id=cid,
                )
                sent += 1
                if max_events is not None and sent >= max_events:
                    return
        finally:
            with self._lock:
                if (loop, q) in self._subscribers:
                    self._subscribers.remove((loop, q))
