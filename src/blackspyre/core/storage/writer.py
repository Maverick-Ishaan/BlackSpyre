"""Dedicated batched single-writer actor for SQLite WAL safety."""

import contextlib
import logging
import queue
import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass
from typing import Any

from blackspyre.core.storage.sqlite_db import SqliteDatabase

_logger = logging.getLogger("blackspyre.core.storage.writer")


@dataclass(frozen=True)
class _WriteTask:
    operation: Callable[[sqlite3.Connection], Any]
    future: Future[Any]


class SqliteSingleWriter:
    """Serializes all SQLite mutations onto a single dedicated background thread.

    Eliminates write-lock contention under event bursts and guarantees ACK-after-commit
    semantics via Future completion.
    """

    def __init__(
        self,
        db: SqliteDatabase,
        *,
        batch_size: int = 256,
        queue_capacity: int = 10000,
    ) -> None:
        self._db = db
        self._batch_size = max(1, batch_size)
        self._queue: queue.Queue[_WriteTask | None] = queue.Queue(maxsize=max(16, queue_capacity))
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._started = False

    @property
    def queue_depth(self) -> int:
        return self._queue.qsize()

    def start(self) -> None:
        if self._started:
            return
        self._db.initialize()
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="bs-sqlite-writer", daemon=True)
        self._thread.start()
        self._started = True

    def stop(self, *, timeout_seconds: float = 10.0) -> None:
        if not self._started:
            return
        self._stop_event.set()
        self._queue.put(None)
        if self._thread is not None:
            self._thread.join(timeout=timeout_seconds)
        self._started = False

    def submit(
        self,
        operation: Callable[[sqlite3.Connection], Any],
        *,
        block: bool = False,
        timeout: float | None = 1.0,
    ) -> Future[Any]:
        """Enqueue a write operation. Raises queue.Full when bounded capacity is hit."""
        if not self._started:
            raise RuntimeError("SqliteSingleWriter is not started.")
        future: Future[Any] = Future()
        self._queue.put(
            _WriteTask(operation=operation, future=future), block=block, timeout=timeout
        )
        return future

    def execute_sync(
        self,
        operation: Callable[[sqlite3.Connection], Any],
        *,
        timeout: float = 10.0,
    ) -> Any:
        """Enqueue and wait for durable SQLite commit confirmation."""
        return self.submit(operation, block=True, timeout=timeout).result(timeout=timeout)

    def _run_loop(self) -> None:
        conn = self._db.open_writer_connection()
        try:
            while True:
                first = self._queue.get()
                if first is None:
                    break
                batch: list[_WriteTask] = [first]
                should_stop = False
                while len(batch) < self._batch_size:
                    try:
                        nxt = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if nxt is None:
                        should_stop = True
                        break
                    batch.append(nxt)
                self._commit_batch(conn, batch)
                if should_stop:
                    break
        finally:
            conn.close()

    def _commit_batch(self, conn: sqlite3.Connection, batch: list[_WriteTask]) -> None:
        results: list[tuple[_WriteTask, Any, BaseException | None]] = []
        try:
            conn.execute("BEGIN IMMEDIATE;")
            for task in batch:
                try:
                    value = task.operation(conn)
                    results.append((task, value, None))
                except BaseException as exc:
                    results.append((task, None, exc))
            conn.execute("COMMIT;")
        except BaseException as tx_exc:
            _logger.exception("SQLite batch transaction failed; rolling back.")
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            for task in batch:
                if not task.future.done():
                    task.future.set_exception(tx_exc)
            return

        for task, value, err in results:
            if task.future.done():
                continue
            if err is not None:
                task.future.set_exception(err)
            else:
                task.future.set_result(value)
