"""Scoped Windows file-system watcher using native ReadDirectoryChangesW.

Never reads file contents, never hashes arbitrary files, and refuses bare drive roots.
"""

import json
import logging
import queue
import sys
import threading
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_logger = logging.getLogger("blackspyre.sensor.adapters.filesystem")

_WIN_ACTION_MAP: dict[int, str] = {
    1: "created",
    2: "deleted",
    3: "modified",
    4: "renamed_from",
    5: "renamed_to",
}


def is_safe_watch_directory(raw_path: str) -> tuple[bool, str]:
    """Reject bare drive roots and nonexistent paths to prevent full-disk monitoring."""
    target = Path(raw_path).resolve()
    if not target.exists():
        return False, f"Watched directory does not exist: {target}"
    if not target.is_dir():
        return False, f"Watched path is not a directory: {target}"
    if target == target.parent:
        return False, f"Refusing to watch bare drive/filesystem root: {target}"
    return True, f"Valid scoped watch directory: {target}"


def validate_user_watch_directory(raw_path: str) -> tuple[bool, str]:
    """Strict validation for user-added filesystem watch directories.

    Rejects bare drive roots, missing paths, symlinks/reparse points, and OS
    system directories to prevent accidental whole-drive or sensitive surveillance.
    """
    raw_obj = Path(raw_path)
    if raw_obj.is_symlink():
        return False, f"Refusing to watch symlink or reparse point: {raw_obj}"
    if sys.platform == "win32" and raw_obj.exists():
        try:
            st = raw_obj.lstat()
            file_attrs = getattr(st, "st_file_attributes", 0)
            if file_attrs & 0x0400:  # FILE_ATTRIBUTE_REPARSE_POINT
                return False, f"Refusing to watch Windows reparse point / junction: {raw_obj}"
        except OSError as exc:
            return False, f"Cannot inspect directory attributes for {raw_obj}: {exc}"

    ok, msg = is_safe_watch_directory(raw_path)
    if not ok:
        return False, msg
    target = raw_obj.resolve()
    norm = str(target).lower().rstrip("\\/")
    blocked_prefixes = (
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
        "c:\\system volume information",
        "c:\\$recycle.bin",
        "/etc",
        "/bin",
        "/sbin",
        "/usr",
        "/var",
        "/proc",
        "/sys",
        "/dev",
    )
    for prefix in blocked_prefixes:
        if norm == prefix or norm.startswith(prefix + "\\") or norm.startswith(prefix + "/"):
            return False, f"Refusing to watch protected system directory: {target}"
    # Also reject top-level user drive root like C:\Users directly.
    if norm == "c:\\users":
        return False, (
            f"Refusing to watch entire '{target}' root; choose a specific scoped subdirectory."
        )
    return True, f"Validated scoped watch directory: {target}"


class FileSystemWatcherCollector:
    """Monitors explicitly configured directories using Windows ReadDirectoryChangesW."""

    def __init__(
        self,
        directories: list[str],
        *,
        max_queue_size: int = 4096,
    ) -> None:
        self._directories = list(directories)
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max(64, max_queue_size))
        self._threads: list[threading.Thread] = []
        self._stop_event = threading.Event()
        self._state = "STOPPED"
        self._last_error = ""
        self._collected = 0
        self._dropped = 0

    @property
    def adapter_name(self) -> str:
        return "filesystem"

    def start(self) -> None:
        if not self._directories:
            self._state = "STOPPED"
            self._last_error = "No watch directories configured."
            return
        if sys.platform != "win32":
            self._state = "DEGRADED"
            self._last_error = "ReadDirectoryChangesW is only available on Windows."
            return

        self._stop_event.clear()
        started_any = False
        errors: list[str] = []
        for raw_dir in self._directories:
            ok, msg = is_safe_watch_directory(raw_dir)
            if not ok:
                errors.append(msg)
                continue
            resolved = Path(raw_dir).resolve()
            t = threading.Thread(
                target=self._watch_loop,
                args=(resolved,),
                name=f"bs-fs-watch-{resolved.name[:16]}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)
            started_any = True

        if started_any and not errors:
            self._state = "HEALTHY"
            self._last_error = ""
        elif started_any:
            self._state = "DEGRADED"
            self._last_error = "; ".join(errors)[:256]
        else:
            self._state = "FAILED"
            self._last_error = "; ".join(errors)[:256]

    def stop(self) -> None:
        self._stop_event.set()
        self._state = "STOPPED"

    def _watch_loop(self, directory: Path) -> None:
        import win32con
        import win32file

        flags = (
            win32con.FILE_NOTIFY_CHANGE_FILE_NAME
            | win32con.FILE_NOTIFY_CHANGE_DIR_NAME
            | win32con.FILE_NOTIFY_CHANGE_LAST_WRITE
            | 0x00000040  # FILE_NOTIFY_CHANGE_CREATION
        )
        handle = None
        try:
            handle = win32file.CreateFile(
                str(directory),
                0x0001,  # FILE_LIST_DIRECTORY
                win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE,
                None,
                win32con.OPEN_EXISTING,
                win32con.FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
            while not self._stop_event.is_set():
                results = win32file.ReadDirectoryChangesW(handle, 65536, True, flags, None, None)
                ts = datetime.now(UTC).isoformat()
                for action_code, rel_path in results:
                    action = _WIN_ACTION_MAP.get(int(action_code), "unknown")
                    full_path = str(directory / rel_path)
                    payload_bytes = json.dumps(
                        {"action": action, "path": full_path, "timestamp_utc": ts},
                        sort_keys=True,
                    ).encode("utf-8")
                    record = {
                        "collector_type": "filesystem",
                        "channel": str(directory),
                        "provider": "Windows-ReadDirectoryChangesW",
                        "source_record_id": str(uuid.uuid4()),
                        "sensor_timestamp_utc": ts,
                        "content_type": "application/json",
                        "payload": payload_bytes,
                        "priority": "NORMAL",
                    }
                    try:
                        self._queue.put_nowait(record)
                        self._collected += 1
                    except queue.Full:
                        self._dropped += 1
        except Exception as exc:
            if not self._stop_event.is_set():
                self._state = "DEGRADED"
                self._last_error = str(exc)[:256]
                _logger.warning(
                    "Filesystem watcher encountered an error.",
                    extra={"directory": str(directory), "error": str(exc)},
                )
        finally:
            if handle is not None:
                import win32api

                win32api.CloseHandle(handle)

    def read_records(self) -> Iterator[dict[str, Any]]:
        while True:
            try:
                yield self._queue.get_nowait()
            except queue.Empty:
                return

    def health(self) -> dict[str, Any]:
        return {
            "adapter_name": self.adapter_name,
            "state": self._state,
            "last_error": self._last_error,
            "events_collected": self._collected,
            "events_dropped": self._dropped,
        }
