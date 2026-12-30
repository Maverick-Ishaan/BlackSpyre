"""Read-only Windows privilege and filesystem boundary helpers."""

import os
import sys
from pathlib import Path

if sys.platform == "win32":
    import ctypes


def is_process_elevated() -> bool:
    """Return True if the current process holds Administrator/elevated privileges.

    Read-only check: never modifies tokens or attempts privilege elevation.
    """
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            return False
    else:
        geteuid = getattr(os, "geteuid", None)
        if callable(geteuid):
            return bool(geteuid() == 0)
        return False


def check_path_writable_readonly(path: Path) -> tuple[bool, str]:
    """Inspect whether a directory (or its nearest existing parent) is usable without mutating."""
    probe = path.resolve()
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if not probe.exists():
        return False, f"No existing parent directory found for {path}."
    if not probe.is_dir():
        return False, f"Path ancestor {probe} is not a directory."
    return True, f"Ancestor directory exists and is accessible: {probe}"
