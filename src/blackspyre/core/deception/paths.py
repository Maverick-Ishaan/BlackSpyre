"""Fail-closed managed-root, traversal, reparse-point, and extension safety checks (M5)."""

import os
import re
import stat
from pathlib import Path, PureWindowsPath

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

_RESERVED_DEVICE_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

# Prevent provisioning executable scripts, binaries, or macro-enabled office documents.
_FORBIDDEN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".drv",
        ".msi",
        ".msp",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".hta",
        ".scr",
        ".com",
        ".pif",
        ".docm",
        ".xlsm",
        ".pptm",
        ".lnk",
    }
)

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")

_FORBIDDEN_SYSTEM_PREFIXES_WIN: tuple[str, ...] = (
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata\microsoft",
    r"c:\system volume information",
    r"c:\recovery",
)


class DeceptionPathError(ValueError):
    """Raised when a deception root or asset path violates safety constraints."""


def is_reparse_or_symlink(path: Path) -> bool:
    """Detect symlinks and Windows junctions/reparse points safely."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
            return True
        if stat.S_ISLNK(st.st_mode):
            return True
    except OSError:
        return False
    return False


def validate_deception_root(raw_root: str | Path) -> Path:
    """Validate that a configured deception root is safe, scoped, and non-system."""
    text = str(raw_root).strip()
    if not text or "\x00" in text:
        raise DeceptionPathError("Deception root must be a non-empty valid path.")
    candidate = Path(text)
    if any(part == ".." for part in candidate.parts):
        raise DeceptionPathError("Deception root must not contain '..' traversal segments.")

    # Reject reparse/symlink on candidate before resolve() to catch symlinked roots.
    if candidate.exists() and is_reparse_or_symlink(candidate):
        raise DeceptionPathError(f"Deception root must not be a symlink/reparse point: {text}")

    resolved = candidate.resolve()
    if resolved == resolved.parent:
        raise DeceptionPathError(f"Bare drive/filesystem root is forbidden: {resolved}")

    norm_lower = str(resolved).replace("/", "\\").rstrip("\\").lower()
    for sys_prefix in _FORBIDDEN_SYSTEM_PREFIXES_WIN:
        if norm_lower == sys_prefix or norm_lower.startswith(sys_prefix + "\\"):
            raise DeceptionPathError(f"System directory is forbidden as deception root: {resolved}")

    # Reject bare user profile root (e.g. C:\Users or C:\Users\<name>).
    parts = [p.lower() for p in resolved.parts if p not in {"\\", "/"}]
    if len(parts) >= 2 and parts[1] == "users" and len(parts) <= 3:
        raise DeceptionPathError(f"Top-level Users directory is forbidden: {resolved}")

    return resolved


def validate_relative_asset_name(relative_name: str) -> str:
    """Validate a safe relative canary filename or single-level relative path."""
    cleaned = relative_name.strip().replace("\\", "/")
    if not cleaned or "\x00" in cleaned:
        raise DeceptionPathError("Relative canary name must be non-empty.")
    if cleaned.startswith("/") or PureWindowsPath(relative_name).is_absolute():
        raise DeceptionPathError("Absolute paths are forbidden for canary asset names.")
    if ":" in cleaned:
        raise DeceptionPathError("Drive letters and alternate data streams are forbidden.")

    segments = cleaned.split("/")
    if len(segments) > 2:
        raise DeceptionPathError("Canary relative path depth is limited to 2 segments.")

    for seg in segments:
        if seg in {"", ".", ".."}:
            raise DeceptionPathError(f"Invalid path segment '{seg}' in canary name.")
        if not _SAFE_SEGMENT_RE.match(seg):
            raise DeceptionPathError(
                f"Segment '{seg}' contains unsupported characters (use A-Z, a-z, 0-9, ., _, -)."
            )
        stem = seg.split(".", 1)[0].lower()
        if stem in _RESERVED_DEVICE_NAMES:
            raise DeceptionPathError(f"Reserved Windows device name is forbidden: '{seg}'.")
        ext = Path(seg).suffix.lower()
        if ext in _FORBIDDEN_EXTENSIONS:
            raise DeceptionPathError(
                f"Executable or macro extension '{ext}' is forbidden for benign canaries."
            )

    return "/".join(segments)


def resolve_safe_asset_path(root: Path, relative_name: str) -> tuple[str, Path]:
    """Resolve and verify an asset path strictly contained inside the validated root."""
    validated_root = validate_deception_root(root)
    safe_rel = validate_relative_asset_name(relative_name)
    candidate = validated_root / Path(*safe_rel.split("/"))

    # Inspect every existing ancestor inside root for symlink/reparse escapes.
    probe = candidate
    while True:
        if probe.exists() and is_reparse_or_symlink(probe):
            raise DeceptionPathError(f"Symlink/reparse point escape detected at: {probe}")
        if probe == validated_root or probe == probe.parent:
            break
        probe = probe.parent

    resolved = candidate.resolve()
    try:
        resolved.relative_to(validated_root)
    except ValueError as exc:
        raise DeceptionPathError(
            f"Resolved canary path '{resolved}' escapes managed root '{validated_root}'."
        ) from exc

    if resolved == validated_root:
        raise DeceptionPathError("Canary asset path cannot equal the managed root directory.")
    return safe_rel, resolved
