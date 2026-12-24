"""NT device path -> Win32 path normalization.

The minifilter reports paths in NT form (``\\Device\\HarddiskVolume3\\...``).
Copy-on-write snapshotting and auto-restore need a path the Win32 file APIs
can open, so device prefixes are mapped back to drive letters. The mapping
is resolved with QueryDosDevice on Windows and cached; the pure conversion
function takes an explicit map so it is unit-testable on any platform.
"""
from __future__ import annotations

import os
import re
import threading

_DEVICE_VOLUME = re.compile(r"^\\device\\harddiskvolume\d+(?=\\|$)", re.IGNORECASE)
_cache: dict[str, str] = {}
_cache_lock = threading.Lock()


def _windows_device_map() -> dict[str, str]:
    """Map lower-cased NT device prefixes to drive letters (Windows only)."""
    if os.name != "nt":
        return {}
    with _cache_lock:
        if _cache:
            return dict(_cache)
        mapping: dict[str, str] = {}
        try:
            import ctypes

            query = ctypes.windll.kernel32.QueryDosDeviceW  # type: ignore[attr-defined]
            query.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
            query.restype = ctypes.c_uint32
            buffer = ctypes.create_unicode_buffer(1024)
            for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
                drive = f"{letter}:"
                if query(drive, buffer, len(buffer)):
                    # e.g. \Device\HarddiskVolume3
                    mapping[buffer.value.rstrip("\\").lower()] = drive
        except Exception:
            mapping = {}
        _cache.update(mapping)
        return dict(_cache)


def to_win32_path(path: str, device_map: dict[str, str] | None = None) -> str:
    """Convert an NT device path to a Win32 path; pass others through.

    ``device_map`` maps lower-cased device prefixes (``\\device\\harddiskvolume3``)
    to drive letters (``C:``). When omitted, the live Windows mapping is used.
    Unresolvable device paths are returned unchanged (callers then simply
    cannot snapshot them, exactly as before this normalization existed).
    """
    if not path:
        return path
    p = path.strip()
    lower = p.lower()
    for prefix in ("\\\\?\\", "\\??\\"):
        if lower.startswith(prefix):
            return p[len(prefix):]
    if lower.startswith("\\device\\mup\\"):
        return "\\\\" + p[len("\\device\\mup\\"):]
    match = _DEVICE_VOLUME.match(p)
    if match:
        mapping = device_map if device_map is not None else _windows_device_map()
        drive = mapping.get(match.group(0).lower())
        if drive:
            rest = p[match.end():]
            return drive + (rest if rest else "\\")
        return p
    return p
