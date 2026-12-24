"""Process identity and tree discovery (Windows ctypes, Linux /proc).

Identity is PID + creation time, so a recycled PID never inherits the risk
history or trust of its predecessor.
"""
from __future__ import annotations

import hashlib
import os
import sys
import threading
import time
from pathlib import Path

from .models import ProcessIdentity

_hash_cache: dict[tuple[str, int, int], str] = {}
_hash_lock = threading.Lock()


def hash_file(path: str, limit: int = 256 * 1024 * 1024) -> str:
    try:
        stat = Path(path).stat()
        key = (str(Path(path).resolve()), stat.st_size, stat.st_mtime_ns)
    except OSError:
        return ""
    with _hash_lock:
        if key in _hash_cache:
            return _hash_cache[key]
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            remaining = limit
            while remaining > 0:
                chunk = handle.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                digest.update(chunk)
                remaining -= len(chunk)
    except OSError:
        return ""
    value = digest.hexdigest()
    with _hash_lock:
        if len(_hash_cache) > 1024:
            _hash_cache.clear()
        _hash_cache[key] = value
    return value


# ---------------------------------------------------------------- Linux
def _linux_identity(pid: int, with_hash: bool = True) -> ProcessIdentity | None:
    proc = Path(f"/proc/{pid}")
    try:
        stat_fields = (proc / "stat").read_text(encoding="utf-8", errors="replace")
        # comm may contain spaces/parens; fields after the last ')' are stable.
        rest = stat_fields.rsplit(")", 1)[1].split()
        ppid = int(rest[1])
        start_ticks = int(rest[19])
        boot = 0.0
        for line in Path("/proc/stat").read_text().splitlines():
            if line.startswith("btime "):
                boot = float(line.split()[1])
        creation = boot + start_ticks / os.sysconf("SC_CLK_TCK")
        try:
            image = os.readlink(proc / "exe")
        except OSError:
            image = ""
        try:
            cmdline = (proc / "cmdline").read_bytes().replace(b"\x00", b" ").decode(
                "utf-8", "replace").strip()[:2048]
        except OSError:
            cmdline = ""
        user = ""
        try:
            for line in (proc / "status").read_text().splitlines():
                if line.startswith("Uid:"):
                    import pwd
                    user = pwd.getpwuid(int(line.split()[1])).pw_name
        except Exception:
            pass
        parent_image = ""
        if ppid > 0:
            try:
                parent_image = os.readlink(f"/proc/{ppid}/exe")
            except OSError:
                pass
        return ProcessIdentity(pid=pid, creation_time=creation, image_path=image,
                               parent_pid=ppid, parent_image_path=parent_image,
                               user=user, sha256=hash_file(image) if with_hash and image else "",
                               command_line=cmdline)
    except (OSError, ValueError, IndexError):
        return None


def _linux_pids() -> list[int]:
    return [int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit()]


# ---------------------------------------------------------------- Windows
def _windows_identity(pid: int, with_hash: bool = True, _depth: int = 0) -> ProcessIdentity | None:
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        image = ""
        if kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            image = buffer.value

        class FILETIME(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        created, exited, kern, user_t = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        creation = 0.0
        if kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                    ctypes.byref(kern), ctypes.byref(user_t)):
            ticks = (created.high << 32) | created.low
            creation = ticks / 10_000_000 - 11644473600  # FILETIME -> Unix
        session = wintypes.DWORD(0)
        kernel32.ProcessIdToSessionId(pid, ctypes.byref(session))
    finally:
        kernel32.CloseHandle(handle)
    parent_pid, parent_image = _windows_parent(pid) if _depth == 0 else (0, "")
    signed, publisher = _windows_signature(image) if image else (False, "")
    return ProcessIdentity(pid=pid, creation_time=creation, image_path=image,
                           parent_pid=parent_pid, parent_image_path=parent_image,
                           session_id=int(session.value),
                           sha256=hash_file(image) if with_hash and image else "",
                           publisher=publisher, signed=signed)


def _windows_snapshot() -> list[tuple[int, int, str]]:
    """(pid, ppid, exe_name) rows via Toolhelp32."""
    if sys.platform != "win32":
        return []
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot = kernel32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if snapshot in (0, -1):
        return []
    rows: list[tuple[int, int, str]] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            rows.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID),
                         entry.szExeFile))
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return rows


def _windows_parent(pid: int) -> tuple[int, str]:
    for row_pid, ppid, _name in _windows_snapshot():
        if row_pid == pid and ppid and ppid != pid:
            parent = _windows_identity(ppid, with_hash=False, _depth=1)
            return ppid, parent.image_path if parent else ""
    return 0, ""


def _windows_signature(path: str) -> tuple[bool, str]:
    """Best-effort Authenticode check via WinVerifyTrust (publisher omitted)."""
    if sys.platform != "win32" or not path:
        return False, ""
    try:
        import ctypes
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD),
                        ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]

        class WINTRUST_FILE_INFO(ctypes.Structure):
            _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                        ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.c_void_p)]

        class WINTRUST_DATA(ctypes.Structure):
            _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                        ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                        ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                        ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
                        ("dwStateAction", wintypes.DWORD), ("hWVTStateData", wintypes.HANDLE),
                        ("pwszURLReference", wintypes.LPCWSTR), ("dwProvFlags", wintypes.DWORD),
                        ("dwUIContext", wintypes.DWORD)]

        action = GUID(0xAAC56B, 0xCD44, 0x11D0,
                      (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
        file_info = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), path, None, None)
        data = WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(data)
        data.dwUIChoice = 2       # WTD_UI_NONE
        data.fdwRevocationChecks = 0
        data.dwUnionChoice = 1    # WTD_CHOICE_FILE
        data.pFile = ctypes.byref(file_info)
        data.dwStateAction = 1    # WTD_STATEACTION_VERIFY
        wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
        result = wintrust.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data))
        data.dwStateAction = 2    # WTD_STATEACTION_CLOSE
        wintrust.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data))
        return result == 0, ""
    except Exception:
        return False, ""


# ---------------------------------------------------------------- public
def get_process_identity(pid: int, with_hash: bool = True) -> ProcessIdentity:
    identity = None
    if pid > 0:
        identity = _windows_identity(pid, with_hash) if sys.platform == "win32" \
            else _linux_identity(pid, with_hash)
    return identity or ProcessIdentity(pid=pid, creation_time=0.0)


def list_processes() -> list[ProcessIdentity]:
    if sys.platform == "win32":
        return [get_process_identity(pid, with_hash=False)
                for pid, _ppid, _name in _windows_snapshot()]
    return [ident for pid in _linux_pids()
            if (ident := _linux_identity(pid, with_hash=False)) is not None]


def descendant_pids(root_pid: int) -> list[int]:
    """All descendants (deepest first), excluding the root itself."""
    children: dict[int, list[int]] = {}
    if sys.platform == "win32":
        rows = [(pid, ppid) for pid, ppid, _ in _windows_snapshot()]
    else:
        rows = []
        for pid in _linux_pids():
            ident = _linux_identity(pid, with_hash=False)
            if ident:
                rows.append((pid, ident.parent_pid))
    for pid, ppid in rows:
        children.setdefault(ppid, []).append(pid)
    ordered: list[int] = []
    stack = list(children.get(root_pid, []))
    seen: set[int] = set()
    while stack:
        pid = stack.pop()
        if pid in seen or pid == root_pid:
            continue
        seen.add(pid)
        ordered.append(pid)
        stack.extend(children.get(pid, []))
    return list(reversed(ordered))


def ancestors(identity: ProcessIdentity, max_depth: int = 16) -> list[ProcessIdentity]:
    chain, seen, current = [], {identity.pid}, identity
    for _ in range(max_depth):
        if not current.parent_pid or current.parent_pid in seen:
            break
        parent = get_process_identity(current.parent_pid, with_hash=False)
        chain.append(parent)
        seen.add(parent.pid)
        current = parent
    return chain
