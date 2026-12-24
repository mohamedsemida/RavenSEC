"""Graduated process response: suspend / resume / terminate a process tree.

Best-effort and cross-platform. The service never signals its own process or
PID 0/1/4, and every result is reported honestly to the caller.
"""
from __future__ import annotations

import os
import signal
import sys
from dataclasses import dataclass, field

from .process_identity import descendant_pids


@dataclass
class ResponseResult:
    action: str
    root_pid: int
    succeeded: list[int] = field(default_factory=list)
    failed: dict[int, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return bool(self.succeeded) and not self.failed

    def to_dict(self) -> dict:
        return {"action": self.action, "root_pid": self.root_pid,
                "succeeded": self.succeeded,
                "failed": {str(k): v for k, v in self.failed.items()}}


def _targets(root_pid: int) -> list[int]:
    if root_pid <= 4 or root_pid == os.getpid():
        return []
    return descendant_pids(root_pid) + [root_pid]


def _posix_signal(root_pid: int, action: str, sig: int) -> ResponseResult:
    result = ResponseResult(action, root_pid)
    for pid in _targets(root_pid):
        try:
            os.kill(pid, sig)
            result.succeeded.append(pid)
        except ProcessLookupError:
            result.succeeded.append(pid)  # already gone: goal achieved
        except OSError as exc:
            result.failed[pid] = str(exc)
    return result


def _windows_call(root_pid: int, action: str) -> ResponseResult:
    import ctypes

    result = ResponseResult(action, root_pid)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    PROCESS_SUSPEND_RESUME = 0x0800
    PROCESS_TERMINATE = 0x0001
    access = PROCESS_TERMINATE if action == "terminate" else PROCESS_SUSPEND_RESUME
    for pid in _targets(root_pid):
        handle = kernel32.OpenProcess(access, False, pid)
        if not handle:
            result.failed[pid] = f"OpenProcess failed (error {ctypes.get_last_error()})"
            continue
        try:
            if action == "suspend":
                status = ntdll.NtSuspendProcess(handle)
            elif action == "resume":
                status = ntdll.NtResumeProcess(handle)
            else:
                status = 0 if kernel32.TerminateProcess(handle, 1) else -1
            if status == 0:
                result.succeeded.append(pid)
            else:
                result.failed[pid] = f"native call returned {status}"
        finally:
            kernel32.CloseHandle(handle)
    return result


def suspend_tree(root_pid: int) -> ResponseResult:
    if sys.platform == "win32":
        return _windows_call(root_pid, "suspend")
    return _posix_signal(root_pid, "suspend", signal.SIGSTOP)


def resume_tree(root_pid: int) -> ResponseResult:
    if sys.platform == "win32":
        return _windows_call(root_pid, "resume")
    return _posix_signal(root_pid, "resume", signal.SIGCONT)


def terminate_tree(root_pid: int, force: bool = False) -> ResponseResult:
    if sys.platform == "win32":
        return _windows_call(root_pid, "terminate")
    return _posix_signal(root_pid, "terminate",
                         signal.SIGKILL if force else signal.SIGTERM)
