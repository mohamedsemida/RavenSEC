"""User-mode client for the RavenSEC minifilter communication port.

Windows only (fltlib FilterConnectCommunicationPort / FilterGetMessage /
FilterReplyMessage / FilterSendMessage via ctypes). On other platforms the
client raises DriverUnavailable and the polling fallback monitor is used.
Worker threads reconnect with bounded backoff; the driver applies its own
fail-closed local rules while no service is connected (docs/PROTOCOL.md).
"""
from __future__ import annotations

import ctypes
import sys
import threading
import time
from ctypes import wintypes
from typing import Callable

from .engine import DefenseEngine
from .models import Action, FileEvent, Operation, ProcessIdentity, TrustLevel
from .process_identity import get_process_identity
from .protocol import (EVENT_SIZE, DecisionReply, DriverEvent, PolicyCommand,
                       PolicyUpdate)

# FILTER_MESSAGE_HEADER { ULONG ReplyLength; ULONGLONG MessageId; } -> 16 bytes
_FILTER_HEADER_SIZE = 16


class DriverUnavailable(RuntimeError):
    pass


def _filetime_to_unix(ticks: int) -> float:
    if not ticks:
        return time.time()
    return ticks / 10_000_000 - 11644473600


_identity_cache: dict[int, ProcessIdentity] = {}


def _cached_identity(pid: int) -> ProcessIdentity:
    # Identity lookup (process snapshot + exe hash + signature) is far
    # too slow to run per event inside the driver's 2 s decision
    # window; cache per PID for the life of the client.
    if not pid:
        return ProcessIdentity(pid=0)
    cached = _identity_cache.get(pid)
    if cached is None:
        cached = get_process_identity(pid) or ProcessIdentity(pid=pid)
        if len(_identity_cache) > 512:
            _identity_cache.clear()
        _identity_cache[pid] = cached
    return cached


def driver_event_to_file_event(raw: DriverEvent) -> FileEvent:
    try:
        operation = Operation(raw.operation)
    except ValueError:
        operation = Operation.WRITE
    identity = _cached_identity(raw.process_id)
    return FileEvent(operation=operation, path=raw.path, target_path=raw.target_path,
                     process=identity, timestamp=_filetime_to_unix(raw.timestamp_filetime),
                     file_size=raw.file_size, flags=raw.flags, source="minifilter",
                     request_id=raw.request_id)


class DriverClient:
    def __init__(self, engine: DefenseEngine, port_name: str = r"\RavenSecDefensePort",
                 on_error: Callable[[str], None] | None = None):
        self.engine = engine
        self.port_name = port_name
        self.on_error = on_error or (lambda msg: None)
        self._stop = threading.Event()
        self._connected_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._handle = None
        self._handle_lock = threading.Lock()
        self.connected = False
        self.worker_count = 1

    # -- lifecycle --------------------------------------------------------
    def start(self) -> None:
        if sys.platform != "win32":
            raise DriverUnavailable(
                "minifilter communication requires Windows; use the polling fallback")
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ravendriver",
                                        daemon=True)
        self._thread.start()

    def wait_connected(self, timeout: float = 2.0) -> bool:
        return self._connected_event.wait(timeout)

    def _close_handle(self) -> None:
        with self._handle_lock:
            handle, self._handle = self._handle, None
        self.connected = False
        self._connected_event.clear()
        if handle:
            try:
                ctypes.WinDLL("kernel32").CloseHandle(handle)
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        self._close_handle()
        if self._thread:
            self._thread.join(timeout=5)

    # -- internals ----------------------------------------------------------
    def _connect(self):
        fltlib = ctypes.WinDLL("fltlib", use_last_error=True)
        # Explicit signatures: without argtypes ctypes truncates the
        # HANDLE and passes the port name as ANSI, which made
        # FilterGetMessage return success with a zeroed buffer.
        fltlib.FilterConnectCommunicationPort.argtypes = [
            ctypes.c_wchar_p, wintypes.DWORD, ctypes.c_void_p,
            wintypes.WORD, ctypes.c_void_p,
            ctypes.POINTER(wintypes.HANDLE)]
        fltlib.FilterConnectCommunicationPort.restype = ctypes.c_long
        fltlib.FilterGetMessage.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.c_void_p]
        fltlib.FilterGetMessage.restype = ctypes.c_long
        fltlib.FilterReplyMessage.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        fltlib.FilterReplyMessage.restype = ctypes.c_long
        fltlib.FilterSendMessage.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD)]
        fltlib.FilterSendMessage.restype = ctypes.c_long
        handle = wintypes.HANDLE()
        result = fltlib.FilterConnectCommunicationPort(
            self.port_name, 0, None, 0, None, ctypes.byref(handle))
        if result != 0:
            raise DriverUnavailable(
                f"FilterConnectCommunicationPort failed: HRESULT 0x{result & 0xFFFFFFFF:08x}")
        return fltlib, handle

    def _run(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            try:
                fltlib, handle = self._connect()
                with self._handle_lock:
                    self._handle = handle
                self.connected = True
                self._connected_event.set()
                self._send_initial_policy()
                backoff = 1.0
                # Multiple workers share one port handle, as in Microsoft's
                # scanner sample, so one slow snapshot/response cannot stall
                # every other file operation behind the driver's timeout.
                workers = [threading.Thread(
                    target=self._message_loop, args=(fltlib, handle),
                    name=f"ravendriver-{index}", daemon=True)
                    for index in range(self.worker_count)]
                for worker in workers:
                    worker.start()
                for worker in workers:
                    worker.join()
                if not self._stop.is_set():
                    raise DriverUnavailable("minifilter message loop ended")
            except Exception as exc:
                self._close_handle()
                if not self._stop.is_set():
                    self.on_error(str(exc))
                    self._stop.wait(backoff)
                    backoff = min(30.0, backoff * 2)

    def _message_loop(self, fltlib, handle) -> None:
        buffer = ctypes.create_string_buffer(_FILTER_HEADER_SIZE + EVENT_SIZE)
        while not self._stop.is_set():
            result = fltlib.FilterGetMessage(handle, buffer, len(buffer), None)
            if result != 0:
                if not self._stop.is_set():
                    self.on_error(
                        f"FilterGetMessage failed: HRESULT 0x{result & 0xFFFFFFFF:08x}")
                    self._close_handle()  # wake sibling workers; reconnect follows
                return
            reply_length = int.from_bytes(buffer.raw[0:4], "little")
            message_id = int.from_bytes(buffer.raw[8:16], "little")
            # Locate the event by its magic instead of assuming the
            # FILTER_MESSAGE_HEADER size; log once if it is not at 16.
            magic_at = buffer.raw.find((0x52534446).to_bytes(4, "little"))
            if magic_at < 0:
                self.on_error(
                    f"empty driver message handle={handle} "
                    f"result={result} first64=" + buffer.raw[:64].hex())
                self._stop.wait(1.0)
                continue
            if magic_at != _FILTER_HEADER_SIZE and not getattr(
                    self, "_magic_offset_logged", False):
                self._magic_offset_logged = True
                self.on_error(f"driver event magic at offset {magic_at}")
            raw = DriverEvent.unpack(
                buffer.raw[magic_at:magic_at + EVENT_SIZE])
            event = driver_event_to_file_event(raw)
            decision = self.engine.decide(event)
            if int(decision.action) != 0:
                self.on_error(
                    f"decision action={int(decision.action)} "
                    f"score={int(decision.risk.score)} path={event.path}")
            reply = DecisionReply(request_id=raw.request_id,
                                  action=int(decision.action),
                                  risk_score=int(decision.risk.score),
                                  delay_ms=decision.delay_ms)
            payload = reply.pack()
            reply_buffer = ctypes.create_string_buffer(_FILTER_HEADER_SIZE + len(payload))
            # FILTER_REPLY_HEADER { NTSTATUS Status; ULONGLONG MessageId; }
            # Status stays zero (success); MessageId begins at offset 8.
            ctypes.memmove(ctypes.addressof(reply_buffer) + 8,
                           message_id.to_bytes(8, "little"), 8)
            ctypes.memmove(ctypes.addressof(reply_buffer) + _FILTER_HEADER_SIZE,
                           payload, len(payload))
            fltlib.FilterReplyMessage(handle, reply_buffer, len(reply_buffer))
            _ = reply_length
            self._cache_decision(raw.process_id, decision)

    def _send_initial_policy(self) -> None:
        """Push mode only; roots are already in driver registry config.
        Sending many ADD_PROTECTED_ROOT updates at connect time is
        disabled while diagnosing a kernel crash on service connect."""
        mode = {"monitor_only": 0, "enforce": 1, "fail_closed": 2}.get(
            self.engine.config.mode, 1)
        try:
            self.send_policy(PolicyUpdate(
                command=int(PolicyCommand.SET_MODE), action=mode))
        except Exception as exc:
            self.on_error(f"initial policy update failed: {exc}")

    def _cache_decision(self, pid: int, decision) -> None:
        """Cache only stable trust outcomes; never cache unknown-process allows."""
        try:
            if decision.trust in (TrustLevel.SYSTEM, TrustLevel.TRUSTED) \
                    and decision.action is Action.ALLOW:
                self.cache_process_decision(pid, int(Action.ALLOW), ttl_seconds=60)
            elif decision.action is Action.DENY_TERMINATE_QUARANTINE:
                self.cache_process_decision(pid, int(Action.DENY), ttl_seconds=300)
        except Exception:
            pass  # cache is an optimization; enforcement already happened

    def send_policy(self, update: PolicyUpdate) -> None:
        if sys.platform != "win32" or not self._handle:
            raise DriverUnavailable("driver is not connected")
        fltlib = ctypes.WinDLL("fltlib", use_last_error=True)
        fltlib.FilterSendMessage.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD)]
        fltlib.FilterSendMessage.restype = ctypes.c_long
        payload = update.pack()
        buffer = ctypes.create_string_buffer(payload, len(payload))
        bytes_returned = wintypes.DWORD(0)
        result = fltlib.FilterSendMessage(self._handle, buffer, len(payload),
                                          None, 0, ctypes.byref(bytes_returned))
        if result != 0:
            raise DriverUnavailable(
                f"FilterSendMessage failed: HRESULT 0x{result & 0xFFFFFFFF:08x}")

    def set_mode(self, mode: int) -> None:
        self.send_policy(PolicyUpdate(command=int(PolicyCommand.SET_MODE), action=mode))

    def cache_process_decision(self, pid: int, action: int, ttl_seconds: int = 60) -> None:
        self.send_policy(PolicyUpdate(
            command=int(PolicyCommand.CACHE_PROCESS_DECISION), process_id=pid,
            action=action, ttl_seconds=ttl_seconds))
