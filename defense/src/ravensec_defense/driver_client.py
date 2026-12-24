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
from .models import (Action, Decision, FileEvent, Operation, ProcessIdentity,
                     RiskAssessment, TrustLevel)
from .paths import to_win32_path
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


def reply_action(decision: Decision) -> Action:
    """Action actually sent to the minifilter.

    NEVER reply THROTTLE. The driver caches a throttle decision per
    process for RS_AUTO_THROTTLE_CACHE_TTL_SECONDS (5 s) and applies
    it locally to EVERY later operation -- including renames -- without
    asking the service. In the 1.1.11 VM run the first throttle
    (score 38-47) therefore blinded the service for the rest of the
    LockBit run: only ~10 decision lines, no rename events, score
    plateau below deny, attack completed with files_blocked_by_os=0.
    Throttling is an internal scoring state; on the wire it is MONITOR
    (allow, keep watching) so every later event still reaches the
    service and the conclusive rule can fire. No driver rebuild or
    re-signing needed for this fix.
    """
    if decision.action is Action.THROTTLE:
        return Action.MONITOR
    return decision.action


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


def driver_event_to_file_event(raw: DriverEvent, policy=None) -> FileEvent:
    try:
        operation = Operation(raw.operation)
    except ValueError:
        operation = Operation.WRITE
    # Excluded OS cache/log noise: skip the expensive identity lookup
    # entirely; the engine fast-paths these writes. Identity lookup
    # per noise PID on the single message worker delayed attack
    # decisions past the driver timeout in the 1.1.10 VM run.
    if (policy is not None and operation.value in (1, 2, 5, 6)
            and not (raw.flags & 2)):
        try:
            classification = policy.classify_path(
                to_win32_path(raw.path),
                to_win32_path(raw.target_path) if raw.target_path else "")
        except Exception:
            classification = None
        if (classification is not None
                and getattr(classification, "excluded", False)
                and not getattr(classification, "protected", False)
                and not getattr(classification, "defense_owned", False)
                and not getattr(classification, "backup_critical", False)):
            return FileEvent(
                operation=operation, path=raw.path,
                target_path=raw.target_path,
                process=ProcessIdentity(pid=raw.process_id),
                timestamp=_filetime_to_unix(raw.timestamp_filetime),
                file_size=raw.file_size, flags=raw.flags,
                source="minifilter", request_id=raw.request_id)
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
        # Decision-latency visibility: the driver waits at most
        # RS_DECISION_TIMEOUT_MS (2000 ms) per event, then applies
        # local allow. Slow decisions must be visible in the log
        # instead of silently timing out in the kernel.
        self.decision_count = 0
        self.slow_decision_count = 0
        self.max_decision_latency_ms = 0.0

    def _note_latency(self, latency_ms: float) -> None:
        self.decision_count = getattr(self, "decision_count", 0) + 1
        if latency_ms > getattr(self, "max_decision_latency_ms", 0.0):
            self.max_decision_latency_ms = latency_ms
        if latency_ms >= 500.0:
            self.slow_decision_count = getattr(
                self, "slow_decision_count", 0) + 1
            self.on_error(
                f"slow decision latency_ms={latency_ms:.1f} "
                f"(driver timeout 2000 ms; "
                f"slow={self.slow_decision_count}/"
                f"{self.decision_count})")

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

    def _decide_safely(self, event: FileEvent) -> Decision:
        """One bad event must never kill protection.

        If the engine raises, answer with a safe decision instead of
        letting the exception end the message loop (which left the
        driver with no service and the attack unblocked in 1.1.8):
        deny mutating operations on sensitive/protected paths when
        that is determinable, allow everything else so a bug cannot
        break ordinary work.
        """
        try:
            return self.engine.decide(event)
        except Exception as exc:
            self.on_error(
                f"decision failed for {event.path}: {exc!r}; "
                "answering with safe fallback decision")
            try:
                self.engine.event_log.append("decision_failed", {
                    "path": event.path,
                    "operation": int(event.operation),
                    "error": repr(exc)})
            except Exception:
                pass
            deny = False
            try:
                if event.operation.is_mutating:
                    classification = self.engine.policy.classify_path(
                        event.path, event.target_path)
                    deny = bool(classification.sensitive
                                or classification.protected
                                or classification.defense_owned)
            except Exception:
                deny = False
            if deny:
                return Decision(
                    action=Action.DENY,
                    risk=RiskAssessment(score=90.0, indicators=[]),
                    trust=TrustLevel.UNKNOWN,
                    reason="safe fallback: engine error on sensitive path")
            return Decision(
                action=Action.ALLOW,
                risk=RiskAssessment(score=0.0, indicators=[]),
                trust=TrustLevel.UNKNOWN,
                reason="safe fallback: engine error")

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
            try:
                self._handle_message(fltlib, handle, buffer)
            except Exception as exc:
                # Per-message failure (parse, identity, reply): log and
                # keep serving. Only a FilterGetMessage failure above
                # ends the loop, and _run reconnects after that.
                self.on_error(f"driver message handling failed: {exc!r}")
                continue

    def _handle_message(self, fltlib, handle, buffer) -> None:
        reply_length = int.from_bytes(buffer.raw[0:4], "little")
        message_id = int.from_bytes(buffer.raw[8:16], "little")
        # Locate the event by its magic instead of assuming the
        # FILTER_MESSAGE_HEADER size; log once if it is not at 16.
        magic_at = buffer.raw.find((0x52534446).to_bytes(4, "little"))
        if magic_at < 0:
            self.on_error(
                f"empty driver message handle={handle} "
                f"first64=" + buffer.raw[:64].hex())
            self._stop.wait(1.0)
            return
        if magic_at != _FILTER_HEADER_SIZE and not getattr(
                self, "_magic_offset_logged", False):
            self._magic_offset_logged = True
            self.on_error(f"driver event magic at offset {magic_at}")
        raw = DriverEvent.unpack(
            buffer.raw[magic_at:magic_at + EVENT_SIZE])
        event = driver_event_to_file_event(
            raw, policy=getattr(self.engine, "policy", None))
        started = time.perf_counter()
        decision = self._decide_safely(event)
        latency_ms = (time.perf_counter() - started) * 1000.0
        self._note_latency(latency_ms)
        if int(decision.action) != 0:
            self.on_error(
                f"decision action={int(decision.action)} "
                f"score={int(decision.risk.score)} "
                f"latency_ms={latency_ms:.1f} path={event.path}")
        reply = DecisionReply(request_id=raw.request_id,
                              action=int(reply_action(decision)),
                              risk_score=int(decision.risk.score),
                              delay_ms=0 if decision.action is Action.THROTTLE
                              else decision.delay_ms)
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
