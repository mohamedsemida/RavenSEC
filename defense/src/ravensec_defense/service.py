"""Windows service entry point (native SCM via ctypes) with console fallback."""
from __future__ import annotations

import sys
import threading
import time

from .api import DefenseAPIServer
from .config import DefenseConfig
from .driver_client import DriverClient, DriverUnavailable
from .engine import DefenseEngine
from .fallback import PollingMonitor


class DefenseRuntime:
    """Owns engine + API + driver client + polling monitor as one unit."""

    def __init__(self, config: DefenseConfig | None = None):
        self.engine = DefenseEngine(config or DefenseConfig())
        self.api = DefenseAPIServer(self.engine)
        self.driver = DriverClient(
            self.engine, self.engine.config.driver_port_name,
            on_error=lambda m: self.engine.event_log.append(
                "driver_error", {"error": m}))
        self.monitor = PollingMonitor(
            self.engine, should_run=lambda: not self.driver.connected)
        self._stop = threading.Event()

    def start(self) -> None:
        self.engine.canaries.deploy(self.engine.config.expanded_protected_roots())
        self.api.start()
        try:
            self.driver.start()
            if not self.driver.wait_connected(timeout=2.0):
                self.engine.event_log.append(
                    "driver_unavailable",
                    {"error": "minifilter port not connected; polling fallback active"})
        except DriverUnavailable as exc:
            self.engine.event_log.append("driver_unavailable", {"error": str(exc)})
        self.monitor.start()
        self.engine.event_log.append("service_started", self.engine.status())

    def stop(self) -> None:
        self._stop.set()
        self.monitor.stop()
        self.driver.stop()
        self.api.stop()
        self.engine.event_log.append("service_stopped", {})

    def wait(self) -> None:
        while not self._stop.wait(1):
            pass


def run_service(config: DefenseConfig | None = None) -> int:
    if sys.platform == "win32":
        result = _run_native_windows_service(config)
        if result is not None:
            return result
        print("Not launched by SCM; running in console mode", file=sys.stderr)
    runtime = DefenseRuntime(config)
    runtime.start()
    print("RavenSEC Defense running (console mode). Ctrl+C to stop.")
    try:
        runtime.wait()
    except KeyboardInterrupt:
        pass
    finally:
        runtime.stop()
    return 0


def _run_native_windows_service(config: DefenseConfig | None) -> int | None:
    """Run under SCM via advapi32, without requiring pywin32.

    Returns ``None`` when the process was not launched by the Service
    Control Manager (ERROR_FAILED_SERVICE_CONTROLLER_CONNECT), so the
    caller can use console mode for development.  This path is Windows-only
    and must be validated in the isolated Windows VM.
    """
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    service_name = "RavenSECDefense"
    runtime = DefenseRuntime(config)
    stop_requested = threading.Event()
    status_handle = wintypes.HANDLE()
    checkpoint = 0

    class SERVICE_STATUS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
        ]

    SERVICE_WIN32_OWN_PROCESS = 0x00000010
    SERVICE_STOPPED = 1
    SERVICE_START_PENDING = 2
    SERVICE_STOP_PENDING = 3
    SERVICE_RUNNING = 4
    SERVICE_ACCEPT_STOP = 0x00000001
    SERVICE_ACCEPT_SHUTDOWN = 0x00000004
    SERVICE_CONTROL_STOP = 1
    SERVICE_CONTROL_INTERROGATE = 4
    SERVICE_CONTROL_SHUTDOWN = 5
    ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063

    def report(state: int, wait_hint: int = 0) -> None:
        nonlocal checkpoint
        checkpoint = checkpoint + 1 if state in (
            SERVICE_START_PENDING, SERVICE_STOP_PENDING) else 0
        status = SERVICE_STATUS(
            SERVICE_WIN32_OWN_PROCESS, state,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            if state == SERVICE_RUNNING else 0,
            0, 0, checkpoint, wait_hint)
        if status_handle:
            advapi32.SetServiceStatus(status_handle, ctypes.byref(status))

    HANDLER = ctypes.WINFUNCTYPE(
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        wintypes.LPVOID, wintypes.LPVOID)

    def handler(control, _event_type, _event_data, _context):
        if control in (SERVICE_CONTROL_STOP, SERVICE_CONTROL_SHUTDOWN):
            report(SERVICE_STOP_PENDING, 10000)
            stop_requested.set()
            return 0
        if control == SERVICE_CONTROL_INTERROGATE:
            return 0
        return 120  # ERROR_CALL_NOT_IMPLEMENTED

    handler_callback = HANDLER(handler)

    SERVICE_MAIN = ctypes.WINFUNCTYPE(
        None, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR))

    def service_main(_argc, _argv):
        nonlocal status_handle
        status_handle = advapi32.RegisterServiceCtrlHandlerExW(
            service_name, handler_callback, None)
        if not status_handle:
            return
        report(SERVICE_START_PENDING, 10000)
        try:
            runtime.start()
        except Exception:
            runtime.engine.event_log.append(
                "service_start_failed", {"error": "runtime start failed"})
            report(SERVICE_STOPPED)
            return
        report(SERVICE_RUNNING)
        stop_requested.wait()
        report(SERVICE_STOP_PENDING, 10000)
        runtime.stop()
        report(SERVICE_STOPPED)

    service_main_callback = SERVICE_MAIN(service_main)

    class SERVICE_TABLE_ENTRY(ctypes.Structure):
        _fields_ = [("lpServiceName", wintypes.LPWSTR),
                    ("lpServiceProc", SERVICE_MAIN)]

    table = (SERVICE_TABLE_ENTRY * 2)(
        SERVICE_TABLE_ENTRY(service_name, service_main_callback),
        SERVICE_TABLE_ENTRY(None, SERVICE_MAIN()))
    if not advapi32.StartServiceCtrlDispatcherW(table):
        error = kernel32.GetLastError()
        if error == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT:
            return None
        raise OSError(error, "StartServiceCtrlDispatcherW failed")
    return 0
