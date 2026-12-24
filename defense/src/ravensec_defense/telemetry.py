"""Bounded sliding-window telemetry, aggregated per process tree identity."""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath

from .models import FileEvent, Operation


def _suffix(path: str) -> str:
    normalized = path.replace("\\", "/")
    return PurePosixPath(normalized).suffix.lower()


def _parent(path: str) -> str:
    normalized = path.replace("\\", "/").rstrip("/")
    return normalized.rsplit("/", 1)[0] if "/" in normalized else ""


@dataclass
class WindowStats:
    events: int = 0
    mutations: int = 0
    writes: int = 0
    renames: int = 0
    deletes: int = 0
    reads: int = 0
    distinct_paths: int = 0
    distinct_dirs: int = 0
    distinct_extensions: int = 0
    distinct_target_extensions: int = 0
    high_entropy_writes: int = 0
    extension_change_renames: int = 0
    bytes_written: int = 0
    window_seconds: float = 60.0

    @property
    def mutations_per_minute(self) -> float:
        return self.mutations * 60.0 / max(1.0, self.window_seconds)


class TelemetryStore:
    """Thread-safe, memory-bounded event windows keyed by PID+creation time."""

    def __init__(self, window_seconds: float = 120.0, max_events_per_process: int = 5000,
                 max_processes: int = 512):
        self.window_seconds = float(window_seconds)
        self.max_events = int(max_events_per_process)
        self.max_processes = int(max_processes)
        self._events: dict[str, deque[FileEvent]] = {}
        self._last_seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def record(self, event: FileEvent) -> WindowStats:
        key = event.process.key
        with self._lock:
            if key not in self._events and len(self._events) >= self.max_processes:
                oldest = min(self._last_seen, key=self._last_seen.get)
                self._events.pop(oldest, None)
                self._last_seen.pop(oldest, None)
            bucket = self._events.setdefault(key, deque(maxlen=self.max_events))
            bucket.append(event)
            self._last_seen[key] = event.timestamp
            self._prune_locked(key, event.timestamp)
            return self._stats_locked(key, event.timestamp)

    def stats(self, process_key: str, now: float | None = None) -> WindowStats:
        now = time.time() if now is None else now
        with self._lock:
            self._prune_locked(process_key, now)
            return self._stats_locked(process_key, now)

    def _prune_locked(self, key: str, now: float) -> None:
        bucket = self._events.get(key)
        if not bucket:
            return
        cutoff = now - self.window_seconds
        while bucket and bucket[0].timestamp < cutoff:
            bucket.popleft()

    def _stats_locked(self, key: str, now: float) -> WindowStats:
        events = list(self._events.get(key, ()))
        stats = WindowStats(events=len(events), window_seconds=self.window_seconds)
        paths, dirs, exts, target_exts = set(), set(), set(), set()
        for event in events:
            if event.operation.is_mutating:
                stats.mutations += 1
            if event.operation in (Operation.WRITE, Operation.CREATE_WRITE):
                stats.writes += 1
                stats.bytes_written += max(0, event.file_size)
                if (event.entropy_after is not None
                        and event.entropy_after >= 7.5
                        and (event.entropy_before is None
                             or event.entropy_after - event.entropy_before >= 1.0)):
                    stats.high_entropy_writes += 1
            elif event.operation is Operation.RENAME:
                stats.renames += 1
                if event.target_path and _suffix(event.path) != _suffix(event.target_path):
                    stats.extension_change_renames += 1
            elif event.operation is Operation.DELETE:
                stats.deletes += 1
            elif event.operation is Operation.CREATE_READ:
                stats.reads += 1
            paths.add(event.path.lower())
            dirs.add(_parent(event.path).lower())
            if _suffix(event.path):
                exts.add(_suffix(event.path))
            if event.target_path and _suffix(event.target_path):
                target_exts.add(_suffix(event.target_path))
        stats.distinct_paths = len(paths)
        stats.distinct_dirs = len(dirs)
        stats.distinct_extensions = len(exts)
        stats.distinct_target_extensions = len(target_exts)
        return stats

    def process_keys(self) -> list[str]:
        with self._lock:
            return list(self._events)
