"""Bounded sliding-window telemetry, aggregated per process tree identity.

Aggregates are maintained incrementally: record() is O(1) amortized.
The previous implementation rescanned the whole event window (up to
5000 events) on every event, on the single driver message worker,
inside the driver's 2 s decision window.
"""
from __future__ import annotations

import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import PurePosixPath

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
    distinct_mutated_paths: int = 0
    distinct_sensitive_mutated_paths: int = 0
    # Mutations of files that already existed before this process
    # touched them (in-place edit / rename / delete), as opposed to
    # creating a new file (backup copy destination, archive, log).
    # Ransomware impact mutates existing user files; benign backup /
    # archive work mostly creates new ones. Conclusive burst rules
    # must use these counters: in the 1.1.13 VM run benign backup
    # copies + archive + logs reached 12 distinct sensitive mutated
    # paths and the distinct-sensitive burst floored the score to 90
    # on the final same-extension rename.
    existing_mutations: int = 0
    distinct_existing_mutated_paths: int = 0
    distinct_existing_sensitive_mutated_paths: int = 0
    distinct_existing_dirs: int = 0
    distinct_existing_extensions: int = 0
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


@dataclass
class _Entry:
    timestamp: float
    operation: Operation
    path_key: str
    dir_key: str
    ext: str
    target_ext: str
    mutating: bool
    sensitive: bool
    existing_mutation: bool
    ext_change_rename: bool
    high_entropy: bool
    file_size: int


@dataclass
class _Bucket:
    entries: deque = field(default_factory=deque)
    mutations: int = 0
    writes: int = 0
    renames: int = 0
    deletes: int = 0
    reads: int = 0
    ext_change_renames: int = 0
    high_entropy_writes: int = 0
    bytes_written: int = 0
    paths: Counter = field(default_factory=Counter)
    mutated_paths: Counter = field(default_factory=Counter)
    sensitive_mutated_paths: Counter = field(default_factory=Counter)
    existing_mutations: int = 0
    existing_mutated_paths: Counter = field(default_factory=Counter)
    existing_sensitive_mutated_paths: Counter = field(default_factory=Counter)
    existing_dirs: Counter = field(default_factory=Counter)
    existing_exts: Counter = field(default_factory=Counter)
    dirs: Counter = field(default_factory=Counter)
    exts: Counter = field(default_factory=Counter)
    target_exts: Counter = field(default_factory=Counter)


def _bump(counter: Counter, key: str, delta: int) -> None:
    if not key:
        return
    value = counter.get(key, 0) + delta
    if value <= 0:
        counter.pop(key, None)
    else:
        counter[key] = value


class TelemetryStore:
    """Thread-safe, memory-bounded event windows keyed by PID+creation time."""

    def __init__(self, window_seconds: float = 120.0, max_events_per_process: int = 5000,
                 max_processes: int = 512):
        self.window_seconds = float(window_seconds)
        self.max_events = int(max_events_per_process)
        self.max_processes = int(max_processes)
        self._buckets: dict[str, _Bucket] = {}
        self._last_seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def record(self, event: FileEvent, sensitive: bool = False,
               existing_mutation: bool = True) -> WindowStats:
        key = event.process.key
        with self._lock:
            if key not in self._buckets and len(self._buckets) >= self.max_processes:
                oldest = min(self._last_seen, key=self._last_seen.get)
                self._buckets.pop(oldest, None)
                self._last_seen.pop(oldest, None)
            bucket = self._buckets.setdefault(key, _Bucket())
            self._prune_locked(bucket, event.timestamp)
            entry = self._make_entry(bucket, event, sensitive, existing_mutation)
            bucket.entries.append(entry)
            self._apply(bucket, entry, +1)
            while len(bucket.entries) > self.max_events:
                self._apply(bucket, bucket.entries.popleft(), -1)
            self._last_seen[key] = event.timestamp
            return self._stats(bucket)

    @staticmethod
    def _make_entry(bucket: _Bucket, event: FileEvent,
                    sensitive: bool,
                    existing_mutation: bool = True) -> _Entry:
        ext_change = False
        if event.operation is Operation.RENAME:
            if event.target_path:
                ext_change = _suffix(event.path) != _suffix(event.target_path)
            elif event.path.lower() in bucket.mutated_paths:
                # Real driver rename events can arrive with an empty
                # target (target extraction is best-effort in the
                # minifilter). A rename of a file this same process
                # just mutated is the impact pattern (modify, then
                # rename); count it as an extension-changing rename
                # so the early conclusive rule can fire. A benign
                # rename of an untouched file is not counted.
                ext_change = True
        high_entropy = (
            event.operation in (Operation.WRITE, Operation.CREATE_WRITE)
            and event.entropy_after is not None
            and event.entropy_after >= 7.5
            and (event.entropy_before is None
                 or event.entropy_after - event.entropy_before >= 1.0))
        return _Entry(
            timestamp=event.timestamp, operation=event.operation,
            path_key=event.path.lower(), dir_key=_parent(event.path).lower(),
            ext=_suffix(event.path),
            target_ext=_suffix(event.target_path) if event.target_path else "",
            mutating=event.operation.is_mutating, sensitive=bool(sensitive),
            existing_mutation=bool(existing_mutation
                                   and event.operation.is_mutating),
            ext_change_rename=ext_change, high_entropy=high_entropy,
            file_size=max(0, event.file_size))

    @staticmethod
    def _apply(bucket: _Bucket, entry: _Entry, delta: int) -> None:
        if entry.mutating:
            bucket.mutations += delta
            _bump(bucket.mutated_paths, entry.path_key, delta)
            if entry.sensitive:
                _bump(bucket.sensitive_mutated_paths, entry.path_key, delta)
            if entry.existing_mutation:
                bucket.existing_mutations += delta
                _bump(bucket.existing_mutated_paths, entry.path_key, delta)
                _bump(bucket.existing_dirs, entry.dir_key, delta)
                _bump(bucket.existing_exts, entry.ext, delta)
                if entry.sensitive:
                    _bump(bucket.existing_sensitive_mutated_paths,
                          entry.path_key, delta)
        if entry.operation in (Operation.WRITE, Operation.CREATE_WRITE):
            bucket.writes += delta
            bucket.bytes_written += delta * entry.file_size
            if entry.high_entropy:
                bucket.high_entropy_writes += delta
        elif entry.operation is Operation.RENAME:
            bucket.renames += delta
            if entry.ext_change_rename:
                bucket.ext_change_renames += delta
        elif entry.operation is Operation.DELETE:
            bucket.deletes += delta
        elif entry.operation is Operation.CREATE_READ:
            bucket.reads += delta
        _bump(bucket.paths, entry.path_key, delta)
        _bump(bucket.dirs, entry.dir_key, delta)
        _bump(bucket.exts, entry.ext, delta)
        _bump(bucket.target_exts, entry.target_ext, delta)

    def stats(self, process_key: str, now: float | None = None) -> WindowStats:
        now = time.time() if now is None else now
        with self._lock:
            bucket = self._buckets.get(process_key)
            if bucket is None:
                return WindowStats(window_seconds=self.window_seconds)
            self._prune_locked(bucket, now)
            return self._stats(bucket)

    def _prune_locked(self, bucket: _Bucket, now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket.entries and bucket.entries[0].timestamp < cutoff:
            self._apply(bucket, bucket.entries.popleft(), -1)

    def _stats(self, bucket: _Bucket) -> WindowStats:
        return WindowStats(
            events=len(bucket.entries), mutations=bucket.mutations,
            writes=bucket.writes, renames=bucket.renames,
            deletes=bucket.deletes, reads=bucket.reads,
            distinct_paths=len(bucket.paths),
            distinct_mutated_paths=len(bucket.mutated_paths),
            distinct_sensitive_mutated_paths=len(
                bucket.sensitive_mutated_paths),
            existing_mutations=bucket.existing_mutations,
            distinct_existing_mutated_paths=len(
                bucket.existing_mutated_paths),
            distinct_existing_sensitive_mutated_paths=len(
                bucket.existing_sensitive_mutated_paths),
            distinct_existing_dirs=len(bucket.existing_dirs),
            distinct_existing_extensions=len(bucket.existing_exts),
            distinct_dirs=len(bucket.dirs),
            distinct_extensions=len(bucket.exts),
            distinct_target_extensions=len(bucket.target_exts),
            high_entropy_writes=bucket.high_entropy_writes,
            extension_change_renames=bucket.ext_change_renames,
            bytes_written=bucket.bytes_written,
            window_seconds=self.window_seconds)

    def clear(self, process_key: str) -> None:
        with self._lock:
            self._buckets.pop(process_key, None)
            self._last_seen.pop(process_key, None)

    def process_keys(self) -> list[str]:
        with self._lock:
            return list(self._buckets)
