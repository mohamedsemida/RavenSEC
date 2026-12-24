"""Polling fallback monitor for systems without the minifilter.

Honest limitation: polling detects and responds after a change lands, so it
is Detection/Response, not pre-write prevention. Snapshots taken by the
engine plus canaries still bound the damage. Scans are bounded in file
count and never follow symlinks out of the protected roots.
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from .engine import DefenseEngine
from .entropy import file_entropy
from .models import FileEvent, Operation, ProcessIdentity


class PollingMonitor:
    def __init__(self, engine: DefenseEngine, roots: list[str] | None = None,
                 interval: float | None = None, should_run=None):
        self.engine = engine
        if roots:
            self.roots = roots
        else:
            # Whole-device fallback: configured roots plus every user
            # profile's known data folders on fixed volumes. Polling is
            # still detection/response, not pre-write prevention.
            from .config import discovered_user_data_roots
            merged = list(engine.config.expanded_protected_roots())
            for root in discovered_user_data_roots():
                if root not in merged:
                    merged.append(root)
            self.roots = merged
        self.interval = interval or engine.config.polling_interval_seconds
        self.should_run = should_run or (lambda: True)
        self._snapshot: dict[str, tuple[int, int, float | None]] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.scans = 0
        self.changes_seen = 0

    def _scan(self) -> dict[str, tuple[int, int, float | None]]:
        current: dict[str, tuple[int, int, float | None]] = {}
        limit = self.engine.config.polling_max_files
        for root in self.roots:
            root_path = Path(os.path.expandvars(os.path.expanduser(root)))
            if not root_path.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
                dirnames[:] = [d for d in dirnames
                               if not os.path.islink(os.path.join(dirpath, d))]
                for name in filenames:
                    if len(current) >= limit:
                        return current
                    path = Path(dirpath) / name
                    try:
                        stat = path.stat()
                    except OSError:
                        continue
                    current[str(path)] = (stat.st_size, stat.st_mtime_ns, None)
        return current

    def poll_once(self, process: ProcessIdentity | None = None) -> list[dict]:
        """One scan; returns decisions for changed/new/deleted files."""
        actor = process or ProcessIdentity(pid=0, image_path="unknown-polling-actor")
        current = self._scan()
        decisions = []
        for path, (size, mtime, _ent) in current.items():
            previous = self._snapshot.get(path)
            if previous is None:
                if self.scans == 0:
                    continue  # baseline
                operation = Operation.CREATE_WRITE
                entropy_before = None
            elif previous[:2] != (size, mtime):
                operation = Operation.WRITE
                entropy_before = previous[2]
            else:
                continue
            entropy_after = file_entropy(path)
            current[path] = (size, mtime, entropy_after)
            event = FileEvent(operation=operation, path=path, process=actor,
                              file_size=size, entropy_before=entropy_before,
                              entropy_after=entropy_after, source="polling")
            decision = self.engine.decide(event, execute_response=process is not None)
            decisions.append(decision.to_dict())
            self.changes_seen += 1
        if self.scans > 0:
            for path in set(self._snapshot) - set(current):
                event = FileEvent(operation=Operation.DELETE, path=path, process=actor,
                                  source="polling")
                decisions.append(self.engine.decide(
                    event, execute_response=process is not None).to_dict())
                self.changes_seen += 1
        # Preserve entropy readings for unchanged files.
        for path, value in self._snapshot.items():
            if path in current and current[path][2] is None and value[2] is not None \
                    and current[path][:2] == value[:2]:
                current[path] = value
        self._snapshot = current
        self.scans += 1
        return decisions

    def refresh_baseline(self) -> None:
        """Reset the comparison snapshot without emitting decisions."""
        self._snapshot = self._scan()
        self.scans = max(self.scans, 1)

    def start(self) -> None:
        self._stop.clear()
        self.poll_once()  # baseline

        def loop() -> None:
            while not self._stop.wait(self.interval):
                try:
                    if self.should_run():
                        self.poll_once()
                    else:
                        # Driver is enforcing pre-write; keep the fallback
                        # baseline current so a later disconnect does not
                        # replay every legitimate change as an incident.
                        self.refresh_baseline()
                except Exception as exc:
                    self.engine.event_log.append("polling_error", {"error": str(exc)})

        self._thread = threading.Thread(target=loop, name="ravenpoll", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
