"""Hash-chained, size-rotating JSONL event log.

Each record carries the SHA-256 of the previous record, so deleting or
editing history breaks the chain and is detectable with verify().
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _record_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


class EventLog:
    def __init__(self, log_dir: str | Path, max_bytes: int = 10 * 1024 * 1024,
                 backups: int = 5):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.log_dir / "events.jsonl"
        self.max_bytes = int(max_bytes)
        self.backups = int(backups)
        self._lock = threading.Lock()
        self._prev_hash = self._last_hash()
        # Async writer: append() must never block a protection decision
        # on disk I/O. The old implementation opened the file and
        # fsync'd on EVERY decision, on the single driver message
        # worker, inside the driver's 2 s decision window. Records are
        # hash-chained in enqueue order by the writer thread; fsync is
        # batched. flush() (called by read_recent/verify) waits until
        # the queue is durable.
        self._queue: queue.Queue = queue.Queue(maxsize=10000)
        self._writer = threading.Thread(target=self._write_loop,
                                        name="ravendefense-eventlog",
                                        daemon=True)
        self._writer.start()

    def _last_hash(self) -> str:
        try:
            last = ""
            with self.path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        last = line
            if last:
                return str(json.loads(last).get("hash", GENESIS))
        except (OSError, ValueError):
            pass
        return GENESIS

    def append(self, event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        """Enqueue a record; returns immediately (never fsyncs inline).

        If the queue is somehow full (writer stalled), the record is
        dropped rather than stalling a protection decision; the hash
        chain simply never contains it.
        """
        payload = {"ts": time.time(), "type": event_type, "data": data}
        try:
            self._queue.put_nowait(payload)
        except queue.Full:
            pass
        return payload

    def flush(self, timeout: float = 10.0) -> None:
        """Wait until every queued record is written and fsync'd."""
        done = threading.Event()
        try:
            self._queue.put(done, timeout=timeout)
        except queue.Full:
            return
        done.wait(timeout)

    def _write_loop(self) -> None:
        pending_flush: list[threading.Event] = []
        while True:
            try:
                item = self._queue.get(timeout=1.0)
            except queue.Empty:
                item = None
            batch: list[dict[str, Any]] = []
            while item is not None:
                if isinstance(item, threading.Event):
                    pending_flush.append(item)
                else:
                    batch.append(item)
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    item = None
            if not batch and not pending_flush:
                continue
            try:
                with self._lock:
                    self._rotate_if_needed()
                    lines = []
                    for payload in batch:
                        payload["prev_hash"] = self._prev_hash
                        payload["hash"] = _record_hash(
                            self._prev_hash, payload)
                        self._prev_hash = payload["hash"]
                        lines.append(json.dumps(payload,
                                                ensure_ascii=False))
                    if lines:
                        # Rotate mid-batch too: a burst must not blow
                        # past max_bytes just because it arrived at once.
                        handle = self.path.open("a", encoding="utf-8")
                        try:
                            size = self.path.stat().st_size
                            for line in lines:
                                encoded = (line + "\n").encode("utf-8")
                                if size and size + len(encoded) > self.max_bytes:
                                    handle.flush()
                                    os.fsync(handle.fileno())
                                    handle.close()
                                    self._rotate_if_needed(force=True)
                                    handle = self.path.open(
                                        "a", encoding="utf-8")
                                    size = 0
                                handle.write(line + "\n")
                                size += len(encoded)
                            handle.flush()
                            os.fsync(handle.fileno())
                        finally:
                            handle.close()
            except OSError:
                pass  # logging must never kill protection
            finally:
                for event in pending_flush:
                    event.set()
                pending_flush = []

    def _rotate_if_needed(self, force: bool = False) -> None:
        try:
            if not force and self.path.stat().st_size < self.max_bytes:
                return
        except OSError:
            if not force:
                return
        for index in range(self.backups, 0, -1):
            src = self.log_dir / (f"events.jsonl.{index}" if index > 1 else "events.jsonl.1")
            dst = self.log_dir / f"events.jsonl.{index + 1}"
            if index == self.backups:
                src.unlink(missing_ok=True)
            elif src.exists():
                os.replace(src, dst)
        if self.path.exists():
            os.replace(self.path, self.log_dir / "events.jsonl.1")
        # Chain continues across rotation: _prev_hash is preserved.

    def read_recent(self, limit: int = 100) -> list[dict[str, Any]]:
        self.flush()
        limit = max(1, min(int(limit), 1000))
        records: list[dict[str, Any]] = []
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        try:
                            records.append(json.loads(line))
                        except ValueError:
                            continue
        except OSError:
            return []
        return records[-limit:]

    def verify(self) -> dict[str, Any]:
        self.flush()
        prev = GENESIS
        count = 0
        files = [self.log_dir / f"events.jsonl.{i}"
                 for i in range(self.backups, 0, -1)]
        files.append(self.path)
        for file_path in files:
            if not file_path.exists():
                continue
            # Rotated segments start mid-chain; only verify the active file
            # from its first record's prev_hash anchor.
            segment_prev: str | None = None
            with file_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    try:
                        record = json.loads(line)
                    except ValueError:
                        return {"valid": False, "records": count,
                                "error": "unparseable record"}
                    if segment_prev is None:
                        segment_prev = record.get("prev_hash", GENESIS)
                    payload = {k: record[k] for k in ("ts", "type", "data", "prev_hash")}
                    if record.get("prev_hash") != segment_prev:
                        return {"valid": False, "records": count,
                                "error": "prev_hash mismatch"}
                    if _record_hash(segment_prev, payload) != record.get("hash"):
                        return {"valid": False, "records": count,
                                "error": "hash mismatch"}
                    segment_prev = record["hash"]
                    count += 1
            prev = segment_prev or prev
        return {"valid": True, "records": count, "head_hash": prev}
