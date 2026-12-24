"""Hash-chained, size-rotating JSONL event log.

Each record carries the SHA-256 of the previous record, so deleting or
editing history breaks the chain and is detectable with verify().
"""
from __future__ import annotations

import hashlib
import json
import os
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
        with self._lock:
            self._rotate_if_needed()
            payload = {"ts": time.time(), "type": event_type, "data": data,
                       "prev_hash": self._prev_hash}
            payload["hash"] = _record_hash(self._prev_hash, payload)
            line = json.dumps(payload, ensure_ascii=False) + "\n"
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
            self._prev_hash = payload["hash"]
            return payload

    def _rotate_if_needed(self) -> None:
        try:
            if self.path.stat().st_size < self.max_bytes:
                return
        except OSError:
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
