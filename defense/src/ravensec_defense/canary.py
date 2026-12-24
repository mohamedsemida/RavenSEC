"""Canary (decoy) files for early ransomware detection.

Canaries look like ordinary user documents, sort early in directory
listings, and are recorded in a manifest inside the Defense state directory.
Only manifest paths are ever created, verified, or removed.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

from .policy import normalize_path

_NAMES = ["! Important documents.docx", "! Family photos index.jpg",
          "! Tax records 2024.xlsx", "! Passwords backup.pdf",
          "! Project archive.zip", "! Financial summary.docx"]
_CONTENT = (b"This file is monitored by RavenSEC Defense. "
            b"Legitimate programs should not modify it.\n")


class CanaryManager:
    def __init__(self, state_dir: str | Path, per_root: int = 3):
        self.state_dir = Path(state_dir)
        self.per_root = max(1, int(per_root))
        self._manifest_path = self.state_dir / "canaries.json"
        self._lock = threading.Lock()
        self._canaries: dict[str, tuple[str, str]] = {}  # normalized -> (original, sha256)
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self._manifest_path.read_text(encoding="utf-8"))
            self._canaries = {normalize_path(k): (k, v) for k, v in data.items()}
        except (OSError, ValueError, AttributeError):
            self._canaries = {}

    def _save_locked(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self._manifest_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps({orig: digest for orig, digest in
                                           self._canaries.values()}, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self._manifest_path)

    def deploy(self, roots: list[str]) -> list[str]:
        created: list[str] = []
        digest = hashlib.sha256(_CONTENT).hexdigest()
        with self._lock:
            for root in roots:
                root_path = Path(os.path.expandvars(os.path.expanduser(root)))
                try:
                    root_path.mkdir(parents=True, exist_ok=True)
                except OSError:
                    continue
                placed = 0
                for name in _NAMES:
                    if placed >= self.per_root:
                        break
                    target = root_path / name
                    key = normalize_path(str(target))
                    if key in self._canaries:
                        placed += 1
                        continue
                    if target.exists():
                        continue  # never overwrite a real user file
                    try:
                        target.write_bytes(_CONTENT + secrets.token_bytes(64))
                    except OSError:
                        continue
                    self._canaries[key] = (str(target),
                                           hashlib.sha256(target.read_bytes()).hexdigest())
                    created.append(str(target))
                    placed += 1
            self._save_locked()
        return created

    def is_canary(self, path: str) -> bool:
        with self._lock:
            return normalize_path(path) in self._canaries

    def verify(self) -> dict:
        intact, tampered, missing = [], [], []
        with self._lock:
            items = list(self._canaries.items())
        for _key, (path, digest) in items:
            candidate = Path(path)
            if not candidate.exists():
                missing.append(path)
            elif hashlib.sha256(candidate.read_bytes()).hexdigest() != digest:
                tampered.append(path)
            else:
                intact.append(path)
        return {"intact": intact, "tampered": tampered, "missing": missing,
                "checked_at": time.time()}

    def paths(self) -> list[str]:
        with self._lock:
            return [original for original, _digest in self._canaries.values()]
