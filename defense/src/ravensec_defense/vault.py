"""Content-addressed snapshot vault, quarantine, and verified restore.

Objects are stored by SHA-256, so identical file versions are deduplicated.
Every restore re-hashes the stored object before writing and re-hashes the
destination afterwards; a mismatch aborts instead of writing bad data.
Snapshot ids and object names are validated as hex digests, which makes
path traversal through the API impossible.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SNAPSHOT_ID = re.compile(r"^[0-9a-f]{32}$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class SnapshotRecord:
    snapshot_id: str
    original_path: str
    sha256: str
    size: int
    created_at: float
    reason: str = "copy_on_write"
    pinned: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


class VaultError(RuntimeError):
    pass


class SnapshotVault:
    def __init__(self, vault_dir: str | Path, quarantine_dir: str | Path,
                 capacity_bytes: int = 10 * 1024 ** 3,
                 max_file_bytes: int = 512 * 1024 * 1024):
        self.vault_dir = Path(vault_dir)
        self.objects_dir = self.vault_dir / "objects"
        self.quarantine_dir = Path(quarantine_dir)
        self.capacity_bytes = int(capacity_bytes)
        self.max_file_bytes = int(max_file_bytes)
        self._index_path = self.vault_dir / "index.json"
        self._lock = threading.Lock()
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self._records: dict[str, SnapshotRecord] = {}
        self._index_dirty = 0
        self._index_saved_at = 0.0
        self._approx_bytes = 0
        self._load_index()
        self._approx_bytes = self.total_bytes()

    # -- index ----------------------------------------------------------
    def _load_index(self) -> None:
        try:
            data = json.loads(self._index_path.read_text(encoding="utf-8"))
            for item in data.get("snapshots", []):
                record = SnapshotRecord(**item)
                if _SNAPSHOT_ID.match(record.snapshot_id) and _HEX64.match(record.sha256):
                    self._records[record.snapshot_id] = record
        except (OSError, ValueError, TypeError):
            self._records = {}

    def _save_index_locked(self) -> None:
        payload = {"snapshots": [r.to_dict() for r in self._records.values()]}
        tmp = self._index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self._index_path)

    def _object_path(self, digest: str) -> Path:
        if not _HEX64.match(digest):
            raise VaultError("invalid object digest")
        return self.objects_dir / digest[:2] / digest

    # -- snapshot / restore ---------------------------------------------
    def snapshot_file(self, path: str | Path, reason: str = "copy_on_write") -> SnapshotRecord | None:
        """Best-effort copy-on-write snapshot.

        Snapshotting must NEVER break a protection decision: the source
        may be locked by the process writing it (sharing violation ->
        PermissionError on Windows), may vanish mid-hash, or the vault
        may be unwritable. Any failure returns None; the decision that
        triggered the snapshot proceeds without it.
        """
        try:
            return self._snapshot_file_inner(path, reason)
        except (OSError, VaultError):
            return None

    def _snapshot_file_inner(self, path: str | Path,
                             reason: str) -> SnapshotRecord | None:
        source = Path(path)
        try:
            size = source.stat().st_size
        except OSError:
            return None
        if size > self.max_file_bytes or not source.is_file():
            return None
        # Copy first, hash the copy once. The old path hashed the
        # source, copied it, then hashed the copy again, rewrote the
        # whole JSON index, and scanned every record in prune() -- all
        # on the single driver message worker, inside the driver's
        # 2 s decision window, for every first-touched file. The
        # pre-write event means the attacker has not written yet, so
        # the copy is the original; its hash names the object.
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.objects_dir / f".snap-{uuid.uuid4().hex}.tmp"
        try:
            shutil.copyfile(source, tmp)
            digest = sha256_file(tmp)
            destination = self._object_path(digest)
            with self._lock:
                if destination.exists():
                    tmp.unlink(missing_ok=True)
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(tmp, destination)
                    try:
                        os.chmod(destination, 0o400)
                    except OSError:
                        pass
                record = SnapshotRecord(uuid.uuid4().hex, str(source),
                                        digest, size, time.time(), reason)
                self._records[record.snapshot_id] = record
                self._approx_bytes += size
                # Index persistence is batched: in-memory records are
                # authoritative for auto-restore; the JSON index only
                # needs to survive a restart approximately.
                self._index_dirty += 1
                if (self._index_dirty >= 25
                        or time.time() - self._index_saved_at >= 2.0):
                    self._save_index_locked()
                    self._index_dirty = 0
                    self._index_saved_at = time.time()
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        if self._approx_bytes > self.capacity_bytes:
            self.prune()
            self._approx_bytes = self.total_bytes()
        return record

    def flush_index(self) -> None:
        with self._lock:
            if self._index_dirty:
                self._save_index_locked()
                self._index_dirty = 0
                self._index_saved_at = time.time()

    def list_snapshots(self, limit: int = 200) -> list[dict]:
        with self._lock:
            records = sorted(self._records.values(), key=lambda r: r.created_at,
                             reverse=True)[: max(1, min(limit, 1000))]
            return [r.to_dict() for r in records]

    def get(self, snapshot_id: str) -> SnapshotRecord:
        if not _SNAPSHOT_ID.match(snapshot_id or ""):
            raise VaultError("invalid snapshot id")
        with self._lock:
            record = self._records.get(snapshot_id)
        if record is None:
            raise VaultError("snapshot not found")
        return record

    def restore(self, snapshot_id: str, destination: str | Path | None = None) -> dict:
        record = self.get(snapshot_id)
        obj = self._object_path(record.sha256)
        if not obj.exists() or sha256_file(obj) != record.sha256:
            raise VaultError("stored snapshot object is missing or corrupt")
        target = Path(destination) if destination else Path(record.original_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".ravensec-restore.tmp")
        shutil.copyfile(obj, tmp)
        if sha256_file(tmp) != record.sha256:
            tmp.unlink(missing_ok=True)
            raise VaultError("restore copy failed integrity check")
        os.replace(tmp, target)
        verified = sha256_file(target) == record.sha256
        if not verified:
            raise VaultError("restored file failed verification")
        return {"snapshot_id": snapshot_id, "restored_to": str(target),
                "sha256": record.sha256, "size": record.size, "verified": True}

    # -- quarantine -------------------------------------------------------
    def quarantine_file(self, path: str | Path) -> dict:
        source = Path(path)
        if not source.is_file():
            raise VaultError("quarantine source is not a file")
        digest = sha256_file(source)
        stamp = time.strftime("%Y%m%d%H%M%S")
        destination = self.quarantine_dir / f"{stamp}-{digest[:16]}-{source.name}.quarantined"
        counter = 0
        while destination.exists():
            counter += 1
            destination = self.quarantine_dir / \
                f"{stamp}-{digest[:16]}-{counter}-{source.name}.quarantined"
        shutil.move(str(source), str(destination))
        meta = {"original_path": str(source), "quarantine_path": str(destination),
                "sha256": digest, "quarantined_at": time.time()}
        destination.with_suffix(destination.suffix + ".json").write_text(
            json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    # -- capacity ---------------------------------------------------------
    def total_bytes(self) -> int:
        seen: dict[str, int] = {}
        with self._lock:
            for record in self._records.values():
                seen[record.sha256] = record.size
        return sum(seen.values())

    def prune(self) -> dict:
        """Drop oldest unpinned snapshots until within capacity."""
        removed = 0
        with self._lock:
            while self._total_locked() > self.capacity_bytes:
                candidates = [r for r in self._records.values() if not r.pinned]
                if not candidates:
                    break
                oldest = min(candidates, key=lambda r: r.created_at)
                del self._records[oldest.snapshot_id]
                removed += 1
                if not any(r.sha256 == oldest.sha256 for r in self._records.values()):
                    obj = self._object_path(oldest.sha256)
                    try:
                        os.chmod(obj, 0o600)
                    except OSError:
                        pass
                    obj.unlink(missing_ok=True)
            if removed:
                self._save_index_locked()
            return {"removed": removed, "total_bytes": self._total_locked(),
                    "capacity_bytes": self.capacity_bytes}

    def _total_locked(self) -> int:
        seen: dict[str, int] = {}
        for record in self._records.values():
            seen[record.sha256] = record.size
        return sum(seen.values())
