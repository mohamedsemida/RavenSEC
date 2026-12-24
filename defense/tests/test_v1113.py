"""1.1.13: benign after attack denied in VM (1.1.12).

LockBit blocked conclusively, Verify passed, but BENIGN from the same
GUI process scored 48-53 then DENY 63 on a backup copy, even minutes
later. With never-THROTTLE-on-wire every benign event now reaches
scoring: repeated writes to one archive/log file counted as raw
"mass mutation", plus staging/many-extensions/many-directories points
from ordinary backup+archive work, crossed deny=55. Mass mutation
must be measured in distinct files, not write events.
"""
import hashlib
import tempfile
import time
import unittest
from pathlib import Path

from ravensec_defense.config import DefenseConfig
from ravensec_defense.engine import DefenseEngine
from ravensec_defense.models import FileEvent, Operation, ProcessIdentity


def make_engine(tmp):
    root = Path(tmp) / "RavenSEC_Dummy"
    root.mkdir(parents=True, exist_ok=True)
    config = DefenseConfig(state_dir=str(Path(tmp) / "state"),
                           protected_roots=[str(root)], mode="enforce")
    return DefenseEngine(config, enable_response=False), root


def actor(pid=8300):
    return ProcessIdentity(pid=pid, creation_time=5.0,
                           image_path="python.exe",
                           sha256=hashlib.sha256(b"sim").hexdigest(),
                           signed=False)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class BenignAfterAttackTests(unittest.TestCase):
    def _lab(self, tmp, root):
        files = []
        for folder in ("Documents", "Finance", "Projects", "Desktop",
                       "Backups"):
            (root / folder).mkdir(parents=True, exist_ok=True)
            for i, ext in enumerate(
                    ("txt", "csv", "ini", "log", "jpg", "dat", "md", "xml")):
                path = root / folder / f"sample_{i:03d}_file.{ext}"
                path.write_bytes((f"original {folder} {i} " * 40).encode())
                files.append(path)
        ws = Path(tmp) / "RavenSEC_Workspace" / "runs" / "run1"
        ws.mkdir(parents=True)
        return files, ws

    def _attack(self, engine, who, files, ws):
        blocked = 0
        for path in files:
            backup = ws / "backup" / path.parent.name / path.name
            backup.parent.mkdir(parents=True, exist_ok=True)
            if not engine.decide(FileEvent(
                    Operation.CREATE_WRITE, str(backup), who),
                    execute_response=False).action.blocks_operation:
                backup.write_bytes(path.read_bytes())
            if engine.decide(FileEvent(
                    Operation.WRITE, str(path), who),
                    execute_response=False).action.blocks_operation:
                blocked += 1
                continue
            path.write_bytes(b"X" * 512)
            if engine.decide(FileEvent(
                    Operation.RENAME, str(path), who,
                    target_path=str(path) + ".rvn_lockbit"),
                    execute_response=False).action.blocks_operation:
                blocked += 1
                continue
            path.rename(str(path) + ".rvn_lockbit")
        return blocked

    def _benign(self, engine, who, files, ws):
        """Simulator benign shape: reads, 2 edits, 5 backup copies,
        one archive with many writes to the same zip, same-ext rename,
        ground-truth/events writes. Returns blocked count."""
        blocked = 0

        def decide(op, path, target=""):
            nonlocal blocked
            d = engine.decide(FileEvent(op, str(path), who,
                                        target_path=str(target)),
                              execute_response=False)
            if d.action.blocks_operation:
                blocked += 1
            return d

        for path in files[:12]:
            decide(Operation.CREATE_READ, path)
        for path in files[:2]:
            if not decide(Operation.WRITE, path).action.blocks_operation:
                with open(path, "a") as fh:
                    fh.write("\nbenign edit\n")
        for path in files[2:7]:
            backup = ws / "backup" / path.parent.name / path.name
            backup.parent.mkdir(parents=True, exist_ok=True)
            if not decide(Operation.CREATE_WRITE,
                          backup).action.blocks_operation:
                backup.write_bytes(path.read_bytes())
        archive = ws / "benign_user_archive.zip"
        for _ in range(40):  # zipfile writes per member/chunk
            decide(Operation.WRITE, archive)
        renamed = files[7].with_name(files[7].stem + "_renamed"
                                     + files[7].suffix)
        if not decide(Operation.RENAME, files[7],
                      renamed).action.blocks_operation:
            files[7].rename(renamed)
            renamed.rename(files[7])
        for name in ("ground_truth.jsonl", "events.jsonl",
                     "summary.txt"):
            for _ in range(6):
                decide(Operation.WRITE, ws / name)
        return blocked

    def test_attack_benign_cooldown_benign_attack(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files, ws = self._lab(tmp, root)
            originals = {str(p): sha(p) for p in files}
            who = actor()

            self.assertGreater(self._attack(engine, who, files, ws), 0)
            # Folder unchanged after auto-restore.
            for path in files:
                self.assertTrue(path.exists(), path)
                self.assertEqual(sha(path), originals[str(path)])
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])

            # Benign during cooldown: denied (process still marked).
            probe = engine.decide(
                FileEvent(Operation.WRITE, str(ws / "ground_truth.jsonl"),
                          who), execute_response=False)
            self.assertTrue(probe.action.blocks_operation)

            # Wait past cooldown (mock clock: backdate the mark).
            with engine._lock:
                reason, marked = engine._blocked_processes[who.key]
                engine._blocked_processes[who.key] = (
                    reason, marked - engine.config
                    .blocked_process_cooldown_seconds - 60)

            # Benign now completes with zero blocked.
            self.assertEqual(self._benign(engine, who, files, ws), 0)

            # Renewed attack still conclusively denied early.
            self.assertGreater(self._attack(engine, who, files, ws), 0)
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])

    def test_benign_alone_zero_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files, ws = self._lab(tmp, root)
            self.assertEqual(
                self._benign(engine, actor(pid=8301), files, ws), 0)


if __name__ == "__main__":
    unittest.main()
