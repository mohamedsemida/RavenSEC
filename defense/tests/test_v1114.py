"""1.1.14: conclusive burst fired during benign work in VM (1.1.13).

LockBit blocked, Verify passed 37/37, but BENIGN from the same GUI
process after >2 min scored action=1 score=23 on archive writes and
then action=3 score=90 (conclusive floor) on
RavenSEC_Dummy/Backups/sample_025_config.ini -- the final
same-extension rename. The distinct-sensitive burst counted backup
copy destinations, the archive and logs as distinct sensitive
mutations and reached 12. Conclusive burst must require mutation of
files that already existed; creations (copies/archive/logs) and
archive reads must not count.
"""
import hashlib
import tempfile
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


def actor(pid=8400):
    return ProcessIdentity(pid=pid, creation_time=5.0,
                           image_path="python.exe",
                           sha256=hashlib.sha256(b"sim").hexdigest(),
                           signed=False)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class BenignCreationsNotBurstTests(unittest.TestCase):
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
        # The exact file the VM conclusive fired on.
        victim = root / "Backups" / "sample_025_config.ini"
        victim.write_bytes(b"[config]\noriginal\n" * 20)
        ws = Path(tmp) / "RavenSEC_Workspace" / "runs" / "BENIGN-001-V1"
        ws.mkdir(parents=True)
        return files, victim, ws

    def _benign(self, engine, who, files, victim, ws):
        """Exact simulator benign shape, driver-shaped events
        (CREATE_WRITE + WRITE per open, CREATE_READ per read):
        ground-truth/events logs, 2 edits each preceded by a backup
        copy, 3 backup copies, archive reading >=20 files with many
        zip writes, same-extension rename of the Backups .ini
        preceded by its backup copy, summary write.
        Returns (blocked, max_score, any_conclusive)."""
        blocked = 0
        max_score = 0.0
        conclusive = False

        def decide(op, path, target=""):
            nonlocal blocked, max_score, conclusive
            d = engine.decide(FileEvent(op, str(path), who,
                                        target_path=str(target)),
                              execute_response=False)
            blocked += bool(d.action.blocks_operation)
            max_score = max(max_score, d.risk.score)
            conclusive = conclusive or d.risk.conclusive
            return d

        def create(path, data=b"{}\n"):
            if not decide(Operation.CREATE_WRITE, path).action.blocks_operation:
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                Path(path).write_bytes(data)
                decide(Operation.WRITE, path)

        for name in ("ground_truth.jsonl", "events.jsonl",
                     "event_collection.jsonl"):
            create(ws / name)
        subset = files[:5]
        for path in subset[:2]:  # edits, backup copy first
            backup = ws / "backup" / path.parent.name / path.name
            decide(Operation.CREATE_READ, path)
            create(backup, path.read_bytes())
            decide(Operation.CREATE_READ, path)
            if not decide(Operation.CREATE_WRITE,
                          path).action.blocks_operation:
                with open(path, "a") as fh:
                    fh.write("\n# Normal user note added.\n")
                decide(Operation.WRITE, path)
        for path in subset[:3]:  # backup copies
            decide(Operation.CREATE_READ, path)
            create(ws / "benign_backups" / path.name, path.read_bytes())
        archive = ws / "benign_user_archive.zip"
        create(archive, b"PK")
        for path in files[:25]:  # archive reads >= 20 files
            decide(Operation.CREATE_READ, path)
            with open(archive, "ab") as fh:
                fh.write(b"x" * 100)
            decide(Operation.WRITE, archive)
        # Same-extension rename, backup copy first (VM score=90 here).
        backup = ws / "backup" / "Backups" / victim.name
        decide(Operation.CREATE_READ, victim)
        create(backup, victim.read_bytes())
        renamed = victim.with_name(victim.stem + "_reviewed" + victim.suffix)
        if not decide(Operation.RENAME, victim,
                      renamed).action.blocks_operation:
            victim.rename(renamed)
            renamed.rename(victim)  # restore for later assertions
        create(ws / "summary.txt", b"benign summary\n")
        return blocked, max_score, conclusive

    def _attack(self, engine, who, files, ws):
        """LockBit shape: backup copy, modify, extension rename.
        Returns index of first blocked file."""
        for index, path in enumerate(files):
            backup = ws / "backup" / path.parent.name / path.name
            backup.parent.mkdir(parents=True, exist_ok=True)
            if not engine.decide(FileEvent(
                    Operation.CREATE_WRITE, str(backup), who),
                    execute_response=False).action.blocks_operation:
                backup.write_bytes(path.read_bytes())
            if engine.decide(FileEvent(
                    Operation.WRITE, str(path), who),
                    execute_response=False).action.blocks_operation:
                return index
            path.write_bytes(b"X" * 512)
            if engine.decide(FileEvent(
                    Operation.RENAME, str(path), who,
                    target_path=str(path) + ".rvn_lockbit"),
                    execute_response=False).action.blocks_operation:
                return index
            path.rename(str(path) + ".rvn_lockbit")
        return len(files)

    def test_benign_exact_shape_no_conclusive_below_deny(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files, victim, ws = self._lab(tmp, root)
            blocked, max_score, conclusive = self._benign(
                engine, actor(), files, victim, ws)
            self.assertEqual(blocked, 0)
            self.assertFalse(conclusive)
            self.assertLess(max_score, engine.config.deny_threshold)

    def test_attack_still_conclusive_early_folder_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files, victim, ws = self._lab(tmp, root)
            originals = {str(p): sha(p) for p in files}
            first_blocked = self._attack(engine, actor(), files, ws)
            self.assertLessEqual(first_blocked, 2)
            for path in files:
                self.assertTrue(path.exists(), path)
                self.assertEqual(sha(path), originals[str(path)])
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])

    def test_benign_after_attack_cooldown_then_attack_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files, victim, ws = self._lab(tmp, root)
            who = actor()
            self.assertLessEqual(self._attack(engine, who, files, ws), 2)
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])
            with engine._lock:
                reason, marked = engine._blocked_processes[who.key]
                engine._blocked_processes[who.key] = (
                    reason, marked - engine.config
                    .blocked_process_cooldown_seconds - 60)
            blocked, max_score, conclusive = self._benign(
                engine, who, files, victim, ws)
            self.assertEqual(blocked, 0)
            self.assertFalse(conclusive)
            self.assertLess(max_score, engine.config.deny_threshold)
            self.assertLessEqual(self._attack(engine, who, files, ws), 2)
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])


if __name__ == "__main__":
    unittest.main()
