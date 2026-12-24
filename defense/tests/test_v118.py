"""1.1.8: early conclusive detection, benign pass, NT path normalization,
and auto-restore leaving files unchanged (names and content)."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from ravensec_defense.config import DefenseConfig
from ravensec_defense.engine import DefenseEngine
from ravensec_defense.models import Action, FileEvent, Operation, ProcessIdentity
from ravensec_defense.paths import to_win32_path


def make_engine(tmp):
    root = Path(tmp) / "protected"
    root.mkdir(parents=True, exist_ok=True)
    config = DefenseConfig(state_dir=str(Path(tmp) / "state"),
                           protected_roots=[str(root)], mode="enforce")
    return DefenseEngine(config, enable_response=False), root


def attacker(pid=6100):
    return ProcessIdentity(pid=pid, creation_time=3.0,
                           image_path="unknown.exe",
                           sha256=hashlib.sha256(b"unknown").hexdigest(),
                           signed=False)


def make_files(root, count=10):
    files = []
    for i in range(count):
        folder = root / f"folder{i % 3}"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"document{i}.docx"
        path.write_bytes((f"original content {i} " * 20).encode())
        files.append(path)
    return files


class DevicePathTests(unittest.TestCase):
    def test_harddisk_volume_mapped_to_drive(self):
        mapping = {r"\device\harddiskvolume3": "C:",
                   r"\device\harddiskvolume5": "D:"}
        self.assertEqual(
            to_win32_path(r"\Device\HarddiskVolume3\Users\u\a.docx", mapping),
            r"C:\Users\u\a.docx")
        self.assertEqual(
            to_win32_path(r"\Device\HarddiskVolume5\Projects\b.txt", mapping),
            r"D:\Projects\b.txt")
        self.assertEqual(
            to_win32_path(r"\Device\HarddiskVolume3", mapping), "C:\\")

    def test_other_forms(self):
        self.assertEqual(to_win32_path(r"\??\C:\Users\u\a.txt", {}),
                         r"C:\Users\u\a.txt")
        self.assertEqual(to_win32_path(r"\\?\D:\x\y.txt", {}), r"D:\x\y.txt")
        self.assertEqual(
            to_win32_path(r"\Device\Mup\server\share\a.txt", {}),
            r"\\server\share\a.txt")
        # Unmapped device path passes through unchanged; plain paths too.
        self.assertEqual(
            to_win32_path(r"\Device\HarddiskVolume9\a.txt", {}),
            r"\Device\HarddiskVolume9\a.txt")
        self.assertEqual(to_win32_path("/home/u/a.txt", {}), "/home/u/a.txt")
        self.assertEqual(to_win32_path("", {}), "")


class EarlyDetectionAutoRestoreTests(unittest.TestCase):
    def test_lockbit_style_impact_blocked_early_files_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files = make_files(root)
            before = {p: hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in files}
            actor = attacker()
            decisions = []
            for path in files:
                write = engine.decide(FileEvent(
                    operation=Operation.WRITE, path=str(path), process=actor),
                    execute_response=False)
                decisions.append(write)
                if write.action.blocks_operation:
                    break
                path.write_bytes(b"\x9f" * path.stat().st_size)  # modify
                target = str(path) + ".rvn_lockbit"
                rename = engine.decide(FileEvent(
                    operation=Operation.RENAME, path=str(path),
                    target_path=target, process=actor),
                    execute_response=False)
                decisions.append(rename)
                if rename.action.blocks_operation:
                    break
                os.replace(path, target)
            conclusive = decisions[-1]
            self.assertTrue(conclusive.action.blocks_operation)
            self.assertTrue(conclusive.risk.conclusive)
            # Deny-only default (1.1.9): conclusive = DENY + process
            # marked blocked, never terminated.
            self.assertEqual(conclusive.action, Action.DENY)
            # Terminated by the second file's rename at the latest.
            renamed = list(root.rglob("*.rvn_lockbit"))
            self.assertLessEqual(len(renamed), 1)
            # Auto-restore (synchronous in harness mode) undid everything:
            # every original file is back with its original hash, and no
            # renamed variant remains.
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])
            for path, digest in before.items():
                self.assertTrue(path.exists(), path)
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(), digest)

    def test_benign_workload_passes_unblocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files = make_files(root, count=6)
            actor = attacker(pid=6200)  # same unknown identity as attacks
            blocked = 0

            def decide(op, path, target=""):
                nonlocal blocked
                d = engine.decide(FileEvent(
                    operation=op, path=str(path), target_path=str(target),
                    process=actor), execute_response=False)
                blocked += bool(d.action.blocks_operation)
                return d

            # Edit 2 files (backup copy first, like a normal user).
            for path in files[:2]:
                backup = root / "backup" / path.name
                backup.parent.mkdir(exist_ok=True)
                decide(Operation.CREATE_WRITE, backup)
                backup.write_bytes(path.read_bytes())
                decide(Operation.WRITE, path)
                path.write_bytes(path.read_bytes() + b"\nNormal note.\n")
            # Backup copies of 3 files into another folder.
            for path in files[:3]:
                out = root / "benign_backups" / path.name
                out.parent.mkdir(exist_ok=True)
                decide(Operation.CREATE_WRITE, out)
                out.write_bytes(path.read_bytes())
            # One archive creation.
            archive = root / "user_archive.zip"
            decide(Operation.CREATE_WRITE, archive)
            archive.write_bytes(b"PK\x03\x04 dummy")
            # One same-extension rename.
            source = files[-1]
            target = source.with_name(source.stem + "_reviewed" + source.suffix)
            decide(Operation.RENAME, source, target)
            os.replace(source, target)
            self.assertEqual(blocked, 0)

    def test_auto_restore_removes_note_and_restores_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files = make_files(root, count=4)
            actor = attacker(pid=6300)
            # Attacker creates a ransom note and deletes a file, then is
            # conclusively blocked on extension-changing renames.
            note = root / "HOW_TO_DECRYPT.txt"
            engine.decide(FileEvent(operation=Operation.CREATE_WRITE,
                                    path=str(note), process=actor),
                          execute_response=False)
            note.write_text("pay", encoding="utf-8")
            victim = files[0]
            original = victim.read_bytes()
            engine.decide(FileEvent(operation=Operation.DELETE,
                                    path=str(victim), process=actor),
                          execute_response=False)
            victim.unlink()
            for path in files[1:]:
                engine.decide(FileEvent(operation=Operation.WRITE,
                                        path=str(path), process=actor),
                              execute_response=False)
                path.write_bytes(b"X" * 64)
                target = str(path) + ".locked"
                d = engine.decide(FileEvent(
                    operation=Operation.RENAME, path=str(path),
                    target_path=target, process=actor),
                    execute_response=False)
                if d.action.blocks_operation:
                    break
                os.replace(path, target)
            self.assertFalse(note.exists())
            self.assertEqual(victim.read_bytes(), original)
            self.assertEqual(list(root.rglob("*.locked")), [])

    def test_self_restore_writes_never_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            target = root / "document0.docx"
            target.write_bytes(b"original")
            engine._restoring_paths.add(str(target).lower())
            try:
                decision = engine.decide(FileEvent(
                    operation=Operation.WRITE, path=str(target),
                    process=ProcessIdentity(pid=os.getpid(),
                                            creation_time=1.0,
                                            image_path="python.exe")),
                    execute_response=False)
            finally:
                engine._restoring_paths.clear()
            self.assertEqual(decision.action, Action.ALLOW)
            self.assertIn("auto-restore", decision.reason)


if __name__ == "__main__":
    unittest.main()
