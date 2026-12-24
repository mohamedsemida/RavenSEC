"""1.1.10: the first renamed variant must not survive auto-restore.

VM regression (1.1.9): LockBit protected, originals restored and
content-identical, but Verify SHA-256 failed on one extra file,
Backups/sample_005_activity.log.rvn_lockbit -- the first renamed
variant escaped tracking/sweep. Folder must be found unchanged.
"""
import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path

from ravensec_defense.config import DefenseConfig
from ravensec_defense.engine import DefenseEngine
from ravensec_defense.models import Action, FileEvent, Operation, ProcessIdentity


def make_engine(tmp):
    root = Path(tmp) / "protected"
    root.mkdir(parents=True, exist_ok=True)
    config = DefenseConfig(state_dir=str(Path(tmp) / "state"),
                           protected_roots=[str(root)], mode="enforce")
    return DefenseEngine(config, enable_response=False), root


def attacker(pid=7100):
    return ProcessIdentity(pid=pid, creation_time=3.0,
                           image_path="unknown.exe",
                           sha256=hashlib.sha256(b"unknown").hexdigest(),
                           signed=False)


def run_impact(engine, files, actor):
    """Modify+rename file by file until Defense blocks; return decisions."""
    decisions = []
    for path in files:
        write = engine.decide(FileEvent(
            operation=Operation.WRITE, path=str(path), process=actor),
            execute_response=False)
        decisions.append(write)
        if write.action.blocks_operation:
            break
        path.write_bytes(b"\x9f" * path.stat().st_size)
        target = str(path) + ".rvn_lockbit"
        rename = engine.decide(FileEvent(
            operation=Operation.RENAME, path=str(path),
            target_path=target, process=actor), execute_response=False)
        decisions.append(rename)
        if rename.action.blocks_operation:
            break
        os.replace(path, target)
    return decisions


class FirstVariantTests(unittest.TestCase):
    def test_first_renamed_variant_removed_non_sensitive_log(self):
        # .log files in a plain folder outside protected roots are not
        # sensitive/protected by classification -- exactly the shape
        # that escaped tracking in the VM.
        with tempfile.TemporaryDirectory() as tmp:
            engine, _root = make_engine(tmp)
            lab = Path(tmp) / "lab" / "Backups"
            lab.mkdir(parents=True)
            files = []
            for i in range(6):
                path = lab / f"sample_{i:03d}_activity.log"
                path.write_bytes((f"log line {i} " * 30).encode())
                files.append(path)
            before = {p: hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in files}
            decisions = run_impact(engine, files, attacker())
            self.assertTrue(decisions[-1].action.blocks_operation)
            self.assertEqual(decisions[-1].action, Action.DENY)  # deny-only
            # Zero renamed variants remain; originals hash-identical.
            self.assertEqual(list(lab.glob("*.rvn_lockbit")), [])
            for path, digest in before.items():
                self.assertTrue(path.exists(), path)
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(), digest)

    def test_sweep_removes_untracked_variant_preserves_old_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files = []
            for i in range(5):
                path = root / f"document{i}.docx"
                path.write_bytes((f"original {i} " * 20).encode())
                files.append(path)
            # Pre-existing user backup variant, old mtime: must survive.
            old_variant = root / "document0.docx.bak"
            old_variant.write_bytes(b"old user backup")
            old = time.time() - 86400
            os.utime(old_variant, (old, old))
            actor = attacker(pid=7200)
            # Attacker touches document0, and a variant appears without
            # a tracked rename pair (missed/untracked rename event).
            engine.decide(FileEvent(operation=Operation.WRITE,
                                    path=str(files[0]), process=actor),
                          execute_response=False)
            files[0].write_bytes(b"X" * 64)
            stray = root / "document0.docx.rvn_lockbit"
            stray.write_bytes(b"X" * 64)
            decisions = run_impact(engine, files[1:], actor)
            self.assertTrue(decisions[-1].action.blocks_operation)
            self.assertFalse(stray.exists())
            self.assertTrue(old_variant.exists())
            self.assertEqual(old_variant.read_bytes(), b"old user backup")

    def test_benign_still_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files = []
            for i in range(4):
                path = root / f"notes{i}.txt"
                path.write_text(f"note {i}\n", encoding="utf-8")
                files.append(path)
            actor = attacker(pid=7300)
            blocked = 0
            for path in files[:2]:
                d = engine.decide(FileEvent(
                    operation=Operation.WRITE, path=str(path), process=actor),
                    execute_response=False)
                blocked += bool(d.action.blocks_operation)
                path.write_text(path.read_text() + "normal edit\n")
            target = files[-1].with_name("notes3_reviewed.txt")
            d = engine.decide(FileEvent(
                operation=Operation.RENAME, path=str(files[-1]),
                target_path=str(target), process=actor),
                execute_response=False)
            blocked += bool(d.action.blocks_operation)
            os.replace(files[-1], target)
            self.assertEqual(blocked, 0)
            self.assertTrue(target.exists())


class BlockedCooldownTests(unittest.TestCase):
    def test_benign_same_process_passes_after_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files = []
            for i in range(6):
                path = root / f"document{i}.docx"
                path.write_bytes((f"original {i} " * 20).encode())
                files.append(path)
            actor = attacker(pid=7400)
            decisions = run_impact(engine, files, actor)
            self.assertTrue(decisions[-1].action.blocks_operation)
            # Immediately after: same process mutations denied (deny-only,
            # process left running).
            denied = engine.decide(FileEvent(
                operation=Operation.WRITE, path=str(files[-1]),
                process=actor), execute_response=False)
            self.assertEqual(denied.action, Action.DENY)
            # Cooldown expires (45 s default; backdate the mark instead
            # of sleeping): benign work from the SAME process passes.
            reason, marked_at = engine._blocked_processes[actor.key]
            engine._blocked_processes[actor.key] = (
                reason, marked_at
                - engine.config.blocked_process_cooldown_seconds - 1)
            blocked = 0
            for path in files[:2]:
                d = engine.decide(FileEvent(
                    operation=Operation.WRITE, path=str(path),
                    process=actor), execute_response=False)
                blocked += bool(d.action.blocks_operation)
                path.write_bytes(path.read_bytes() + b"\nNormal note.\n")
            target = files[-1].with_name("document5_reviewed.docx")
            d = engine.decide(FileEvent(
                operation=Operation.RENAME, path=str(files[-1]),
                target_path=str(target), process=actor),
                execute_response=False)
            blocked += bool(d.action.blocks_operation)
            os.replace(files[-1], target)
            self.assertEqual(blocked, 0)
            # Renewed attack after expiry re-blocks early on retained
            # history: conclusive by the first extension-changing rename.
            decisions = run_impact(engine, files[2:5], actor)
            self.assertTrue(decisions[-1].action.blocks_operation)
            self.assertTrue(decisions[-1].risk.conclusive)
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])


if __name__ == "__main__":
    unittest.main()
