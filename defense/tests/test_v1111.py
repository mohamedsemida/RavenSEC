"""1.1.11: 1.1.10 VM regression -- attack renamed every Desktop file.

Protection log showed one plain DENY score=57, no conclusive
decision, and system-noise decisions (WebCache/Explorer/OneDrive
logs, score 38) flooding the single message worker. Fixes: a plain
DENY marks the process blocked, excluded OS cache/log noise takes a
fast path (classification on Win32-normalized paths), and rename
detection works with real driver event shapes including empty
rename targets.
"""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from ravensec_defense import driver_client
from ravensec_defense.config import DefenseConfig
from ravensec_defense.driver_client import driver_event_to_file_event
from ravensec_defense.engine import DefenseEngine
from ravensec_defense.models import Action, FileEvent, Operation, ProcessIdentity
from ravensec_defense.protocol import DriverEvent


def make_engine(tmp):
    root = Path(tmp) / "protected"
    root.mkdir(parents=True, exist_ok=True)
    config = DefenseConfig(state_dir=str(Path(tmp) / "state"),
                           protected_roots=[str(root)], mode="enforce")
    return DefenseEngine(config, enable_response=False), root


def actor(pid=8100):
    return ProcessIdentity(pid=pid, creation_time=4.0,
                           image_path="unknown.exe",
                           sha256=hashlib.sha256(b"unknown").hexdigest(),
                           signed=False)


class RawDriverEventTests(unittest.TestCase):
    def test_conclusive_from_raw_driver_shaped_events(self):
        # Events exactly as the minifilter sends them: operation codes,
        # NT device paths, rename target present. Packed and unpacked
        # through the wire protocol, converted by driver_client.
        with tempfile.TemporaryDirectory() as tmp:
            engine, _root = make_engine(tmp)
            who = actor(pid=8101)
            driver_client._identity_cache[8101] = who
            self.addCleanup(driver_client._identity_cache.pop, 8101, None)
            base = r"\Device\HarddiskVolume3\RavenSEC_Dummy\Desktop"
            decisions = []
            for i in range(4):
                name = f"sample_{i:03d}_report.docx"
                for op, target in (
                        (2, ""),  # WRITE
                        (3, base + "\\" + name + ".rvn_lockbit")):  # RENAME
                    raw = DriverEvent.unpack(DriverEvent(
                        request_id=i, process_id=8101, operation=op,
                        path=base + "\\" + name,
                        target_path=target).pack())
                    event = driver_event_to_file_event(
                        raw, policy=engine.policy)
                    decision = engine.decide(event, execute_response=False)
                    decisions.append(decision)
                    if decision.action.blocks_operation:
                        break
                if decisions[-1].action.blocks_operation:
                    break
            # Blocked by the second extension-changing rename.
            self.assertTrue(decisions[-1].action.blocks_operation)
            self.assertTrue(decisions[-1].risk.conclusive)
            self.assertGreaterEqual(decisions[-1].risk.score, 90)
            self.assertLessEqual(len(decisions), 4)

    def test_rename_with_empty_target_inferred_from_prior_mutation(self):
        # Driver rename-target extraction is best-effort; an empty
        # target must not blind the early conclusive rule when the
        # same process just mutated that exact file (impact pattern).
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            who = actor(pid=8102)
            files = []
            for i in range(4):
                path = root / f"document{i}.docx"
                path.write_bytes((f"original {i} " * 20).encode())
                files.append(path)
            decisions = []
            for path in files:
                decisions.append(engine.decide(FileEvent(
                    operation=Operation.WRITE, path=str(path), process=who),
                    execute_response=False))
                path.write_bytes(b"X" * 64)
                decisions.append(engine.decide(FileEvent(
                    operation=Operation.RENAME, path=str(path),
                    target_path="", process=who), execute_response=False))
                if decisions[-1].action.blocks_operation:
                    break
                os.replace(path, str(path) + ".rvn_lockbit")
            self.assertTrue(decisions[-1].action.blocks_operation)
            self.assertTrue(decisions[-1].risk.conclusive)
            self.assertEqual(list(root.glob("*.rvn_lockbit")), [])


class PlainDenyMarksBlockedTests(unittest.TestCase):
    def test_plain_deny_marks_blocked_benign_after_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            who = actor(pid=8103)
            files = []
            # 6 existing-file writes: elevated-mutation points. (Note
            # creation alone no longer counts toward mass mutation --
            # 1.1.14 counts existing files only, so the note itself
            # must not be what pushes the score over deny.)
            for i in range(6):
                path = root / f"document{i}.docx"
                path.write_bytes((f"original {i} " * 20).encode())
                files.append(path)
            for path in files:
                engine.decide(FileEvent(
                    operation=Operation.WRITE, path=str(path), process=who),
                    execute_response=False)
            # Ransom-note creation: score >= deny threshold but NOT
            # conclusive -- the exact shape of the one DENY score=57
            # that landed in the VM while the attack continued.
            note = root / "README_decrypt.txt"
            decision = engine.decide(FileEvent(
                operation=Operation.CREATE_WRITE, path=str(note),
                process=who), execute_response=False)
            self.assertEqual(decision.action, Action.DENY)
            self.assertFalse(decision.risk.conclusive)
            # Now marked blocked: every later mutation denied at once,
            # process left running (deny-only).
            denied = engine.decide(FileEvent(
                operation=Operation.WRITE, path=str(files[0]),
                process=who), execute_response=False)
            self.assertEqual(denied.action, Action.DENY)
            self.assertEqual(denied.risk.score, 100.0)
            # After cooldown expiry benign work from same process passes.
            reason, marked_at = engine._blocked_processes[who.key]
            engine._blocked_processes[who.key] = (
                reason,
                marked_at - engine.config.blocked_process_cooldown_seconds - 1)
            benign = engine.decide(FileEvent(
                operation=Operation.WRITE, path=str(files[0]),
                process=who), execute_response=False)
            self.assertFalse(benign.action.blocks_operation)


class NoiseFastPathTests(unittest.TestCase):
    NOISE = [
        r"C:\Users\u\AppData\Local\Microsoft\Windows\WebCache\V01.log",
        r"C:\Users\u\AppData\Local\Microsoft\Windows\Explorer\thumbcache_idx.db",
        r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
        r"C:\Users\u\AppData\Local\Microsoft\OneDrive\logs\Personal\SyncEngine.log",
    ]

    def test_excluded_noise_fast_path_no_telemetry_no_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, _root = make_engine(tmp)
            who = actor(pid=8104)
            for path in self.NOISE:
                classification = engine.policy.classify_path(path)
                self.assertTrue(classification.excluded, path)
                decision = engine.decide(FileEvent(
                    operation=Operation.WRITE, path=path, process=who),
                    execute_response=False)
                self.assertEqual(decision.action, Action.ALLOW, path)
                self.assertEqual(decision.risk.score, 0.0, path)
            # Noise never entered telemetry or snapshot tracking.
            self.assertEqual(engine.telemetry.stats(who.key).events, 0)
            self.assertNotIn(who.key, engine._tracked_snapshots)

    def test_driver_conversion_skips_identity_for_noise(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, _root = make_engine(tmp)
            driver_client._identity_cache.pop(8105, None)
            raw = DriverEvent(
                request_id=1, process_id=8105, operation=2,
                path=r"\Device\HarddiskVolume3\ProgramData\Microsoft"
                     r"\Search\Data\Applications\Windows\Windows.edb")
            # On Linux the NT->drive map is empty, so classification
            # relies on the excluded-marker match, which is
            # prefix-independent.
            event = driver_event_to_file_event(raw, policy=engine.policy)
            self.assertEqual(event.process.pid, 8105)
            self.assertNotIn(8105, driver_client._identity_cache)
            decision = engine.decide(event, execute_response=False)
            self.assertEqual(decision.action, Action.ALLOW)

    def test_unknown_mutation_outside_excluded_still_tracked(self):
        # 1.1.10 variant fix preserved: a .log outside protected roots
        # is still scored/tracked for an unknown process.
        with tempfile.TemporaryDirectory() as tmp:
            engine, _root = make_engine(tmp)
            lab = Path(tmp) / "lab"
            lab.mkdir()
            path = lab / "activity.log"
            path.write_bytes(b"log line " * 30)
            who = actor(pid=8106)
            engine.decide(FileEvent(
                operation=Operation.WRITE, path=str(path), process=who),
                execute_response=False)
            self.assertEqual(engine.telemetry.stats(who.key).mutations, 1)
            self.assertIn(who.key, engine._tracked_snapshots)


if __name__ == "__main__":
    unittest.main()
