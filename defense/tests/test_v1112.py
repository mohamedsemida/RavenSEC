"""1.1.12: 1.1.11 VM failure -- LockBit completed, files_blocked_by_os=0.

Protection log showed only ~10 decision lines, all action=2 throttle
score 38-47, no DENY, no conclusive. Root cause: the minifilter
caches a THROTTLE decision per process for 5 s
(RS_AUTO_THROTTLE_CACHE_TTL_SECONDS) and applies it locally to every
later operation -- including renames -- without asking the service,
so telemetry never accumulated and the conclusive rule never fired.
Fix: never reply THROTTLE to the driver (MONITOR on the wire), take
fsync/snapshot-index/telemetry-rescan costs off the reply path, and
add a conclusive rule on distinct sensitive-file mutations (signals
that demonstrably arrive even if rename events are lost).
"""
import hashlib
import os
import statistics
import tempfile
import time
import unittest
from pathlib import Path

from ravensec_defense.config import DefenseConfig
from ravensec_defense.driver_client import reply_action
from ravensec_defense.engine import DefenseEngine
from ravensec_defense.models import (Action, Decision, FileEvent, Operation,
                                     ProcessIdentity, RiskAssessment,
                                     TrustLevel)


def make_engine(tmp):
    root = Path(tmp) / "RavenSEC_Dummy"
    root.mkdir(parents=True, exist_ok=True)
    config = DefenseConfig(state_dir=str(Path(tmp) / "state"),
                           protected_roots=[str(root)], mode="enforce")
    return DefenseEngine(config, enable_response=False), root


def actor(pid=8200):
    return ProcessIdentity(pid=pid, creation_time=5.0,
                           image_path="python.exe",
                           sha256=hashlib.sha256(b"sim").hexdigest(),
                           signed=False)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ThrottleReplyTests(unittest.TestCase):
    def test_throttle_never_sent_to_driver(self):
        # A THROTTLE reply is cached by the driver for 5 s and applied
        # locally to all later ops (renames included), blinding the
        # service. On the wire it must be MONITOR.
        for action in Action:
            decision = Decision(action=action,
                                risk=RiskAssessment(score=40.0),
                                trust=TrustLevel.UNKNOWN, reason="t")
            wire = reply_action(decision)
            self.assertIsNot(wire, Action.THROTTLE)
            if action is Action.THROTTLE:
                self.assertIs(wire, Action.MONITOR)
            else:
                self.assertIs(wire, action)


class BurstReplayTests(unittest.TestCase):
    def _lab(self, tmp, root):
        files = []
        for folder in ("Documents", "Finance", "Projects", "Desktop",
                       "Backups"):
            (root / folder).mkdir(parents=True, exist_ok=True)
            for i in range(8):
                path = root / folder / f"sample_{i:03d}_report.txt"
                path.write_bytes((f"original {folder} {i} " * 40).encode())
                files.append(path)
        ws = Path(tmp) / "RavenSEC_Workspace" / "runs" / "run1"
        ws.mkdir(parents=True)
        return files, ws

    def test_lockbit_burst_blocked_early_files_unchanged_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files, ws = self._lab(tmp, root)
            originals = {str(p): sha(p) for p in files}
            who = actor()
            gt = ws / "ground_truth.jsonl"
            gt.write_text("")
            latencies = []
            blocked_at_file = None

            def decide(event):
                start = time.perf_counter()
                decision = engine.decide(event, execute_response=False)
                latencies.append((time.perf_counter() - start) * 1000)
                # The wire reply must never be THROTTLE (driver cache).
                self.assertIsNot(reply_action(decision), Action.THROTTLE)
                return decision

            for index, path in enumerate(files):
                backup = ws / "backup" / path.parent.name / path.name
                backup.parent.mkdir(parents=True, exist_ok=True)
                if not decide(FileEvent(
                        Operation.CREATE_WRITE, str(backup),
                        who)).action.blocks_operation:
                    backup.write_bytes(path.read_bytes())
                decide(FileEvent(Operation.WRITE, str(gt), who))
                if decide(FileEvent(
                        Operation.WRITE, str(path),
                        who)).action.blocks_operation:
                    if blocked_at_file is None:
                        blocked_at_file = index
                    continue
                path.write_bytes(b"X" * 512)  # simulated encryption
                if decide(FileEvent(
                        Operation.RENAME, str(path), who,
                        target_path=str(path) + ".rvn_lockbit")
                        ).action.blocks_operation:
                    if blocked_at_file is None:
                        blocked_at_file = index
                    continue
                os.replace(path, str(path) + ".rvn_lockbit")
                decide(FileEvent(Operation.WRITE, str(gt), who))

            self.assertIsNotNone(blocked_at_file)
            self.assertLessEqual(blocked_at_file, 6)
            # Auto-restore (synchronous in harness) returned every
            # touched file; no renamed variants anywhere.
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])
            for path, digest in originals.items():
                self.assertEqual(sha(path), digest, path)
            latencies.sort()
            p95 = latencies[int(0.95 * (len(latencies) - 1))]
            self.assertLess(p95, 50.0, f"p95 decide latency {p95:.2f} ms")

    def test_burst_without_rename_events_still_conclusive(self):
        # Rename events lost entirely: distinct sensitive mutations
        # alone must still conclusively block, early.
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files, ws = self._lab(tmp, root)
            who = actor(pid=8201)
            gt = ws / "ground_truth.jsonl"
            gt.write_text("")
            blocked_at_file = None
            for index, path in enumerate(files):
                backup = ws / "backup" / path.parent.name / path.name
                backup.parent.mkdir(parents=True, exist_ok=True)
                backup.write_bytes(path.read_bytes())
                for event in (
                        FileEvent(Operation.CREATE_WRITE, str(backup), who),
                        FileEvent(Operation.WRITE, str(gt), who),
                        FileEvent(Operation.WRITE, str(path), who)):
                    if engine.decide(event, execute_response=False
                                     ).action.blocks_operation:
                        blocked_at_file = index
                        break
                if blocked_at_file is not None:
                    break
            self.assertIsNotNone(blocked_at_file)
            self.assertLessEqual(blocked_at_file, 8)

    def test_benign_sequence_passes_zero_blocked(self):
        # Simulator benign shape: 2 edits, 5 backup copies, 1 archive,
        # 1 same-extension rename, ground-truth writes throughout.
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            files, ws = self._lab(tmp, root)
            who = actor(pid=8202)
            gt = ws / "ground_truth.jsonl"
            gt.write_text("")
            subset = files[:5]
            events = []
            for path in subset[:2]:
                events.append(FileEvent(Operation.WRITE, str(path), who))
                events.append(FileEvent(Operation.WRITE, str(gt), who))
            for path in subset:
                backup = ws / "benign_backups" / path.name
                events.append(FileEvent(
                    Operation.CREATE_WRITE, str(backup), who))
                events.append(FileEvent(Operation.WRITE, str(gt), who))
            events.append(FileEvent(
                Operation.CREATE_WRITE, str(ws / "benign_user_archive.zip"),
                who))
            events.append(FileEvent(Operation.WRITE, str(gt), who))
            renamed = subset[0].with_name(subset[0].stem + "_renamed.txt")
            events.append(FileEvent(
                Operation.RENAME, str(subset[0]), who,
                target_path=str(renamed)))
            events.append(FileEvent(Operation.WRITE, str(gt), who))
            decisions = [engine.decide(e, execute_response=False)
                         for e in events]
            self.assertEqual(
                [d for d in decisions if d.action.blocks_operation], [])


if __name__ == "__main__":
    unittest.main()
