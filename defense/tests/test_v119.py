"""1.1.9: snapshot failures and per-message engine errors must never
kill protection (1.1.8 VM crash: PermissionError hashing a backup copy
the simulator was still writing ended the minifilter message loop and
the attack completed unblocked)."""
import ctypes
import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ravensec_defense import vault as vault_module
from ravensec_defense.config import DefenseConfig
from ravensec_defense.driver_client import DriverClient
from ravensec_defense.engine import DefenseEngine
from ravensec_defense.models import (Action, Decision, FileEvent, Operation,
                                     ProcessIdentity, RiskAssessment,
                                     TrustLevel)
from ravensec_defense.protocol import DecisionReply, DriverEvent
from ravensec_defense.vault import SnapshotVault


def make_engine(tmp):
    root = Path(tmp) / "protected"
    root.mkdir(parents=True, exist_ok=True)
    config = DefenseConfig(state_dir=str(Path(tmp) / "state"),
                           protected_roots=[str(root)], mode="enforce")
    return DefenseEngine(config, enable_response=False), root


def actor(pid=7100):
    return ProcessIdentity(pid=pid, creation_time=3.0,
                           image_path="unknown.exe",
                           sha256=hashlib.sha256(b"unknown").hexdigest(),
                           signed=False)


class SnapshotBestEffortTests(unittest.TestCase):
    def test_vault_snapshot_permission_error_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = SnapshotVault(Path(tmp) / "vault",
                                  Path(tmp) / "quarantine")
            target = Path(tmp) / "document.docx"
            target.write_bytes(b"original content")
            with mock.patch.object(
                    vault_module, "sha256_file",
                    side_effect=PermissionError(13, "Permission denied")):
                self.assertIsNone(vault.snapshot_file(target))

    def test_decide_survives_snapshot_permission_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            target = root / "document.docx"
            target.write_bytes(b"original content " * 10)
            with mock.patch.object(
                    engine.vault, "snapshot_file",
                    side_effect=PermissionError(13, "Permission denied")):
                decision = engine.decide(FileEvent(
                    operation=Operation.WRITE, path=str(target),
                    process=actor()), execute_response=False)
            self.assertFalse(decision.action.blocks_operation)

    def test_process_created_file_is_not_snapshotted(self):
        # Backup/staging copies the process itself just created are not
        # originals; hashing them while still open for writing was the
        # exact 1.1.8 crash. They must be skipped, not snapshotted.
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            backup = root / "backup" / "sample_022_report.txt"
            backup.parent.mkdir(parents=True)
            who = actor()
            engine.decide(FileEvent(operation=Operation.CREATE_WRITE,
                                    path=str(backup), process=who),
                          execute_response=False)
            backup.write_bytes(b"copy in progress")
            with mock.patch.object(engine.vault, "snapshot_file") as snap:
                decision = engine.decide(FileEvent(
                    operation=Operation.WRITE, path=str(backup),
                    process=who), execute_response=False)
            snap.assert_not_called()
            self.assertFalse(decision.action.blocks_operation)


class _StubPolicy:
    def classify_path(self, path, target_path=""):
        sensitive = path.lower().endswith((".docx", ".txt"))
        return SimpleNamespace(sensitive=sensitive, protected=sensitive,
                               defense_owned=False)


class _StubEngine:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.policy = _StubPolicy()
        self.event_log = SimpleNamespace(append=lambda *a, **k: None)
        self.calls = 0

    def decide(self, event):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def make_client(engine):
    client = DriverClient.__new__(DriverClient)
    client.engine = engine
    client.port_name = r"\RavenSecDefensePort"
    client.errors = []
    client.on_error = client.errors.append
    client._stop = threading.Event()
    client._connected_event = threading.Event()
    client._thread = None
    client._handle = None
    client._handle_lock = threading.Lock()
    client.connected = True
    client.worker_count = 1
    return client


def allow_decision():
    return Decision(action=Action.ALLOW,
                    risk=RiskAssessment(score=0.0, indicators=[]),
                    trust=TrustLevel.UNKNOWN, reason="ok")


class MessageLoopResilienceTests(unittest.TestCase):
    def test_decide_safely_denies_sensitive_mutation_on_engine_error(self):
        client = make_client(_StubEngine([RuntimeError("boom")]))
        decision = client._decide_safely(FileEvent(
            operation=Operation.WRITE, path=r"C:\Users\u\document.docx",
            process=actor()))
        self.assertEqual(decision.action, Action.DENY)
        self.assertTrue(client.errors)

    def test_decide_safely_allows_nonsensitive_on_engine_error(self):
        client = make_client(_StubEngine([RuntimeError("boom")]))
        decision = client._decide_safely(FileEvent(
            operation=Operation.WRITE, path=r"C:\Temp\cache.tmp",
            process=actor()))
        self.assertEqual(decision.action, Action.ALLOW)

    def test_message_loop_survives_engine_exception(self):
        engine = _StubEngine([PermissionError(13, "Permission denied"),
                              allow_decision()])
        client = make_client(engine)
        messages = [
            DriverEvent(request_id=1, process_id=0,
                        operation=int(Operation.WRITE),
                        path=r"\Device\HarddiskVolume3\Users\u\document.docx"
                        ).pack(),
            DriverEvent(request_id=2, process_id=0,
                        operation=int(Operation.WRITE),
                        path=r"\Device\HarddiskVolume3\Temp\cache.tmp"
                        ).pack(),
        ]
        replies = []

        class FakeFltlib:
            def FilterGetMessage(self, handle, buffer, length, overlapped):
                if not messages:
                    client._stop.set()
                    return 1
                data = messages.pop(0)
                header = bytearray(16)
                header[8:16] = (len(replies) + 1).to_bytes(8, "little")
                ctypes.memmove(buffer, bytes(header) + data,
                               16 + len(data))
                return 0

            def FilterReplyMessage(self, handle, buffer, length):
                replies.append(buffer.raw[:length])
                return 0

        client._message_loop(FakeFltlib(), handle=object())
        # Both messages were answered: the first with the safe DENY
        # fallback, the second processed normally after the failure.
        self.assertEqual(engine.calls, 2)
        self.assertEqual(len(replies), 2)
        first = DecisionReply.unpack(replies[0][16:16 + 40])
        second = DecisionReply.unpack(replies[1][16:16 + 40])
        self.assertEqual(first.action, int(Action.DENY))
        self.assertEqual(second.action, int(Action.ALLOW))


if __name__ == "__main__":
    unittest.main()


class DenyOnlyConclusiveTests(unittest.TestCase):
    def test_conclusive_process_denied_not_terminated_files_unchanged(self):
        # Mohamed's requirement: the simulator GUI must stay open.
        # Conclusive behavior denies operations and marks the process
        # blocked; terminate/suspend/quarantine never execute.
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            engine.enable_response = True  # real response path armed
            files = []
            for i in range(6):
                folder = root / f"folder{i % 2}"
                folder.mkdir(parents=True, exist_ok=True)
                path = folder / f"document{i}.docx"
                path.write_bytes((f"original {i} " * 20).encode())
                files.append(path)
            before = {p: hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in files}
            who = actor(pid=7200)
            with mock.patch(
                    "ravensec_defense.engine.terminate_tree") as terminate, \
                    mock.patch(
                        "ravensec_defense.engine.suspend_tree") as suspend:
                conclusive = None
                for path in files:
                    write = engine.decide(FileEvent(
                        operation=Operation.WRITE, path=str(path),
                        process=who))
                    if write.action.blocks_operation:
                        conclusive = write
                        break
                    path.write_bytes(b"\x9f" * path.stat().st_size)
                    target = str(path) + ".rvn_lockbit"
                    rename = engine.decide(FileEvent(
                        operation=Operation.RENAME, path=str(path),
                        target_path=target, process=who))
                    if rename.action.blocks_operation:
                        conclusive = rename
                        break
                    Path(target).write_bytes(path.read_bytes())
                    path.unlink()
                self.assertIsNotNone(conclusive)
                self.assertEqual(conclusive.action, Action.DENY)
                self.assertTrue(conclusive.risk.conclusive)
                terminate.assert_not_called()
                suspend.assert_not_called()
                # Process stays alive: non-mutating ops still allowed,
                # every subsequent mutation denied immediately.
                read = engine.decide(FileEvent(
                    operation=Operation.CREATE_READ, path=str(files[-1]),
                    process=who))
                self.assertFalse(read.action.blocks_operation)
                for path in files:
                    again = engine.decide(FileEvent(
                        operation=Operation.WRITE, path=str(path),
                        process=who))
                    self.assertEqual(again.action, Action.DENY)
                    self.assertIn("process blocked", again.reason)
                terminate.assert_not_called()
                suspend.assert_not_called()
            engine.wait_auto_restores(timeout=10)
            # Auto-restore returned touched files unchanged, no renamed
            # variants remain, even though the process stayed alive.
            self.assertEqual(list(root.rglob("*.rvn_lockbit")), [])
            for path, digest in before.items():
                self.assertTrue(path.exists(), path)
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(), digest)
