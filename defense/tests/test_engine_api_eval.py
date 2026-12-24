import hashlib
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from ravensec_defense.api import DefenseAPIServer
from ravensec_defense.config import DefenseConfig
from ravensec_defense.engine import DefenseEngine
from ravensec_defense.evaluation import run_evaluation
from ravensec_defense.fallback import PollingMonitor
from ravensec_defense.models import Action, FileEvent, Operation, ProcessIdentity
from ravensec_defense.process_identity import get_process_identity


def make_engine(tmp: str, **overrides) -> tuple[DefenseEngine, Path]:
    root = Path(tmp) / "protected"
    root.mkdir(parents=True, exist_ok=True)
    config = DefenseConfig(state_dir=str(Path(tmp) / "state"),
                           protected_roots=[str(root)], **overrides)
    return DefenseEngine(config, enable_response=False), root


def attacker(pid=900):
    return ProcessIdentity(pid=pid, creation_time=3.0,
                           image_path=r"C:\Temp\unknown.exe",
                           sha256="e" * 64, signed=False)


class EngineTests(unittest.TestCase):
    def test_benign_trusted_and_single_unknown_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            doc = root / "a.docx"
            doc.write_bytes(b"content")
            editor = ProcessIdentity(pid=800, creation_time=1.0,
                                     image_path=r"C:\Tools\editor.exe",
                                     sha256="a" * 64, publisher="Example",
                                     signed=True)
            engine.add_allowlist(editor.image_path, editor.sha256, "Example")
            decision = engine.decide(FileEvent(Operation.WRITE, str(doc), editor),
                                     execute_response=False)
            self.assertIs(decision.action, Action.ALLOW)
            unknown = engine.decide(
                FileEvent(Operation.WRITE, str(doc), attacker()),
                execute_response=False)
            self.assertFalse(unknown.action.blocks_operation)
            self.assertTrue(unknown.snapshot_id)  # copy-on-write happened

    def test_mass_modification_eventually_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp, mass_mutation_threshold=15)
            actions = []
            for i in range(40):
                path = root / f"d{i % 6}" / f"f{i}.docx"
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b"data" * 20)
                decision = engine.decide(FileEvent(
                    Operation.WRITE, str(path), attacker(),
                    entropy_before=4.0, entropy_after=7.95), execute_response=False)
                actions.append(decision.action)
            self.assertTrue(any(a.blocks_operation for a in actions))
            self.assertTrue(engine.incidents())
            self.assertGreater(engine.status()["blocked_operations"], 0)

    def test_canary_and_backup_tamper_denied_immediately(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            created = engine.canaries.deploy([str(root)])
            decision = engine.decide(
                FileEvent(Operation.WRITE, created[0], attacker()),
                execute_response=False)
            # Deny-only default: blocked and marked, not terminated.
            self.assertIs(decision.action, Action.DENY)
            tamper = ProcessIdentity(
                pid=901, creation_time=3.0, image_path=r"C:\Windows\System32\vssadmin.exe",
                sha256="f" * 64,
                command_line="vssadmin delete shadows /all /quiet")
            decision = engine.decide(FileEvent(
                Operation.DELETE, str(root / "backup.bak"), tamper),
                execute_response=False)
            self.assertTrue(decision.action.blocks_operation)

    def test_monitor_only_never_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp, mode="monitor_only")
            created = engine.canaries.deploy([str(root)])
            decision = engine.decide(
                FileEvent(Operation.WRITE, created[0], attacker()),
                execute_response=False)
            self.assertIs(decision.action, Action.MONITOR)
            self.assertIn("would have", decision.reason)

    def test_allowlist_add_remove_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, _root = make_engine(tmp)
            with self.assertRaises(ValueError):
                engine.add_allowlist("simulator.exe", "")
            engine.add_allowlist(r"C:\Tools\app.exe", "a" * 64)
            self.assertTrue(engine.remove_allowlist(r"C:\Tools\app.exe", "a" * 64))
            self.assertFalse(engine.remove_allowlist(r"C:\Tools\app.exe", "a" * 64))

    def test_polling_fallback_detects_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, root = make_engine(tmp)
            doc = root / "a.txt"
            doc.write_text("before", encoding="utf-8")
            monitor = PollingMonitor(engine, roots=[str(root)])
            self.assertEqual(monitor.poll_once(), [])  # baseline
            doc.write_text("after " * 100, encoding="utf-8")
            decisions = monitor.poll_once()
            self.assertEqual(len(decisions), 1)

    def test_current_process_identity(self):
        import os
        identity = get_process_identity(os.getpid())
        self.assertEqual(identity.pid, os.getpid())
        self.assertGreater(identity.creation_time, 0)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.engine, self.root = make_engine(self.tmp.name)
        self.server = DefenseAPIServer(self.engine, port=0, token="test-token")
        self.server.start()
        self.base = f"http://127.0.0.1:{self.server.address[1]}"

    def tearDown(self):
        self.server.stop()
        self.tmp.cleanup()

    def _request(self, path, token=None, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(self.base + path, data=data)
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        if data:
            request.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())

    def test_health_open_status_requires_token(self):
        status, body = self._request("/health")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._request("/status")
        self.assertEqual(ctx.exception.code, 401)
        with self.assertRaises(urllib.error.HTTPError):
            self._request("/status", token="wrong")
        status, body = self._request("/status", token="test-token")
        self.assertEqual(status, 200)
        self.assertEqual(body["service"], "RavenSEC Defense")

    def test_restore_and_allowlist_endpoints(self):
        doc = self.root / "a.docx"
        doc.write_bytes(b"original")
        record = self.engine.vault.snapshot_file(doc)
        doc.write_bytes(b"damaged")
        status, body = self._request("/vault/restore", token="test-token",
                                     payload={"snapshot_id": record.snapshot_id})
        self.assertEqual(status, 200)
        self.assertTrue(body["verified"])
        self.assertEqual(doc.read_bytes(), b"original")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._request("/vault/restore", token="test-token",
                          payload={"snapshot_id": "../../etc/passwd"})
        self.assertEqual(ctx.exception.code, 400)
        status, _ = self._request("/allowlist", token="test-token", payload={
            "path": r"C:\Tools\app.exe", "sha256": "a" * 64})
        self.assertEqual(status, 201)


class EvaluationTests(unittest.TestCase):
    def test_evaluation_metrics(self):
        result = run_evaluation(file_count=60)
        self.assertEqual(result["benign_blocked"], 0)
        self.assertEqual(result["false_positive_rate"], 0.0)
        self.assertGreaterEqual(result["prevention_rate"], 0.9)
        self.assertGreaterEqual(result["files_intact"], 54)
        self.assertLessEqual(result["first_block_at_file_index"], 2)
        self.assertTrue(result["ransom_note_blocked"])
        # Everything damaged was recoverable from copy-on-write snapshots.
        self.assertEqual(result["files_restored"],
                         result["files_damaged_before_restore"])


if __name__ == "__main__":
    unittest.main()
