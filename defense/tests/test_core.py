import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from ravensec_defense.canary import CanaryManager
from ravensec_defense.config import DefenseConfig
from ravensec_defense.entropy import file_entropy, shannon_entropy
from ravensec_defense.eventlog import EventLog
from ravensec_defense.models import FileEvent, Operation, ProcessIdentity, TrustLevel
from ravensec_defense.policy import TrustPolicy
from ravensec_defense.risk import RiskEngine
from ravensec_defense.telemetry import TelemetryStore
from ravensec_defense.vault import SnapshotVault, VaultError


def identity(pid=100, **kw):
    base = dict(pid=pid, creation_time=1.0, image_path=r"C:\Tools\app.exe",
                sha256="a" * 64)
    base.update(kw)
    return ProcessIdentity(**base)


class ConfigTests(unittest.TestCase):
    def test_defaults_protect_user_locations(self):
        cfg = DefenseConfig()
        joined = " ".join(cfg.protected_roots)
        for name in ("Documents", "Desktop", "Pictures", "Downloads"):
            self.assertIn(name, joined)
        self.assertIn(".docx", cfg.protected_extensions)
        self.assertIn(".sqlite", cfg.protected_extensions)

    def test_rejects_non_loopback_api_and_bad_thresholds(self):
        with self.assertRaises(ValueError):
            DefenseConfig(api_host="0.0.0.0").validate()
        with self.assertRaises(ValueError):
            DefenseConfig(deny_threshold=10, throttle_threshold=50).validate()

    def test_allowlist_requires_path_and_hash_never_name(self):
        with self.assertRaises(ValueError):
            DefenseConfig(allowlist=[{"path": "simulator.exe"}]).validate()
        with self.assertRaises(ValueError):
            DefenseConfig(allowlist=[{"sha256": "a" * 64}]).validate()
        DefenseConfig(allowlist=[{"path": r"C:\Tools\app.exe",
                                  "sha256": "a" * 64}]).validate()

    def test_unknown_keys_and_roundtrip(self):
        with self.assertRaises(ValueError):
            DefenseConfig.from_dict({"nope": 1})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            DefenseConfig(mode="monitor_only").save(path)
            self.assertEqual(DefenseConfig.load(path).mode, "monitor_only")
            shipped = Path(__file__).parent.parent / "config" / "default.json"
            DefenseConfig.load(shipped)  # shipped default must validate


class EntropyTelemetryTests(unittest.TestCase):
    def test_entropy_bounds(self):
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"\x00" * 1000), 0.0)
        self.assertGreater(shannon_entropy(os.urandom(8192)), 7.5)

    def test_file_entropy(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "a.bin"
            p.write_bytes(b"hello world " * 100)
            self.assertLess(file_entropy(p), 5.0)
            self.assertIsNone(file_entropy(Path(tmp) / "missing.bin"))

    def test_telemetry_window_and_diversity(self):
        store = TelemetryStore(window_seconds=60)
        proc = identity()
        now = time.time()
        for i in range(10):
            stats = store.record(FileEvent(
                operation=Operation.WRITE, process=proc, timestamp=now,
                path=f"/home/u/dir{i % 3}/file{i}.docx"))
        self.assertEqual(stats.mutations, 10)
        self.assertEqual(stats.distinct_dirs, 3)
        old = store.record(FileEvent(operation=Operation.WRITE, process=proc,
                                     timestamp=now + 3600, path="/home/u/x.txt"))
        self.assertEqual(old.mutations, 1)  # window pruned


class PolicyRiskTests(unittest.TestCase):
    def setUp(self):
        self.cfg = DefenseConfig(
            allowlist=[{"path": r"C:\Tools\app.exe", "sha256": "a" * 64,
                        "publisher": "Example"}])
        self.policy = TrustPolicy(self.cfg)

    def test_trust_bound_to_path_hash_publisher(self):
        self.assertIs(self.policy.classify_process(
            identity(publisher="Example")), TrustLevel.TRUSTED)
        # Hash changed -> trust lost, even with same name/path.
        self.assertIs(self.policy.classify_process(
            identity(sha256="b" * 64, publisher="Example")), TrustLevel.UNKNOWN)
        # Same name elsewhere -> no trust.
        self.assertIs(self.policy.classify_process(
            identity(image_path=r"C:\Temp\app.exe", publisher="Example")),
            TrustLevel.UNKNOWN)
        # Publisher mismatch -> no trust.
        self.assertIs(self.policy.classify_process(
            identity(publisher="Evil")), TrustLevel.UNKNOWN)

    def test_backup_and_note_classification(self):
        self.assertTrue(self.policy.classify_path(
            r"C:\System Volume Information\restore").backup)
        self.assertTrue(self.policy.is_backup_tamper_text(
            "vssadmin.exe delete shadows /all /quiet"))
        self.assertTrue(self.policy.classify_path(
            r"C:\Users\u\Documents\HOW_TO_DECRYPT.txt").ransom_note)

    def test_risk_escalates_and_decays(self):
        engine = RiskEngine(self.cfg)
        store = TelemetryStore(window_seconds=600)
        proc = identity(sha256="c" * 64)
        now = time.time()
        last = None
        for i in range(40):
            event = FileEvent(operation=Operation.WRITE, process=proc,
                              timestamp=now + i * 0.1,
                              path=f"/home/u/Documents/d{i % 8}/f{i}.docx",
                              entropy_before=4.0, entropy_after=7.95)
            stats = store.record(event)
            last = engine.assess(event, proc, stats,
                                 self.policy.classify_path(event.path),
                                 TrustLevel.UNKNOWN)
        self.assertGreater(last.score, 70)
        self.assertTrue(any(i.code == "mass_mutation" for i in last.indicators))
        decayed = engine.current_score(proc.key, now + 3600)
        self.assertLess(decayed, last.score / 4)

    def test_canary_indicator_is_conclusive(self):
        engine = RiskEngine(self.cfg)
        proc = identity(sha256="d" * 64)
        event = FileEvent(operation=Operation.WRITE, process=proc,
                          path="/home/u/Documents/! Important documents.docx")
        stats = TelemetryStore().record(event)
        risk = engine.assess(event, proc, stats,
                             self.policy.classify_path(event.path),
                             TrustLevel.UNKNOWN, is_canary=True)
        self.assertTrue(risk.conclusive)
        self.assertGreaterEqual(risk.score, 90)


class VaultCanaryLogTests(unittest.TestCase):
    def test_snapshot_restore_verify_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = SnapshotVault(Path(tmp) / "vault", Path(tmp) / "q")
            target = Path(tmp) / "doc.txt"
            target.write_text("original", encoding="utf-8")
            record = vault.snapshot_file(target)
            target.write_text("encrypted!", encoding="utf-8")
            result = vault.restore(record.snapshot_id)
            self.assertTrue(result["verified"])
            self.assertEqual(target.read_text(encoding="utf-8"), "original")
            with self.assertRaises(VaultError):
                vault.restore("../../etc/passwd")
            with self.assertRaises(VaultError):
                vault.get("z" * 32)

    def test_dedup_prune_and_quarantine(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = SnapshotVault(Path(tmp) / "vault", Path(tmp) / "q",
                                  capacity_bytes=10)
            files = []
            for i in range(3):
                p = Path(tmp) / f"f{i}.bin"
                p.write_bytes(bytes([i]) * 100)
                files.append(p)
                vault.snapshot_file(p)
            self.assertLessEqual(vault.total_bytes(), 100)
            self.assertGreaterEqual(vault.prune()["removed"], 0)
            bad = Path(tmp) / "bad.exe"
            bad.write_bytes(b"MZ")
            meta = vault.quarantine_file(bad)
            self.assertFalse(bad.exists())
            self.assertTrue(Path(meta["quarantine_path"]).exists())
            self.assertEqual(meta["sha256"], hashlib.sha256(b"MZ").hexdigest())

    def test_canary_deploy_verify_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "docs"
            manager = CanaryManager(Path(tmp) / "state", per_root=2)
            created = manager.deploy([str(root)])
            self.assertEqual(len(created), 2)
            self.assertTrue(manager.is_canary(created[0]))
            self.assertEqual(len(manager.verify()["intact"]), 2)
            Path(created[0]).write_bytes(b"tampered")
            self.assertEqual(len(manager.verify()["tampered"]), 1)
            # Redeploy never overwrites existing files.
            self.assertEqual(manager.deploy([str(root)]), [])

    def test_event_log_hash_chain_rotation_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = EventLog(Path(tmp), max_bytes=600, backups=2)
            for i in range(20):
                log.append("test", {"i": i, "pad": "x" * 40})
            self.assertTrue(log.verify()["valid"])
            self.assertTrue((Path(tmp) / "events.jsonl.1").exists())
            lines = (Path(tmp) / "events.jsonl").read_text().splitlines()
            record = json.loads(lines[-1])
            record["data"]["i"] = 999
            lines[-1] = json.dumps(record)
            (Path(tmp) / "events.jsonl").write_text("\n".join(lines) + "\n")
            self.assertFalse(EventLog(Path(tmp)).verify()["valid"])


if __name__ == "__main__":
    unittest.main()
