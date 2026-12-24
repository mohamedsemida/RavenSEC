from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ravensec.controller import SimulatorController
from ravensec.logger import shannon_entropy_file
from ravensec.safety_guard import SafetyViolation


class TestRavenSECSimulatorV3(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.lab = self.root / "dummy_lab"
        self.ws = self.root / "workspace"
        self.ctrl = SimulatorController(self.lab, self.ws)
        self.init_info = self.ctrl.init_lab(count=18, create_subdirs=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_01_init_and_verify_baseline(self) -> None:
        self.assertTrue(self.init_info["files_created"] >= 19)  # 18 + canary
        self.assertEqual(len(self.init_info["subdirectories"]), 5)
        v = self.ctrl.verify()
        self.assertTrue(v["passed"], f"Baseline verify failed: {v}")

    def test_02_safety_path_guard_refuses_outside_and_traversal(self) -> None:
        check = self.ctrl.safety_self_check()
        self.assertTrue(check["passed"], f"Path Guard self-check failed: {check}")
        refusal_log = self.ws / "safety_refusals.jsonl"
        self.assertTrue(refusal_log.is_file())
        lines = refusal_log.read_text(encoding="utf-8").strip().splitlines()
        self.assertGreaterEqual(len(lines), 3)

    def test_03_all_six_families_and_restore_exact_sha256(self) -> None:
        for family in ("lockbit", "conti", "blackcat", "wannacry", "akira"):
            report = self.ctrl.run_scenario(family=family, mode="impact", variation="v1", delay_scale=0.0)
            self.assertEqual(report["status"], "completed")
            self.assertGreater(report["files_modified"], 0, f"{family} must modify dummy files reversibly")
            self.assertGreater(report["files_renamed"], 0, f"{family} must rename dummy files")
            self.assertGreater(report["notes_created"], 0, f"{family} must drop harmless note(s)")
            self.assertGreater(report["synthetic_event_count"], 0)
            # Check forensics manifest exists
            manifest = self.ws / "runs" / report["run_id"] / "forensics_manifest.json"
            self.assertTrue(manifest.is_file())
            # Lab must NOT verify clean before restore
            self.assertFalse(self.ctrl.verify()["passed"])
            # Restore must bring 100% SHA-256 back cleanly
            res = self.ctrl.restore(report["run_id"], cleanup_staging=True)
            self.assertTrue(res["verification"]["passed"], f"Restore failed for {family}: {res}")
            self.assertEqual(res["failed"], [])

    def test_04_entropy_increases_on_reversible_modification(self) -> None:
        sample = self.lab / "Finance" / "!00_canary_budget_master.txt"
        e_before = shannon_entropy_file(sample)
        report = self.ctrl.run_scenario(family="conti", mode="impact", variation="v1", delay_scale=0.0)
        self.assertGreater(report["files_modified"], 0)
        gt = (self.ws / "runs" / report["run_id"] / "ground_truth.jsonl").read_text(encoding="utf-8").splitlines()
        mod_events = [json.loads(line) for line in gt if json.loads(line)["event_name"] == "dummy_file_modified"]
        self.assertTrue(len(mod_events) > 0)
        # First modified file must be the canary (canary_first ordering!)
        self.assertIn("canary", mod_events[0]["target_path"].lower())
        self.assertGreater(mod_events[0]["entropy_after"], e_before)
        res = self.ctrl.restore(report["run_id"], cleanup_staging=True)
        self.assertTrue(res["verification"]["passed"])

    def test_05_cl0p_staging_and_real_zip_compression_without_modifying_originals(self) -> None:
        report = self.ctrl.run_scenario(family="cl0p", mode="exfil_only", variation="v1", delay_scale=0.0)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["files_modified"], 0)
        self.assertEqual(report["files_renamed"], 0)
        zip_path = Path(report["staging"]["archive_path"])
        self.assertTrue(zip_path.is_file())
        with zipfile.ZipFile(zip_path, "r") as zf:
            self.assertGreater(len(zf.namelist()), 0)
        # Originals must be 100% untouched
        self.assertTrue(self.ctrl.verify()["passed"])

    def test_06_common_001_synthetic_only(self) -> None:
        report = self.ctrl.run_scenario(family="common", mode="telemetry", variation="v1", delay_scale=0.0)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["files_modified"], 0)
        self.assertEqual(report["synthetic_event_count"], 3)
        gt = [json.loads(l) for l in (self.ws / "runs" / report["run_id"] / "ground_truth.jsonl").read_text(encoding="utf-8").splitlines()]
        synth = [e for e in gt if e["event_type"] == "synthetic"]
        self.assertEqual(len(synth), 3)
        self.assertTrue(all(e["defender_decision"] == "not_applicable" for e in synth))
        self.assertTrue(self.ctrl.verify()["passed"])

    def test_07_benign_001_and_restore(self) -> None:
        report = self.ctrl.run_scenario(family="benign", mode="benign", variation="v1", delay_scale=0.0)
        self.assertEqual(report["status"], "completed")
        self.assertGreater(report["benign_summary"]["edited"], 0)
        self.assertGreater(report["benign_summary"]["backed_up"], 0)
        self.assertEqual(report["benign_summary"]["archived"], 1)
        self.assertEqual(report["benign_summary"]["renamed"], 1)
        self.assertEqual(report["synthetic_event_count"], 0)
        res = self.ctrl.restore(report["run_id"], cleanup_staging=True)
        self.assertTrue(res["verification"]["passed"])

    def test_08_variations_v2_and_v3_differ_and_restore(self) -> None:
        r2 = self.ctrl.run_scenario(family="lockbit", mode="impact", variation="v2", delay_scale=0.0)
        self.assertEqual(r2["variation"], "v2")
        self.assertTrue(self.ctrl.restore(r2["run_id"])["verification"]["passed"])

        r3 = self.ctrl.run_scenario(family="lockbit", mode="impact", variation="v3", delay_scale=0.0)
        self.assertEqual(r3["variation"], "v3")
        self.assertEqual(r3["modification_mode"], "partial")  # Flipped from full -> partial!
        self.assertIn("v3", r3["extension_used"].lower())
        self.assertTrue(self.ctrl.restore(r3["run_id"])["verification"]["passed"])

    def test_09_kill_switch_prevents_run_when_armed(self) -> None:
        self.ctrl.arm_kill()
        with self.assertRaises(RuntimeError):
            self.ctrl.run_scenario(family="lockbit", mode="impact", variation="v1")
        self.assertTrue(self.ctrl.reset_kill())


if __name__ == "__main__":
    unittest.main(verbosity=2)
