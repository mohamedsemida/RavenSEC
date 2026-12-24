import json
import tempfile
import unittest
from pathlib import Path

from ravensec_defense import __version__
from ravensec_defense.config import (VERSION, DefenseConfig,
                                     ensure_user_config, portable_config)
from ravensec_defense.doctor import run_doctor
from ravensec_defense.engine import DefenseEngine
from ravensec_defense.evaluation import run_evaluation
from ravensec_defense.models import FileEvent, Operation, ProcessIdentity
from ravensec_defense.policy import TrustPolicy

ROOT = Path(__file__).parent.parent


class PortableConfigTests(unittest.TestCase):
    def test_shipped_config_has_no_baked_linux_paths(self):
        text = (ROOT / "config" / "default.json").read_text(encoding="utf-8")
        self.assertNotIn("/home/", text)
        cfg = DefenseConfig.load(ROOT / "config" / "default.json")
        self.assertEqual(cfg.coverage_mode, "whole_device")
        self.assertTrue(cfg.protect_extensions_everywhere)

    def test_ensure_config_creates_once_and_never_overwrites_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state" / "config.json"
            _cfg, created = ensure_user_config(path)
            self.assertTrue(created)
            _cfg, created = ensure_user_config(path)
            self.assertFalse(created)
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                ensure_user_config(path)
            self.assertEqual(path.read_text(encoding="utf-8"), "{not json")

    def test_portable_config_validates(self):
        self.assertEqual(portable_config().coverage_mode, "whole_device")


class WholeDeviceCoverageTests(unittest.TestCase):
    def setUp(self):
        self.cfg = DefenseConfig(
            state_dir=r"C:\Users\bob\AppData\Local\RavenSEC\Defense",
            protected_roots=[r"C:\Users\bob\Documents"])
        self.policy = TrustPolicy(self.cfg)

    def test_protected_extension_anywhere_on_fixed_drive(self):
        self.assertTrue(self.policy.classify_path(
            r"D:\Projects\report.docx").protected)
        self.assertTrue(self.policy.classify_path(
            r"E:\Users\alice\Pictures\photo.jpg").protected)
        # A user folder named Windows deep in a data tree stays covered.
        self.assertTrue(self.policy.classify_path(
            r"D:\Projects\Windows\notes.docx").protected)

    def test_system_folders_excluded(self):
        for path in (r"C:\Windows\System32\drivers\etc\hosts.txt",
                     r"C:\Program Files\App\readme.txt",
                     r"C:\Program Files (x86)\App\data.json"):
            result = self.policy.classify_path(path)
            self.assertTrue(result.excluded, path)
            self.assertFalse(result.protected, path)

    def test_defense_state_still_protected(self):
        result = self.policy.classify_path(
            r"C:\Users\bob\AppData\Local\RavenSEC\Defense\vault\obj.bin")
        self.assertTrue(result.defense_owned)
        self.assertTrue(result.protected)

    def test_single_bak_or_readme_edit_not_conclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "protected"
            root.mkdir()
            engine = DefenseEngine(
                DefenseConfig(state_dir=str(Path(tmp) / "state"),
                              protected_roots=[str(root)]),
                enable_response=False)
            actor = ProcessIdentity(pid=910, creation_time=1.0,
                                    image_path=r"C:\Tools\backup.exe",
                                    sha256="a" * 64, signed=True,
                                    publisher="Example")
            for name in ("notes.bak", "README.txt"):
                target = root / name
                target.write_text("ordinary", encoding="utf-8")
                decision = engine.decide(
                    FileEvent(Operation.WRITE, str(target), actor),
                    execute_response=False)
                self.assertFalse(decision.action.blocks_operation, name)

    def test_coverage_summary_is_whole_device(self):
        summary = self.cfg.coverage_summary()
        self.assertTrue(summary["whole_device"])
        self.assertIn("canaries", summary["dummy_files_role"])


class DoctorEvaluationTests(unittest.TestCase):
    def test_doctor_reports_coverage_and_honest_level(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "Documents"
            root.mkdir()
            cfg = DefenseConfig(state_dir=str(Path(tmp) / "state"),
                                protected_roots=[str(root)])
            report = run_doctor(cfg, str(Path(tmp) / "config.json"))
            self.assertEqual(report["version"], "1.1.14")
            self.assertTrue(report["coverage"]["whole_device"])
            names = {c["name"] for c in report["checks"]}
            self.assertTrue({"python", "config", "protected_roots",
                             "state_dir_writable", "canaries", "vault",
                             "event_log", "coverage", "driver"} <= names)
            # No minifilter is loaded in the test environment.
            self.assertIn(report["protection_level"],
                          {"polling_fallback",
                           "driver_package_present_not_loaded"})

    def test_evaluation_scenarios_all_pass_no_false_positives(self):
        result = run_evaluation(file_count=60)
        self.assertEqual(result["scenarios_total"], 7)
        self.assertEqual(result["scenarios_passed"], 7)
        self.assertEqual(result["benign_blocked"], 0)
        self.assertEqual(result["false_positive_rate"], 0.0)
        for name in ("mass_rename", "mass_delete"):
            self.assertLessEqual(
                result["scenarios"][name]["first_block_at_file_index"], 5)
        self.assertTrue(
            result["scenarios"]["canary_touch"]["blocked_first_operation"])
        self.assertTrue(result["scenarios"]["backup_tamper_command"]
                        ["blocked_first_operation"])


class ReleaseConsistencyTests(unittest.TestCase):
    def test_version_sync(self):
        self.assertEqual(VERSION, "1.1.14")
        self.assertEqual(__version__, "1.1.14")
        self.assertEqual((ROOT / "VERSION").read_text().strip(), "1.1.14")
        self.assertIn('version = "1.1.14"',
                      (ROOT / "pyproject.toml").read_text())
        self.assertIn('MyAppVersion "1.1.14"',
                      (ROOT / "installer" / "RavenSECDefense.iss")
                      .read_text())

    def test_launchers_exist_crlf_and_never_enable_test_signing(self):
        names = ["1_Run_GUI.bat", "2_Run_Protection.bat",
                 "3_Run_Demo_Evaluation.bat", "4_Run_Tests.bat",
                 "5_Status_Doctor.bat", "6_Install_Service_Admin.bat",
                 "7_Build_Driver.bat"]
        for name in names:
            data = (ROOT / name).read_bytes()
            self.assertIn(b"\r\n", data, name)
            self.assertNotIn(b"bcdedit", data.lower(), name)
            self.assertNotIn(b"testsigning on", data.lower(), name)
        gui = (ROOT / "1_Run_GUI.bat").read_text()
        self.assertIn("ensure-config", gui)
        self.assertIn("LOCALAPPDATA", gui)
        build = (ROOT / "7_Build_Driver.bat").read_text()
        self.assertIn("MSBuild", build)
        self.assertIn("fltKernel.h", build)

    def test_installer_whole_device_roots(self):
        text = (ROOT / "installer" / "install.ps1").read_text()
        self.assertIn("DriveType=3", text)
        self.assertIn("whole_device", text)
        self.assertIn("knownFolders", text)


if __name__ == "__main__":
    unittest.main()
