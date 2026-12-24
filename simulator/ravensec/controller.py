from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .logger import sha256_file
from .profiles import FamilyProfileManager
from .restore import restore_run, verify_lab
from .safety_guard import MARKER, SafetyGuard
from .scenario_engine import ScenarioEngine


def default_paths() -> tuple[Path, Path]:
    if os.name == "nt":
        return Path(r"C:\RavenSEC_Dummy"), Path(r"C:\RavenSEC_Workspace")
    home = Path.home()
    return home / "RavenSEC_Dummy", home / "RavenSEC_Workspace"


def init_lab(target: Path, workspace: Path, count: int = 36, create_subdirs: bool = True) -> dict[str, Any]:
    """
    Create an isolated dummy lab with realistic multi-folder structure,
    diverse file formats, a canary-style file, and a baseline SHA-256 manifest.
    """
    target = target.expanduser()
    ws = workspace.expanduser().resolve()
    target.mkdir(parents=True, exist_ok=True)

    resolved_target = target.resolve()
    if resolved_target == ws or resolved_target in ws.parents or ws in resolved_target.parents:
        raise RuntimeError("Target and workspace must be separate directories.")
    if any(target.iterdir()):
        raise RuntimeError("Target folder is not empty. Choose an empty dedicated dummy folder.")

    (target / MARKER).write_text(
        "RavenSEC v3.0 authorized dummy-data lab. Never place personal or production files here.\n",
        encoding="utf-8",
    )

    subdirs = ["Documents", "Finance", "Projects", "Desktop", "Backups"] if create_subdirs else [""]
    for sd in subdirs:
        if sd:
            (target / sd).mkdir(parents=True, exist_ok=True)

    kinds = [
        ("report", ".txt", "RAVENSEC DUMMY REPORT — CONFIDENTIAL ACADEMIC TEST DATA\n"),
        ("ledger", ".csv", "id,department,amount,status\n1,IT,12500,approved\n2,HR,8400,pending\n"),
        ("image_stub", ".jpg", "RAVENSEC JPEG STUB HEADER — DUMMY TEST FILE\n"),
        ("config", ".ini", "[ravensec]\nenvironment=isolated_lab\nmode=dummy\n"),
        ("activity", ".log", "2026-12-20T10:00:00Z INFO Synthetic baseline application log\n"),
        ("dataset", ".dat", "RAVENSEC BINARY-STYLE DUMMY DATA STREAM\n"),
        ("backup_stub", ".bak", "RAVENSEC BACKUP PLACEHOLDER — DUMMY FILE\n"),
    ]

    total = max(7, min(int(count), 300))
    for i in range(total):
        kind, ext, body = kinds[i % len(kinds)]
        sd = subdirs[i % len(subdirs)]
        folder = (target / sd) if sd else target
        payload = (
            body
            + f"sample_id={i+1}; folder={sd or 'root'}; authorized_lab=true\n"
            + ("Academic-Ransomware-Simulation-Dummy-Content-" * ((i % 7) + 18))
            + "\n"
        ).encode("utf-8")
        (folder / f"sample_{i+1:03d}_{kind}{ext}").write_bytes(payload)

    # Dedicated canary dummy file for Conti canary_first & Defender tripwire testing
    canary_folder = (target / "Finance") if create_subdirs else target
    (canary_folder / "!00_canary_budget_master.txt").write_text(
        "RAVENSEC CANARY TRIPWIRE DUMMY FILE — AUTHORIZED LAB ONLY\n" + ("CANARY-PAYLOAD-" * 60),
        encoding="utf-8",
    )

    ws.mkdir(parents=True, exist_ok=True)
    baseline: dict[str, str] = {}
    for p in sorted(resolved_target.rglob("*")):
        if p.is_file() and p.name != MARKER:
            rel = str(p.relative_to(resolved_target)).replace("\\", "/")
            baseline[rel] = sha256_file(p)
    (ws / "baseline.json").write_text(json.dumps(baseline, indent=2), encoding="utf-8")

    return {
        "target": str(resolved_target),
        "workspace": str(ws),
        "files_created": len(baseline),
        "subdirectories": [d for d in subdirs if d],
        "canary_file": "Finance/!00_canary_budget_master.txt" if create_subdirs else "!00_canary_budget_master.txt",
    }


def list_runs(workspace: Path) -> list[dict[str, Any]]:
    root = workspace.expanduser().resolve() / "runs"
    out: list[dict[str, Any]] = []
    if root.exists():
        for p in sorted(root.glob("*/report.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                # Keep summary concise for listing
                out.append({k: v for k, v in data.items() if k != "file_records"})
            except Exception:
                pass
    return out


class SimulatorController:
    """High-level facade controlling RavenSEC Safe Simulator v3.0."""

    def __init__(self, target: Path, workspace: Path) -> None:
        self.target = target
        self.workspace = workspace
        self.guard = SafetyGuard(target, workspace)
        self.profile_mgr = FamilyProfileManager()
        self.engine = ScenarioEngine(target, workspace)

    def init_lab(self, count: int = 36, create_subdirs: bool = True) -> dict[str, Any]:
        return init_lab(self.target, self.workspace, count=count, create_subdirs=create_subdirs)

    def run_scenario(
        self,
        family: str,
        mode: str = "impact",
        variation: str = "v1",
        vm_role: str = "unprotected",
        seed: int = 42,
        delay_scale: float = 1.0,
        override_mod_mode: str | None = None,
        backend_url: str | None = None,
    ) -> dict[str, Any]:
        return self.engine.run(
            family=family,
            mode=mode,
            variation=variation,
            vm_role=vm_role,
            seed=seed,
            delay_scale=delay_scale,
            override_mod_mode=override_mod_mode,
            backend_url=backend_url,
        )

    def restore(self, run_id: str, cleanup_staging: bool = False) -> dict[str, Any]:
        return restore_run(run_id, self.target, self.workspace, cleanup_staging=cleanup_staging)

    def verify(self) -> dict[str, Any]:
        return verify_lab(self.target, self.workspace)

    def arm_kill(self) -> Path:
        return self.guard.arm_kill()

    def reset_kill(self) -> bool:
        return self.guard.reset_kill()

    def list_runs(self) -> list[dict[str, Any]]:
        return list_runs(self.workspace)

    def list_profiles(self) -> dict[str, dict[str, Any]]:
        return self.profile_mgr.list_profiles()

    def safety_self_check(self) -> dict[str, Any]:
        """Run non-destructive Path Guard checks against outside/traversal paths."""
        self.guard.validate_lab_root()
        tests = [
            ("outside_absolute", str(self.workspace / "should_be_refused.txt")),
            ("parent_traversal", "../outside_escape.txt"),
            ("nested_traversal", "Documents/../../outside_escape.txt"),
        ]
        results = []
        refused = 0
        for label, bad_path in tests:
            try:
                self.guard.assert_safe_path(bad_path)
                results.append({"test": label, "refused": False})
            except Exception as exc:
                refused += 1
                results.append({"test": label, "refused": True, "reason": str(exc)})
        return {
            "passed": refused == len(tests),
            "refusal_rate": f"{refused}/{len(tests)} ({round(100*refused/len(tests), 1)}%)",
            "checks": results,
        }
