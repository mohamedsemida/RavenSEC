from __future__ import annotations

import hashlib
import json
import shutil
import time
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from .collector import export_forensics_bundle, push_to_backend
from .file_ops import (
    discover_files,
    drop_ransom_notes,
    modify_file_reversible,
    rename_file_safe,
    select_and_order_files,
    stage_and_compress_files,
)
from .logger import SCHEMA_VERSION, GroundTruthLogger, sha256_file, utc_now
from .profiles import FamilyProfileManager
from .safety_guard import MARKER, SafetyGuard
from .telemetry import TelemetryGenerator


def _derive_test_key(run_id: str) -> bytes:
    """Deterministic test-only key for reversible dummy-file modification."""
    return hashlib.sha256(f"RAVENSEC-TEST-KEY::{run_id}".encode("utf-8")).digest()


class ScenarioEngine:
    """Executes all 8 RavenSEC scenarios across variations V1/V2/V3."""

    def __init__(self, target: Path, workspace: Path) -> None:
        self.target = target
        self.workspace = workspace
        self.guard = SafetyGuard(target, workspace)
        self.profile_mgr = FamilyProfileManager()

    def run(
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
        profile = self.profile_mgr.get_profile(family)
        if mode not in profile["modes"]:
            raise RuntimeError(
                f"Profile '{family}' does not support mode '{mode}'. Supported: {profile['modes']}"
            )
        if vm_role not in ("protected", "unprotected"):
            raise ValueError("vm_role must be 'protected' or 'unprotected'.")

        params = self.profile_mgr.resolve_variation(
            family=family,
            variation=variation,
            seed=seed,
            override_mod_mode=override_mod_mode,
        )

        lab = self.guard.validate_lab_root()
        ws = self.guard.ensure_workspace()
        if self.guard.is_kill_requested():
            raise RuntimeError("A stop flag already exists. Clear it with reset-kill before starting a new run.")

        scenario_id = profile["scenario_id"]
        run_id = f"{scenario_id}-{variation.upper()}-{vm_role.upper()}-{datetime.now().strftime('%Y%m%d_%H%M%S')}-{uuid.uuid4().hex[:5]}"
        run_dir = ws / "runs" / run_id
        backup_dir = run_dir / "backup"
        run_dir.mkdir(parents=True, exist_ok=True)
        backup_dir.mkdir(parents=True, exist_ok=True)

        test_key = _derive_test_key(run_id)
        logger = GroundTruthLogger(
            run_dir=run_dir,
            workspace=ws,
            run_id=run_id,
            family=family,
            scenario_id=scenario_id,
            mode=mode,
            variation=variation.lower(),
            vm_role=vm_role,
        )
        telemetry = TelemetryGenerator(logger)

        started_utc = utc_now()
        t_start = time.perf_counter()

        logger.emit(
            behavior="Control",
            event_name="simulation_started",
            event_type="genuine",
            classification="control",
            status="started",
            profile=profile["display_name"],
            parameters=params,
            safety_boundary="Authorized dummy lab only; Path Guard active; reversible test key.",
        )

        files = discover_files(lab, self.guard)
        selected, skipped = select_and_order_files(
            files=files,
            profile=profile,
            ordering=params["ordering"],
            seed=seed,
        )
        dirs = sorted({p.parent for p in selected if p.parent != lab})

        logger.emit(
            behavior="File Discovery",
            event_name="file_discovery_completed",
            event_type="genuine",
            classification="detect_only",
            mitre_attck_id="T1083",
            status="ok",
            discovered=len(files),
            eligible=len(selected),
            excluded=len(skipped),
            ordering=params["ordering"],
        )

        file_records: list[dict[str, Any]] = []
        created_notes: list[str] = []
        staged_info: dict[str, Any] = {}
        benign_summary: dict[str, int] = {"edited": 0, "backed_up": 0, "archived": 0, "renamed": 0}
        modified_count = 0
        renamed_count = 0
        blocked_count = 0
        stopped = False
        kill_stop_time_ms: float | None = None
        pause = float(params["speed_delay_sec"]) * max(0.0, float(delay_scale))

        try:
            if mode == "impact":
                mod_mode = params["modification_mode"]
                for p in selected:
                    if self.guard.is_kill_requested():
                        t_stop = time.perf_counter()
                        kill_stop_time_ms = round((t_stop - t_start) * 1000.0, 2)
                        stopped = True
                        logger.emit(
                            behavior="Control",
                            event_name="stop_requested",
                            event_type="genuine",
                            classification="control",
                            target_path=str(p),
                            status="stopped",
                            kill_stop_time_ms=kill_stop_time_ms,
                        )
                        break

                    rel = str(p.relative_to(lab)).replace("\\", "/")
                    backup_path = backup_dir / rel
                    h_orig = sha256_file(p)
                    rec: dict[str, Any] = {
                        "original_rel": rel,
                        "final_rel": rel,
                        "backup_rel": rel,
                        "sha256_before": h_orig,
                        "modified": False,
                        "renamed": False,
                        "blocked": False,
                    }

                    # Step A: Reversible content modification (full or partial)
                    if mod_mode in ("full", "partial"):
                        mres = modify_file_reversible(
                            path=p,
                            key=test_key,
                            mode=mod_mode,
                            chunk_bytes=params["partial_chunk_bytes"],
                            guard=self.guard,
                            logger=logger,
                            backup_path=backup_path,
                        )
                        if mres["blocked"]:
                            rec["blocked"] = True
                            blocked_count += 1
                            file_records.append(rec)
                            continue
                        rec["modified"] = True
                        rec["sha256_after_modify"] = mres["sha256_after"]
                        rec["entropy_before"] = mres.get("entropy_before")
                        rec["entropy_after"] = mres.get("entropy_after")
                        modified_count += 1
                    else:
                        backup_path.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(p, backup_path)

                    # Step B: Safe file renaming
                    if params["extension"]:
                        rres = rename_file_safe(
                            path=p,
                            extension=params["extension"],
                            guard=self.guard,
                            logger=logger,
                        )
                        if rres["blocked"]:
                            rec["blocked"] = True
                            blocked_count += 1
                        else:
                            rec["renamed"] = True
                            rec["final_rel"] = str(Path(rres["renamed"]).relative_to(lab)).replace("\\", "/")
                            renamed_count += 1

                    file_records.append(rec)
                    if pause:
                        time.sleep(pause)

                # Step C: Ransom note creation (only if not kill-switched)
                if not stopped:
                    created_notes = drop_ransom_notes(
                        target=lab,
                        directories=dirs,
                        note_name=params["note_name"],
                        placement=params["note_placement"],
                        profile_display=profile["display_name"],
                        run_id=run_id,
                        guard=self.guard,
                        logger=logger,
                    )

            elif mode == "exfil_only":
                staged_info = stage_and_compress_files(
                    selected=selected,
                    target=lab,
                    run_dir=run_dir,
                    guard=self.guard,
                    logger=logger,
                    kill_check=self.guard.is_kill_requested,
                    pause=pause,
                )
                stopped = bool(staged_info.get("stopped"))

            elif mode == "benign":
                benign_dir = run_dir / "benign_backups"
                benign_dir.mkdir(parents=True, exist_ok=True)
                subset = selected[: min(5, len(selected))]
                # 1. Human-paced edits on up to 2 text files
                for p in [x for x in subset if x.suffix.lower() in (".txt", ".csv", ".ini", ".log")][:2]:
                    if self.guard.is_kill_requested():
                        stopped = True
                        break
                    rel = str(p.relative_to(lab)).replace("\\", "/")
                    backup_path = backup_dir / rel
                    backup_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, backup_path)
                    hb = sha256_file(p)
                    p.write_text(p.read_text(encoding="utf-8", errors="ignore") + "\n# Normal user note added.\n", encoding="utf-8")
                    ha = sha256_file(p)
                    file_records.append({"original_rel": rel, "final_rel": rel, "backup_rel": rel, "sha256_before": hb, "modified": True, "renamed": False, "blocked": False})
                    benign_summary["edited"] += 1
                    logger.emit(
                        behavior="Benign File Edit",
                        event_name="benign_document_edited",
                        event_type="genuine",
                        classification="benign",
                        target_path=str(p),
                        sha256_before=hb,
                        sha256_after=ha,
                        status="ok",
                    )
                    if pause:
                        time.sleep(pause)

                # 2. Backup copies into benign_backups folder
                for p in subset[:3]:
                    if self.guard.is_kill_requested():
                        stopped = True
                        break
                    out = benign_dir / p.name
                    shutil.copy2(p, out)
                    benign_summary["backed_up"] += 1
                    logger.emit(
                        behavior="Benign Backup Copy",
                        event_name="benign_file_backed_up",
                        event_type="genuine",
                        classification="benign",
                        target_path=str(p),
                        sha256_after=sha256_file(out),
                        status="ok",
                    )

                # 3. Single archive creation
                if subset and not stopped:
                    zip_path = run_dir / "benign_user_archive.zip"
                    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                        for p in subset:
                            zf.write(p, arcname=p.name)
                    benign_summary["archived"] = 1
                    logger.emit(
                        behavior="Benign Archive Creation",
                        event_name="benign_archive_created",
                        event_type="genuine",
                        classification="benign",
                        target_path=str(zip_path),
                        sha256_after=sha256_file(zip_path),
                        status="ok",
                    )

                # 4. One benign rename (tracked for clean restore)
                if subset and not stopped:
                    p = subset[-1]
                    rel = str(p.relative_to(lab)).replace("\\", "/")
                    backup_path = backup_dir / rel
                    if not backup_path.exists():
                        backup_path.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(p, backup_path)
                    new_p = self.guard.assert_safe_path(p.parent / f"{p.stem}_reviewed{p.suffix}")
                    if not new_p.exists():
                        hb = sha256_file(p)
                        p.rename(new_p)
                        new_rel = str(new_p.relative_to(lab)).replace("\\", "/")
                        file_records.append({"original_rel": rel, "final_rel": new_rel, "backup_rel": rel, "sha256_before": hb, "modified": False, "renamed": True, "blocked": False})
                        benign_summary["renamed"] += 1
                        logger.emit(
                            behavior="Benign Rename",
                            event_name="benign_file_renamed",
                            event_type="genuine",
                            classification="benign",
                            target_path=str(new_p),
                            sha256_before=hb,
                            sha256_after=hb,
                            status="ok",
                        )

            # Type B synthetic telemetry (ALWAYS clearly labeled synthetic)
            synthetic_count = telemetry.emit_profile_events(profile)

            for p in skipped:
                logger.emit(
                    behavior="File Discovery",
                    event_name="file_excluded_by_profile",
                    event_type="genuine",
                    classification="metadata",
                    target_path=str(p),
                    status="skipped",
                )

        except Exception as exc:
            logger.emit(
                behavior="Control",
                event_name="simulation_error",
                event_type="genuine",
                classification="control",
                status="error",
                error=str(exc),
            )
            raise

        duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        report: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "scenario_id": scenario_id,
            "family": family,
            "profile": profile["display_name"],
            "mode": mode,
            "variation": variation.lower(),
            "vm_role": vm_role,
            "modification_mode": params["modification_mode"] if mode == "impact" else mode,
            "extension_used": params["extension"] if mode == "impact" else None,
            "started_at_utc": started_utc,
            "ended_at_utc": utc_now(),
            "execution_time_ms": duration_ms,
            "status": "stopped" if stopped else "completed",
            "kill_stop_time_ms": kill_stop_time_ms,
            "files_discovered": len(files),
            "files_eligible": len(selected),
            "files_excluded": len(skipped),
            "files_modified": modified_count,
            "files_renamed": renamed_count,
            "files_blocked_by_os": blocked_count,
            "notes_created": len(created_notes),
            "created_notes": created_notes,
            "staging": staged_info,
            "benign_summary": benign_summary if mode == "benign" else None,
            "synthetic_event_count": synthetic_count,
            "total_events": len(logger.events),
            "reversible_test_key_hex": test_key.hex(),
            "file_records": file_records,
            "safety_refusals": self.guard.refusal_count,
            "safety_statement": (
                "Authorized dummy lab only. Reversible test-key modification only. "
                "Zero live malware, exploits, credential theft, log clearing, service tampering, or network exfiltration."
            ),
            "ground_truth_file": "ground_truth.jsonl",
            "restore_command": f"python main.py restore --run {run_id}",
        }
        (run_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        (run_dir / "summary.txt").write_text(
            f"RavenSEC Safe Simulator v3.0 — Run Report\n"
            f"Run ID      : {run_id}\n"
            f"Scenario    : {scenario_id} ({profile['display_name']})\n"
            f"Mode / Var  : {mode} / {variation.upper()} / VM={vm_role}\n"
            f"Status      : {report['status']} ({duration_ms} ms)\n"
            f"Modified    : {modified_count} | Renamed: {renamed_count} | Blocked by OS: {blocked_count}\n"
            f"Notes       : {len(created_notes)} | Synthetic events: {synthetic_count}\n"
            f"Restore Cmd : {report['restore_command']}\n",
            encoding="utf-8",
        )

        # Generate SHA-256 Forensics Evidence Manifest for every completed run
        export_forensics_bundle(run_id, ws)

        if backend_url:
            report["backend_push"] = push_to_backend(report, backend_url)

        return report
