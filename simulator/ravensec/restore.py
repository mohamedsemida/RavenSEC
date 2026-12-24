from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .file_ops import MAGIC_HEADER, reverse_bytes_reversible
from .logger import sha256_file, utc_now
from .safety_guard import MARKER, SafetyGuard


def verify_lab(target: Path, workspace: Path) -> dict[str, Any]:
    """Compare all current dummy files (recursively) against baseline SHA-256 manifest."""
    guard = SafetyGuard(target, workspace)
    lab = guard.validate_lab_root()
    ws = guard.ensure_workspace()

    manifest_path = ws / "baseline.json"
    if not manifest_path.is_file():
        raise RuntimeError("Baseline manifest missing. Run INIT first.")

    baseline: dict[str, str] = json.loads(manifest_path.read_text(encoding="utf-8"))
    current: dict[str, str] = {}
    for p in lab.rglob("*"):
        if p.is_file() and p.name != MARKER:
            rel = str(p.relative_to(lab)).replace("\\", "/")
            current[rel] = sha256_file(p)

    missing = sorted(set(baseline) - set(current))
    extra = sorted(set(current) - set(baseline))
    changed = sorted(k for k in baseline.keys() & current.keys() if baseline[k] != current[k])

    return {
        "passed": not (missing or extra or changed),
        "expected": len(baseline),
        "current": len(current),
        "missing": missing,
        "extra": extra,
        "hash_mismatch": changed,
    }


def restore_run(run_id: str, target: Path, workspace: Path, cleanup_staging: bool = False) -> dict[str, Any]:
    """
    Restore dummy files after a simulation run using:
    1. Reversing test-key modification if file has MAGIC_HEADER
    2. Restoring original filename from record
    3. Falling back to per-run backup copy if needed
    4. Deleting created simulation ransom notes
    5. Verifying every single file hash against baseline.json
    """
    guard = SafetyGuard(target, workspace)
    lab = guard.validate_lab_root()
    ws = guard.ensure_workspace()

    run_dir = ws / "runs" / run_id
    report_path = run_dir / "report.json"
    if not report_path.is_file():
        raise RuntimeError(f"Run report not found for run_id='{run_id}'.")

    report = json.loads(report_path.read_text(encoding="utf-8"))
    key_hex = report.get("reversible_test_key_hex")
    key = bytes.fromhex(key_hex) if key_hex else b""

    restored_count = 0
    method_counts = {"key_reversed": 0, "backup_restored": 0}
    failed: list[str] = []

    for rec in report.get("file_records", []):
        if rec.get("blocked"):
            continue
        orig_rel = rec["original_rel"]
        curr_rel = rec.get("final_rel", orig_rel)
        backup_rel = rec.get("backup_rel")
        orig_path = guard.assert_safe_path(lab / orig_rel)
        curr_path = guard.assert_safe_path(lab / curr_rel)
        backup_path = (run_dir / "backup" / backup_rel) if backup_rel else None

        try:
            # First rename back if needed
            work_path = curr_path
            if curr_path != orig_path and curr_path.exists():
                if orig_path.exists():
                    curr_path.unlink()
                    work_path = orig_path
                else:
                    curr_path.rename(orig_path)
                    work_path = orig_path

            # Reverse content transformation using the known test key
            if work_path.exists() and key:
                raw = work_path.read_bytes()
                if raw.startswith(MAGIC_HEADER):
                    work_path.write_bytes(reverse_bytes_reversible(raw, key))
                    method_counts["key_reversed"] += 1

            # Verify hash against expected original hash; fallback to backup if mismatch
            expected_hash = rec.get("sha256_before")
            if (not work_path.exists() or (expected_hash and sha256_file(work_path) != expected_hash)) and backup_path and backup_path.is_file():
                shutil.copy2(backup_path, orig_path)
                method_counts["backup_restored"] += 1

            restored_count += 1
        except Exception as exc:
            failed.append(f"{orig_rel}: {exc}")

    # Remove dropped ransom notes
    removed_notes = 0
    for note_rel in report.get("created_notes", []):
        try:
            np = guard.assert_safe_path(lab / note_rel)
            if np.is_file():
                np.unlink()
                removed_notes += 1
        except Exception:
            pass

    if cleanup_staging:
        for sub in ("local_staging",):
            sp = run_dir / sub
            if sp.exists():
                shutil.rmtree(sp)

    verification = verify_lab(lab, ws)
    report["restore_completed_at_utc"] = utc_now()
    report["restored_files"] = restored_count
    report["removed_notes"] = removed_notes
    report["restore_methods"] = method_counts
    report["restore_failed"] = failed
    report["restore_verification_passed"] = verification["passed"]
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return {
        "run_id": run_id,
        "restored_files": restored_count,
        "removed_notes": removed_notes,
        "methods": method_counts,
        "failed": failed,
        "verification": verification,
    }
