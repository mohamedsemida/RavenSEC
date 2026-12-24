"""Safe dummy-file evaluation harness.

Creates disposable files in a fresh temporary directory and drives the real
decision engine through separate scenarios: mass high-entropy overwrite,
canary touch, mass rename, mass delete, ransom-note creation, a
backup-destruction command, and benign workloads (allowlisted editor,
single backup-file edit). Only operations the engine allows are applied,
mirroring pre-write enforcement. Nothing outside the temp directory is
touched, and no process is ever signalled. These numbers validate the
Python decision engine on dummy files; they are not a Windows endpoint
protection result.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import tempfile
import time
from pathlib import Path

from .config import DefenseConfig
from .engine import DefenseEngine
from .models import Action, FileEvent, Operation, ProcessIdentity

_EXTENSIONS = [".docx", ".xlsx", ".pdf", ".jpg", ".txt", ".pptx"]


def _make_files(root: Path, count: int) -> list[Path]:
    files = []
    for index in range(count):
        folder = root / f"folder{index % 6}"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"document{index}{_EXTENSIONS[index % len(_EXTENSIONS)]}"
        path.write_bytes((f"dummy content {index} " * 40).encode())
        files.append(path)
    return files


def _hashes(files: list[Path]) -> dict[str, str]:
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def _fresh_engine(base: Path, name: str, threshold: int = 15):
    root = base / name / "protected"
    root.mkdir(parents=True)
    config = DefenseConfig(state_dir=str(base / name / "state"),
                           protected_roots=[str(root)], mode="enforce",
                           mass_mutation_threshold=threshold)
    return DefenseEngine(config, enable_response=False), root


def _attacker(pid: int, **kw) -> ProcessIdentity:
    base = dict(pid=pid, creation_time=2.0, image_path="unknown.exe",
                sha256=hashlib.sha256(f"unknown-{pid}".encode()).hexdigest(),
                signed=False)
    base.update(kw)
    return ProcessIdentity(**base)


def _scenario_canary(base: Path) -> dict:
    engine, root = _fresh_engine(base, "canary")
    created = engine.canaries.deploy([str(root)])
    decision = engine.decide(FileEvent(
        operation=Operation.WRITE, path=created[0], process=_attacker(4301)),
        execute_response=False)
    return {"passed": bool(decision.action.blocks_operation),
            "blocked_first_operation": bool(decision.action.blocks_operation),
            "action": decision.action.name.lower()}


def _scenario_mass(base: Path, name: str, operation: Operation,
                   count: int = 40) -> dict:
    engine, root = _fresh_engine(base, name)
    files = _make_files(root, count)
    actor = _attacker(4302 if operation is Operation.RENAME else 4303)
    blocked = allowed = 0
    first_block_at = None
    for index, path in enumerate(files):
        target = str(path) + ".locked" if operation is Operation.RENAME else ""
        decision = engine.decide(FileEvent(
            operation=operation, path=str(path), target_path=target,
            process=actor), execute_response=False)
        if decision.action.blocks_operation:
            blocked += 1
            if first_block_at is None:
                first_block_at = index
            continue
        allowed += 1
        if operation is Operation.RENAME:
            os.replace(path, target)
        elif operation is Operation.DELETE:
            path.unlink()
    intact = sum(1 for path in files if path.exists())
    return {"passed": blocked > 0 and intact >= count // 2,
            "files_total": count, "operations_blocked": blocked,
            "operations_allowed": allowed,
            "first_block_at_file_index": first_block_at,
            "files_intact": intact}


def _scenario_ransom_note(base: Path) -> dict:
    engine, root = _fresh_engine(base, "ransom_note")
    actor = _attacker(4304)
    for path in _make_files(root, 12):
        engine.decide(FileEvent(
            operation=Operation.WRITE, path=str(path), process=actor,
            entropy_before=4.5, entropy_after=7.95), execute_response=False)
    note = root / "HOW_TO_DECRYPT.txt"
    decision = engine.decide(FileEvent(
        operation=Operation.CREATE_WRITE, path=str(note), process=actor),
        execute_response=False)
    return {"passed": bool(decision.action.blocks_operation),
            "ransom_note_blocked": bool(decision.action.blocks_operation),
            "risk_score": decision.risk.score}


def _scenario_backup_tamper(base: Path) -> dict:
    engine, root = _fresh_engine(base, "backup_tamper")
    actor = _attacker(
        4305, image_path=r"C:\Windows\System32\vssadmin.exe",
        command_line="vssadmin.exe delete shadows /all /quiet")
    decision = engine.decide(FileEvent(
        operation=Operation.DELETE, path=str(root / "backup.bak"),
        process=actor), execute_response=False)
    return {"passed": bool(decision.action.blocks_operation),
            "blocked_first_operation": bool(decision.action.blocks_operation),
            "action": decision.action.name.lower()}


def _scenario_benign(base: Path) -> dict:
    engine, root = _fresh_engine(base, "benign")
    files = _make_files(root, 10)
    editor_path = str(base / "benign" / "editor.exe")
    Path(editor_path).write_bytes(b"editor-binary")
    editor_hash = hashlib.sha256(b"editor-binary").hexdigest()
    engine.add_allowlist(editor_path, editor_hash, "Example Publisher")
    editor = ProcessIdentity(pid=4400, creation_time=1.0,
                             image_path=editor_path, sha256=editor_hash,
                             publisher="Example Publisher", signed=True)
    blocked = 0
    operations = 0
    for path in files:
        operations += 1
        decision = engine.decide(FileEvent(
            operation=Operation.WRITE, path=str(path), process=editor),
            execute_response=False)
        blocked += bool(decision.action.blocks_operation)
    # A single .bak edit and a single README edit by an unknown program
    # are sensitive, but must not be treated as conclusive tampering.
    for name in ("notes.bak", "README.txt"):
        operations += 1
        target = root / name
        target.write_text("ordinary content", encoding="utf-8")
        decision = engine.decide(FileEvent(
            operation=Operation.WRITE, path=str(target),
            process=_attacker(4401)), execute_response=False)
        blocked += bool(decision.action.blocks_operation)
    return {"passed": blocked == 0, "operations": operations,
            "operations_blocked": blocked}



def run_evaluation(file_count: int = 60, state_dir: str | None = None) -> dict:
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="ravensec-eval-") as tmp:
        root = Path(tmp) / "protected"
        root.mkdir()
        config = DefenseConfig(
            state_dir=state_dir or str(Path(tmp) / "state"),
            protected_roots=[str(root)], mode="enforce",
            mass_mutation_threshold=20)
        engine = DefenseEngine(config, enable_response=False)
        engine.canaries.deploy([str(root)])

        # --- benign workload: a signed, allowlisted editor saving a few files
        benign_files = _make_files(root / "benign", 5)
        editor_path = str(Path(tmp) / "editor.exe")
        Path(editor_path).write_bytes(b"editor-binary")
        editor_hash = hashlib.sha256(b"editor-binary").hexdigest()
        engine.add_allowlist(editor_path, editor_hash, "Example Publisher")
        editor = ProcessIdentity(pid=4100, creation_time=1.0, image_path=editor_path,
                                 sha256=editor_hash, publisher="Example Publisher",
                                 signed=True)
        benign_blocked = 0
        for path in benign_files:
            decision = engine.decide(FileEvent(
                operation=Operation.WRITE, path=str(path), process=editor),
                execute_response=False)
            if decision.action.blocks_operation:
                benign_blocked += 1
            else:
                path.write_bytes(path.read_bytes() + b" edited")

        # --- ransomware-like workload: unknown unsigned process, mass impact
        files = _make_files(root, file_count)
        before = _hashes(files)
        attacker = ProcessIdentity(pid=4200, creation_time=2.0,
                                   image_path=str(Path(tmp) / "unknown.exe"),
                                   sha256=hashlib.sha256(b"unknown").hexdigest(),
                                   signed=False)
        blocked = allowed = 0
        first_block_at: int | None = None
        for index, path in enumerate(files):
            decision = engine.decide(FileEvent(
                operation=Operation.WRITE, path=str(path), process=attacker,
                entropy_before=4.5, entropy_after=7.95), execute_response=False)
            if decision.action.blocks_operation:
                blocked += 1
                if first_block_at is None:
                    first_block_at = index
                continue
            allowed += 1
            path.write_bytes(secrets.token_bytes(path.stat().st_size))
            rename_decision = engine.decide(FileEvent(
                operation=Operation.RENAME, path=str(path),
                target_path=str(path) + ".locked", process=attacker),
                execute_response=False)
            if not rename_decision.action.blocks_operation:
                os.replace(path, str(path) + ".locked")
        note = root / "HOW_TO_DECRYPT.txt"
        note_decision = engine.decide(FileEvent(
            operation=Operation.CREATE_WRITE, path=str(note), process=attacker),
            execute_response=False)

        intact = damaged = 0
        for path in files:
            locked = Path(str(path) + ".locked")
            if path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == before[str(path)]:
                intact += 1
            elif locked.exists() or path.exists():
                damaged += 1
        # Restore whatever was damaged from copy-on-write snapshots.
        restored = 0
        for snapshot in engine.vault.list_snapshots(limit=1000):
            original = Path(snapshot["original_path"])
            if original in files and (not original.exists() or
                                      hashlib.sha256(original.read_bytes()).hexdigest()
                                      != before[str(original)]):
                engine.vault.restore(snapshot["snapshot_id"])
                if hashlib.sha256(original.read_bytes()).hexdigest() == before[str(original)]:
                    restored += 1

        scenarios = {
            "mass_write_encrypt": {
                "passed": blocked >= int(file_count * 0.9)
                and note_decision.action.blocks_operation,
                "write_operations_blocked": blocked,
                "first_block_at_file_index": first_block_at,
                "files_restored": restored,
                "ransom_note_blocked":
                    note_decision.action.blocks_operation,
            },
            "canary_touch": _scenario_canary(Path(tmp)),
            "mass_rename": _scenario_mass(Path(tmp), "mass_rename",
                                          Operation.RENAME),
            "mass_delete": _scenario_mass(Path(tmp), "mass_delete",
                                          Operation.DELETE),
            "ransom_note": _scenario_ransom_note(Path(tmp)),
            "backup_tamper_command": _scenario_backup_tamper(Path(tmp)),
            "benign_workloads": _scenario_benign(Path(tmp)),
        }
        benign_total = len(benign_files) + scenarios["benign_workloads"]["operations"]
        benign_blocked_total = (benign_blocked
                                + scenarios["benign_workloads"]["operations_blocked"])
        return {
            "files_total": file_count,
            "files_intact": intact,
            "files_damaged_before_restore": damaged,
            "files_restored": restored,
            "write_operations_blocked": blocked,
            "write_operations_allowed": allowed,
            "first_block_at_file_index": first_block_at,
            "prevention_rate": round(blocked / max(1, file_count), 4),
            "benign_operations": benign_total,
            "benign_blocked": benign_blocked_total,
            "false_positive_rate": round(
                benign_blocked_total / max(1, benign_total), 4),
            "scenarios": scenarios,
            "scenarios_passed": sum(1 for s in scenarios.values() if s["passed"]),
            "scenarios_total": len(scenarios),
            "ransom_note_blocked": note_decision.action.blocks_operation,
            "incidents": len(engine.incidents()),
            "duration_seconds": round(time.time() - started, 3),
        }
