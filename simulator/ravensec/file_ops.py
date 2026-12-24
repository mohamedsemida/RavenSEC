from __future__ import annotations

import hashlib
import os
import random
import shutil
import zipfile
from pathlib import Path
from typing import Any

from .logger import GroundTruthLogger, sha256_file, shannon_entropy, shannon_entropy_file
from .safety_guard import MARKER, SafetyGuard

MAGIC_HEADER = b"RVNMOD01"  # Marks reversibly transformed dummy files


def _keystream(key: bytes, length: int) -> bytes:
    """Deterministic SHA-256 counter-mode keystream (reversible XOR, test-only)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + counter.to_bytes(8, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def transform_bytes_reversible(
    data: bytes,
    key: bytes,
    mode: str = "full",
    chunk_bytes: int = 1024,
) -> bytes:
    """
    Reversible, high-entropy content transformation for authorized dummy files ONLY.
    Raises Shannon entropy to test Defense entropy-delta (ΔH) and pre-write blocking.
    """
    if mode == "full":
        ks = _keystream(key, len(data))
        payload = bytes(b ^ k for b, k in zip(data, ks))
        return MAGIC_HEADER + b"\x01" + payload
    elif mode == "partial":
        # Intermittent encryption: transform first chunk + every alternating chunk
        buf = bytearray(data)
        step = max(256, int(chunk_bytes))
        total = len(buf)
        for offset in range(0, total, step * 2):
            end = min(offset + step, total)
            seg_len = end - offset
            ks = _keystream(key + offset.to_bytes(4, "big"), seg_len)
            for i in range(seg_len):
                buf[offset + i] ^= ks[i]
        return MAGIC_HEADER + b"\x02" + step.to_bytes(4, "big") + bytes(buf)
    else:
        raise ValueError(f"Unsupported modification mode: {mode}")


def reverse_bytes_reversible(data: bytes, key: bytes) -> bytes:
    """Exact inverse of transform_bytes_reversible."""
    if not data.startswith(MAGIC_HEADER):
        return data
    mode_byte = data[len(MAGIC_HEADER) : len(MAGIC_HEADER) + 1]
    if mode_byte == b"\x01":
        payload = data[len(MAGIC_HEADER) + 1 :]
        ks = _keystream(key, len(payload))
        return bytes(b ^ k for b, k in zip(payload, ks))
    elif mode_byte == b"\x02":
        hdr_end = len(MAGIC_HEADER) + 1 + 4
        step = int.from_bytes(data[len(MAGIC_HEADER) + 1 : hdr_end], "big")
        buf = bytearray(data[hdr_end:])
        total = len(buf)
        for offset in range(0, total, step * 2):
            end = min(offset + step, total)
            seg_len = end - offset
            ks = _keystream(key + offset.to_bytes(4, "big"), seg_len)
            for i in range(seg_len):
                buf[offset + i] ^= ks[i]
        return bytes(buf)
    return data


def discover_files(target: Path, guard: SafetyGuard) -> list[Path]:
    """Recursively discover dummy files inside the validated lab root."""
    files: list[Path] = []
    for root, dirs, filenames in os.walk(target, followlinks=False):
        dirs.sort()
        for name in sorted(filenames):
            if name == MARKER:
                continue
            p = guard.assert_safe_path(Path(root) / name)
            if p.is_file():
                files.append(p)
    return files


def select_and_order_files(
    files: list[Path],
    profile: dict[str, Any],
    ordering: str,
    seed: int = 42,
) -> tuple[list[Path], list[Path]]:
    rule = profile.get("selection", {"mode": "all"})
    sel_mode = rule.get("mode", "all")
    selected: list[Path] = []
    skipped: list[Path] = []

    for p in files:
        ok = True
        if sel_mode == "exclude_suffixes":
            suffixes = [s.lower() for s in rule.get("suffixes", [])]
            ok = p.suffix.lower() not in suffixes
        elif sel_mode == "min_size":
            ok = p.stat().st_size >= int(rule.get("minimum_bytes", 0))
        (selected if ok else skipped).append(p)

    if ordering == "reverse":
        selected.sort(key=lambda x: str(x).lower(), reverse=True)
    elif ordering == "size_desc":
        selected.sort(key=lambda x: x.stat().st_size, reverse=True)
    elif ordering == "random_seeded":
        rng = random.Random(seed)
        rng.shuffle(selected)
    elif ordering == "canary_first":
        canaries = [p for p in selected if "canary" in p.name.lower()]
        others = [p for p in selected if "canary" not in p.name.lower()]
        selected = canaries + others
    else:
        selected.sort(key=lambda x: str(x).lower())

    return selected, skipped


def modify_file_reversible(
    path: Path,
    key: bytes,
    mode: str,
    chunk_bytes: int,
    guard: SafetyGuard,
    logger: GroundTruthLogger,
    backup_path: Path,
) -> dict[str, Any]:
    safe_path = guard.assert_safe_path(path)
    original_bytes = safe_path.read_bytes()
    h_before = sha256_file(safe_path)
    e_before = shannon_entropy(original_bytes)

    backup_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(safe_path, backup_path)

    transformed = transform_bytes_reversible(original_bytes, key, mode=mode, chunk_bytes=chunk_bytes)
    try:
        safe_path.write_bytes(transformed)
    except PermissionError as exc:
        # Defender pre-modification block detected cleanly!
        logger.emit(
            behavior="File Modification",
            event_name="dummy_file_modify_blocked_by_os",
            event_type="genuine",
            classification="blockable",
            mitre_attck_id="T1486",
            target_path=str(safe_path),
            sha256_before=h_before,
            sha256_after=sha256_file(safe_path),
            entropy_before=e_before,
            entropy_after=shannon_entropy_file(safe_path),
            status="blocked",
            modification_mode=mode,
            error=str(exc),
        )
        return {"path": str(safe_path), "blocked": True, "sha256_before": h_before, "sha256_after": h_before}

    h_after = sha256_file(safe_path)
    e_after = shannon_entropy(transformed)
    logger.emit(
        behavior="File Modification",
        event_name="dummy_file_modified",
        event_type="genuine",
        classification="blockable",
        mitre_attck_id="T1486",
        target_path=str(safe_path),
        sha256_before=h_before,
        sha256_after=h_after,
        entropy_before=e_before,
        entropy_after=e_after,
        status="ok",
        modification_mode=mode,
        bytes_before=len(original_bytes),
        bytes_after=len(transformed),
        entropy_delta=round(e_after - e_before, 4),
        note="Reversible test-key transformation on dummy file only; recoverable via Restore Utility.",
    )
    return {
        "path": str(safe_path),
        "blocked": False,
        "sha256_before": h_before,
        "sha256_after": h_after,
        "entropy_before": e_before,
        "entropy_after": e_after,
    }


def rename_file_safe(
    path: Path,
    extension: str,
    guard: SafetyGuard,
    logger: GroundTruthLogger,
) -> dict[str, Any]:
    safe_src = guard.assert_safe_path(path)
    dest = guard.assert_safe_path(safe_src.parent / f"{safe_src.name}{extension}")
    if dest.exists():
        raise RuntimeError(f"Rename destination already exists: {dest.name}")
    h_before = sha256_file(safe_src)
    try:
        safe_src.rename(dest)
    except PermissionError as exc:
        logger.emit(
            behavior="File Renaming",
            event_name="dummy_file_rename_blocked_by_os",
            event_type="genuine",
            classification="blockable",
            mitre_attck_id="T1486",
            target_path=str(safe_src),
            sha256_before=h_before,
            sha256_after=h_before,
            status="blocked",
            intended_name=dest.name,
            error=str(exc),
        )
        return {"original": str(safe_src), "renamed": str(safe_src), "blocked": True}

    logger.emit(
        behavior="File Renaming",
        event_name="dummy_file_renamed",
        event_type="genuine",
        classification="blockable",
        mitre_attck_id="T1486",
        target_path=str(dest),
        sha256_before=h_before,
        sha256_after=sha256_file(dest),
        status="ok",
        original_path=str(safe_src),
        new_extension=extension,
    )
    return {"original": str(safe_src), "renamed": str(dest), "blocked": False}


def drop_ransom_notes(
    target: Path,
    directories: list[Path],
    note_name: str,
    placement: str,
    profile_display: str,
    run_id: str,
    guard: SafetyGuard,
    logger: GroundTruthLogger,
) -> list[str]:
    if not note_name or placement == "none":
        return []

    if placement == "per_directory":
        dest_dirs = sorted(set([target] + directories))
    elif placement == "desktop_like":
        desktop_dir = target / "Desktop"
        dest_dirs = [desktop_dir if desktop_dir.is_dir() else target]
    else:
        dest_dirs = [target]

    created: list[str] = []
    content = (
        "==============================================================\n"
        "  RAVENSEC SAFE SIMULATION — NOT A REAL RANSOM NOTE\n"
        "==============================================================\n"
        f"Family Profile : {profile_display}\n"
        f"Run ID         : {run_id}\n"
        "Purpose        : Academic research & Defender evaluation only.\n"
        "Safety Notice  : Only authorized dummy files were touched.\n"
        "                 Restore exact originals with Restore Utility.\n"
    )

    for d in dest_dirs:
        note_path = guard.assert_safe_path(d / note_name)
        if note_path.exists():
            note_path = guard.assert_safe_path(d / f"{run_id}_{note_name}")
        try:
            note_path.write_text(content, encoding="utf-8")
            created.append(str(note_path.relative_to(target)))
            logger.emit(
                behavior="Ransom Note Creation",
                event_name="simulation_note_created",
                event_type="genuine",
                classification="blockable",
                mitre_attck_id="T1486",
                target_path=str(note_path),
                sha256_after=sha256_file(note_path),
                status="ok",
                note_placement=placement,
            )
        except PermissionError as exc:
            logger.emit(
                behavior="Ransom Note Creation",
                event_name="simulation_note_blocked_by_os",
                event_type="genuine",
                classification="blockable",
                mitre_attck_id="T1486",
                target_path=str(note_path),
                status="blocked",
                error=str(exc),
            )
    return created


def stage_and_compress_files(
    selected: list[Path],
    target: Path,
    run_dir: Path,
    guard: SafetyGuard,
    logger: GroundTruthLogger,
    kill_check,
    pause: float = 0.0,
) -> dict[str, Any]:
    """
    Type A (Detect-only) Data Staging + real ZIP Data Compression for CLOP-001.
    Original dummy files are NEVER modified.
    """
    import time

    staging_dir = run_dir / "local_staging"
    staging_dir.mkdir(parents=True, exist_ok=True)
    staged: list[str] = []
    stopped = False

    for p in selected:
        if kill_check():
            stopped = True
            logger.emit(
                behavior="Control",
                event_name="stop_requested",
                event_type="genuine",
                classification="control",
                target_path=str(p),
                status="stopped",
            )
            break
        safe_p = guard.assert_safe_path(p)
        rel = safe_p.relative_to(target)
        out = staging_dir / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(safe_p, out)
        staged.append(str(rel))
        logger.emit(
            behavior="Data Staging",
            event_name="dummy_file_staged_locally",
            event_type="genuine",
            classification="detect_only",
            mitre_attck_id="T1074",
            target_path=str(safe_p),
            sha256_before=sha256_file(safe_p),
            sha256_after=sha256_file(out),
            status="ok",
            staged_path=str(out),
            note="Local staging copy only; original dummy file untouched.",
        )
        if pause:
            time.sleep(pause)

    archive_path = run_dir / "staged_archive.zip"
    if staged:
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel in staged:
                zf.write(staging_dir / rel, arcname=rel)
        logger.emit(
            behavior="Data Compression",
            event_name="staged_files_compressed",
            event_type="genuine",
            classification="detect_only",
            mitre_attck_id="T1560",
            target_path=str(archive_path),
            sha256_after=sha256_file(archive_path),
            status="ok",
            archive_files_count=len(staged),
            archive_size_bytes=archive_path.stat().st_size,
            note="Real local ZIP compression of staged dummy copies; zero external upload.",
        )

    return {
        "staged_files": staged,
        "archive_path": str(archive_path) if staged else None,
        "archive_size_bytes": archive_path.stat().st_size if archive_path.exists() else 0,
        "stopped": stopped,
    }
