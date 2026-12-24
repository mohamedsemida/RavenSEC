from __future__ import annotations

import hashlib
import json
import math
import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "3.0"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def shannon_entropy_file(path: Path, max_bytes: int = 1024 * 1024) -> float:
    with path.open("rb") as f:
        return shannon_entropy(f.read(max_bytes))


def process_info() -> dict[str, Any]:
    return {
        "pid": os.getpid(),
        "name": Path(os.sys.argv[0]).name if os.sys.argv else "ravensec_sim.exe",
        "parent_pid": os.getppid(),
    }


class GroundTruthLogger:
    """Independent JSON Lines logger matching the unified RavenSEC v3.0 schema."""

    def __init__(
        self,
        run_dir: Path,
        workspace: Path,
        run_id: str,
        family: str,
        scenario_id: str,
        mode: str,
        variation: str,
        vm_role: str = "unprotected",
    ) -> None:
        self.run_dir = run_dir
        self.workspace = workspace
        self.run_id = run_id
        self.family = family
        self.scenario_id = scenario_id
        self.mode = mode
        self.variation = variation
        self.vm_role = vm_role
        self.events: list[dict[str, Any]] = []
        self.run_jsonl = run_dir / "ground_truth.jsonl"
        self.compat_jsonl = run_dir / "events.jsonl"
        self.global_jsonl = workspace / "event_collection.jsonl"
        self._proc = process_info()

    def emit(
        self,
        behavior: str,
        event_name: str,
        event_type: str = "genuine",
        classification: str = "detect_only",
        mitre_attck_id: str | None = None,
        target_path: str | None = None,
        sha256_before: str | None = None,
        sha256_after: str | None = None,
        entropy_before: float | None = None,
        entropy_after: float | None = None,
        defender_decision: str = "not_applicable",
        status: str = "ok",
        **extra: Any,
    ) -> dict[str, Any]:
        event: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "event_id": f"sim-{uuid.uuid4().hex[:12]}",
            "run_id": self.run_id,
            "timestamp_utc": utc_now(),
            "source": "Simulator",
            "event_type": event_type,  # genuine | synthetic
            "vm_role": self.vm_role,
            "family": self.family,
            "scenario_id": self.scenario_id,
            "mode": self.mode,
            "variation": self.variation,
            "behavior": behavior,
            "event_name": event_name,
            "classification": classification,  # blockable | detect_only | synthetic | benign | control | metadata
            "mitre_attck_id": mitre_attck_id,
            "process": self._proc,
            "target_path": target_path,
            "sha256_before": sha256_before,
            "sha256_after": sha256_after,
            "entropy_before": entropy_before,
            "entropy_after": entropy_after,
            "defender_decision": defender_decision,
            "status": status,
            **extra,
        }
        self.events.append(event)
        line = json.dumps(event, ensure_ascii=False)
        for path in (self.run_jsonl, self.compat_jsonl, self.global_jsonl):
            with path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        return event
