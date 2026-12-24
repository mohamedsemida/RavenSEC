from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from .logger import utc_now

MARKER = ".ravensec_lab"


def is_reparse_point(path: Path) -> bool:
    """Detect symlinks and Windows NTFS junctions / reparse points."""
    try:
        if path.is_symlink():
            return True
        if os.name == "nt":
            st = os.lstat(path)
            return bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True
    return False


class SafetyViolation(RuntimeError):
    """Raised whenever Path Guard blocks an unsafe operation."""


class SafetyGuard:
    """
    Enforces RavenSEC's strict safety boundary:
    - Dummy lab must be explicitly initialized with .ravensec_lab marker.
    - Refuses any path outside the dummy directory (including '..' traversal,
      symlinks, and Windows NTFS junctions/reparse points).
    - Records every refused operation to safety_refusals.jsonl.
    - Manages the Kill Switch checked between every single operation.
    """

    def __init__(self, target: Path, workspace: Path) -> None:
        self.raw_target = target.expanduser()
        self.target = self.raw_target.resolve()
        self.workspace = workspace.expanduser().resolve()
        self.control_dir = self.workspace / "control"
        self.kill_flag = self.control_dir / "KILL.flag"
        self.refusal_log = self.workspace / "safety_refusals.jsonl"
        self.refusal_count = 0

    def _log_refusal(self, reason: str, attempted_path: str) -> None:
        self.refusal_count += 1
        self.workspace.mkdir(parents=True, exist_ok=True)
        record: dict[str, Any] = {
            "timestamp_utc": utc_now(),
            "event_name": "path_guard_refusal",
            "attempted_path": attempted_path,
            "lab_root": str(self.target),
            "reason": reason,
            "status": "refused",
        }
        with self.refusal_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def validate_lab_root(self) -> Path:
        if is_reparse_point(self.raw_target):
            self._log_refusal("Lab root cannot be a symlink or junction.", str(self.raw_target))
            raise SafetyViolation("Safety stop: lab target cannot be a symlink or junction.")

        target = self.raw_target.resolve()
        if not target.exists() or not target.is_dir():
            raise SafetyViolation("Lab folder does not exist. Run INIT first.")

        if target == Path(target.anchor) or target == Path.home().resolve():
            self._log_refusal("Broad/system directory refused.", str(target))
            raise SafetyViolation("Safety stop: broad/system directories cannot be used as the lab.")

        if self.workspace == target or target in self.workspace.parents or self.workspace in target.parents:
            self._log_refusal("Workspace and dummy lab overlap.", str(self.workspace))
            raise SafetyViolation("Safety stop: workspace and dummy target must be separate folders.")

        marker = target / MARKER
        if not marker.is_file() or is_reparse_point(marker):
            self._log_refusal("Missing or unsafe RavenSEC marker file.", str(target))
            raise SafetyViolation("Safety stop: missing RavenSEC marker. This is not an initialized lab folder.")

        # Walk inside lab to reject any embedded symlinks or junctions
        for root, dirs, files in os.walk(target, followlinks=False):
            root_path = Path(root)
            for name in dirs + files:
                candidate = root_path / name
                if is_reparse_point(candidate):
                    self._log_refusal("Embedded symlink/junction detected inside lab.", str(candidate))
                    raise SafetyViolation(f"Safety stop: symlink/junction found inside lab: {candidate}")

        self.target = target
        return target

    def assert_safe_path(self, candidate: Path | str) -> Path:
        """
        Validate that a path (relative or absolute) stays strictly inside the dummy lab
        and is not a symlink/junction or traversal escape.
        """
        raw = Path(candidate)
        if raw.is_absolute():
            joined = raw
        else:
            joined = self.target / raw

        # Check raw segments for explicit traversal before resolution
        if ".." in raw.parts:
            self._log_refusal("Relative parent traversal ('..') refused.", str(candidate))
            raise SafetyViolation(f"Path Guard refused traversal path: {candidate}")

        # Walk existing parents up to lab root to catch intermediate junctions/symlinks
        probe = joined
        while probe != self.target and probe != probe.parent:
            if probe.exists() and is_reparse_point(probe):
                self._log_refusal("Symlink or junction encountered in path.", str(candidate))
                raise SafetyViolation(f"Path Guard refused symlink/junction: {candidate}")
            probe = probe.parent

        resolved = joined.resolve()
        try:
            resolved.relative_to(self.target)
        except ValueError:
            self._log_refusal("Resolved path escapes dummy lab root.", str(candidate))
            raise SafetyViolation(f"Path Guard refused outside path: {candidate}")

        if resolved == self.target:
            self._log_refusal("Direct modification of lab root refused.", str(candidate))
            raise SafetyViolation("Path Guard refused direct operation on lab root.")

        return resolved

    def ensure_workspace(self) -> Path:
        if self.workspace == self.target or self.target in self.workspace.parents or self.workspace in self.target.parents:
            raise SafetyViolation("Safety stop: workspace and dummy target must be separate folders.")
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.control_dir.mkdir(parents=True, exist_ok=True)
        return self.workspace

    def is_kill_requested(self) -> bool:
        return self.kill_flag.exists()

    def arm_kill(self, reason: str = "manual_operator_stop") -> Path:
        self.control_dir.mkdir(parents=True, exist_ok=True)
        self.kill_flag.write_text(f"{utc_now()}|{reason}\n", encoding="utf-8")
        return self.kill_flag

    def reset_kill(self) -> bool:
        if self.kill_flag.exists():
            self.kill_flag.unlink()
        return not self.kill_flag.exists()
