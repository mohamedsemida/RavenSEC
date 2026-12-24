"""Explainable behavioral risk scoring with exponential decay.

Every point is attributable to a named indicator so an operator (or an
examiner) can see exactly why a process was throttled, denied, suspended, or
terminated. Conclusive indicators (canary touch, backup/shadow-copy tamper
combined with mutation) floor the score regardless of prior history.
"""
from __future__ import annotations

import math
import threading
import time

from .config import DefenseConfig
from .entropy import entropy_jump
from .models import FileEvent, Indicator, Operation, ProcessIdentity, RiskAssessment, TrustLevel
from .policy import PathClassification
from .telemetry import WindowStats

_SUSPICIOUS_PARENTS = ("winword", "excel", "powerpnt", "outlook", "chrome",
                       "msedge", "firefox", "wscript", "cscript", "mshta",
                       "rundll32", "regsvr32", "powershell", "cmd.exe")


class RiskEngine:
    def __init__(self, config: DefenseConfig):
        self.config = config
        self._state: dict[str, tuple[float, float]] = {}  # key -> (score, ts)
        self._lock = threading.Lock()

    def _decayed_prior(self, key: str, now: float) -> float:
        score, ts = self._state.get(key, (0.0, now))
        half_life = max(1.0, self.config.risk_half_life_seconds)
        return score * math.pow(0.5, max(0.0, now - ts) / half_life)

    def assess(self, event: FileEvent, identity: ProcessIdentity, stats: WindowStats,
               classification: PathClassification, trust: TrustLevel,
               is_canary: bool = False, backup_tamper: bool = False) -> RiskAssessment:
        cfg = self.config
        indicators: list[Indicator] = []
        mutating = event.operation.is_mutating

        if is_canary and mutating:
            indicators.append(Indicator("canary_touched", 60,
                "Process modified a canary file that no legitimate program should touch",
                conclusive=True))
        if backup_tamper:
            indicators.append(Indicator("backup_tamper", 55,
                "Attempt to delete/disable shadow copies or backups",
                conclusive=mutating))
        if classification.defense_owned and mutating:
            indicators.append(Indicator("defense_tamper", 60,
                "Attempt to modify RavenSEC Defense state", conclusive=True))
        if classification.ransom_note and event.operation in (
                Operation.CREATE_WRITE, Operation.WRITE, Operation.RENAME):
            indicators.append(Indicator("ransom_note", 35,
                "Creation of a file matching ransom-note naming patterns"))
        # Mass mutation is measured in DISTINCT files, not write
        # events: with every event now reaching the service (no
        # THROTTLE reply for the driver to cache), ordinary work --
        # zipfile writing an archive chunk by chunk, log appends --
        # produces dozens of writes to one file and crossed deny in
        # the 1.1.12 VM benign run (score 63). Ransomware mutates
        # many distinct files; benign work mutates few.
        # Distinct EXISTING files: creating backup copies, an archive
        # and logs is not mass mutation of user data (1.1.13 VM benign
        # run reached the conclusive burst on creations alone).
        if stats.distinct_existing_mutated_paths >= cfg.mass_mutation_threshold:
            over = stats.distinct_existing_mutated_paths / max(
                1, cfg.mass_mutation_threshold)
            indicators.append(Indicator("mass_mutation", min(40.0, 20 + 10 * over),
                f"{stats.distinct_existing_mutated_paths} distinct existing "
                "files mutated in the telemetry window"))
        elif stats.distinct_existing_mutated_paths >= max(
                5, cfg.mass_mutation_threshold // 3):
            indicators.append(Indicator("elevated_mutation", 10,
                f"{stats.distinct_existing_mutated_paths} distinct existing "
                "files mutated in the telemetry window"))
        if (trust is TrustLevel.UNKNOWN and not identity.signed
                and classification.sensitive
                and stats.high_entropy_writes >= 3):
            indicators.append(Indicator(
                "repeated_high_entropy_overwrite", 30,
                f"{stats.high_entropy_writes} protected files overwritten with "
                "near-random content by an unsigned unknown process"))
        # Early conclusive impact: ransomware modifies a file and renames
        # it to a new extension file-by-file, so the second
        # extension-changing rename amid mutations is already conclusive.
        # Waiting for the mass-mutation threshold lets many files change
        # first. Benign work (edits, backup copies, one same-extension
        # rename) never produces an extension-changing rename at all.
        if stats.extension_change_renames >= 2 and stats.existing_mutations >= 4:
            indicators.append(Indicator(
                "early_extension_rename_impact", 40,
                "Repeated extension-changing renames combined with file "
                "mutation is conclusive ransomware behavior",
                conclusive=True))
        # Burst impact for families that modify many files before any
        # rename: an unsigned unknown process rapidly mutating many
        # distinct sensitive files across directories. Calibrated above
        # benign workloads (a few edits/copies/archive in one tree).
        if (trust is TrustLevel.UNKNOWN and not identity.signed
                and classification.sensitive
                and stats.distinct_existing_mutated_paths >= 14
                and stats.existing_mutations >= 16
                and stats.distinct_existing_dirs >= 4):
            indicators.append(Indicator(
                "burst_sensitive_mutation", 40,
                f"{stats.distinct_existing_mutated_paths} distinct existing "
                f"files mutated across {stats.distinct_existing_dirs} "
                "directories by an "
                "unsigned unknown process",
                conclusive=True))
        # Conclusive from signals that demonstrably arrive even when
        # rename events are lost/throttled in the driver: rapid
        # mutation of many DISTINCT EXISTING sensitive files.
        # Creations do not count: in the 1.1.13 VM run the benign
        # workload (2 edits, backup copies, one archive, logs, one
        # same-extension rename) reached 12 distinct sensitive
        # mutated paths counting copy destinations/archive/logs and
        # this rule floored the score to 90 on the rename. Benign
        # existing-file mutations are only the 2 edits + 1 rename;
        # LockBit impact mutates an existing dummy file per step and
        # crosses 12 within the first dozen files (the extension-
        # rename rule normally fires far earlier).
        if (trust is TrustLevel.UNKNOWN and not identity.signed
                and classification.sensitive
                and stats.distinct_existing_sensitive_mutated_paths >= 12
                and stats.existing_mutations >= 14
                and stats.distinct_existing_dirs >= 3):
            indicators.append(Indicator(
                "distinct_sensitive_burst", 40,
                f"{stats.distinct_existing_sensitive_mutated_paths} distinct "
                "existing sensitive files mutated across "
                f"{stats.distinct_existing_dirs} directories by an unsigned "
                "unknown process",
                conclusive=True))
        if stats.existing_mutations >= cfg.mass_mutation_threshold and (
                stats.extension_change_renames >= 3 or stats.renames >= 6):
            indicators.append(Indicator(
                "mass_mutation_with_renames", 25,
                "Mass file mutation combined with extension-changing "
                "renames is conclusive ransomware behavior",
                conclusive=True))
        if stats.extension_change_renames >= 3:
            indicators.append(Indicator(
                "extension_change_renames", 20,
                f"{stats.extension_change_renames} renames changed file extensions"))
        if stats.distinct_existing_dirs >= 12:
            indicators.append(Indicator("many_directories", 12,
                f"Existing-file mutations span "
                f"{stats.distinct_existing_dirs} directories"))
        if stats.distinct_existing_extensions >= 6:
            indicators.append(Indicator("many_extensions", 10,
                f"Existing-file mutations span "
                f"{stats.distinct_existing_extensions} file extensions"))
        if stats.renames >= 6:
            indicators.append(Indicator("rename_burst", 22,
                f"{stats.renames} renames in the telemetry window"))
        if stats.deletes >= 6:
            indicators.append(Indicator("delete_burst", 22,
                f"{stats.deletes} deletes in the telemetry window"))
        jump = entropy_jump(event.entropy_before, event.entropy_after)
        if event.entropy_after is not None and event.entropy_after >= 7.5 and jump >= 1.0:
            indicators.append(Indicator("entropy_jump", 20,
                f"Content entropy rose {event.entropy_before:.2f} -> "
                f"{event.entropy_after:.2f} bits/byte"))
        elif event.entropy_after is not None and event.entropy_after >= 7.8 and mutating \
                and stats.mutations >= 5:
            indicators.append(Indicator("high_entropy_writes", 10,
                "Repeated writes of near-random (encrypted-looking) content"))
        if classification.archive and stats.reads >= 30 and mutating:
            indicators.append(Indicator("staging_archive", 15,
                "Bulk reads followed by archive creation (collection/staging)"))
        if trust is TrustLevel.UNKNOWN and not identity.signed and mutating:
            indicators.append(Indicator("unsigned_unknown", 8,
                "Unsigned, previously unseen executable modifying files"))
        parent = (identity.parent_image_path or "").lower()
        if mutating and any(p in parent for p in _SUSPICIOUS_PARENTS):
            indicators.append(Indicator("suspicious_lineage", 10,
                "File-mutating process spawned by a document/browser/script host"))
        if classification.sensitive and mutating and trust is TrustLevel.UNKNOWN:
            indicators.append(Indicator("sensitive_target", 5,
                "Unknown process modifying protected user files"))

        now = event.timestamp or time.time()
        with self._lock:
            prior = self._decayed_prior(identity.key, now)
            fresh = sum(i.points for i in indicators)
            # Fresh indicators already include cumulative window statistics,
            # so prior history only floors the score (with decay) instead of
            # re-counting static traits on every event. A process that stops
            # misbehaving is rehabilitated as the prior decays.
            score = min(100.0, max(fresh, prior * 0.92))
            conclusive = any(i.conclusive for i in indicators)
            if conclusive:
                score = max(score, 90.0)
            self._state[identity.key] = (score, now)
            if len(self._state) > 4096:  # bound memory
                oldest = min(self._state, key=lambda k: self._state[k][1])
                self._state.pop(oldest, None)
        return RiskAssessment(score=round(score, 2), indicators=indicators,
                              conclusive=conclusive)

    def clear(self, process_key: str) -> None:
        with self._lock:
            self._state.pop(process_key, None)

    def current_score(self, process_key: str, now: float | None = None) -> float:
        with self._lock:
            return round(self._decayed_prior(process_key, now or time.time()), 2)
