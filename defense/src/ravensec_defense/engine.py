"""Core decision engine.

Pipeline per file event:
  identity -> trust -> path classification -> telemetry -> risk ->
  graduated action, with copy-on-write snapshotting before an untrusted
  process is allowed to modify a protected file, so anything damaged before
  the block threshold can be restored and verified.
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from .canary import CanaryManager
from .config import VERSION, DefenseConfig
from .entropy import file_entropy
from .eventlog import EventLog
from .models import (Action, Decision, FileEvent, Incident, Operation,
                     ProcessIdentity, RiskAssessment, TrustLevel)
from .paths import to_win32_path
from .policy import TrustPolicy
from .response import resume_tree, suspend_tree, terminate_tree
from .risk import RiskEngine
from .telemetry import TelemetryStore
from .vault import SnapshotVault


class DefenseEngine:
    def __init__(self, config: DefenseConfig | None = None, *,
                 enable_response: bool = True):
        self.config = (config or DefenseConfig()).validate()
        self.policy = TrustPolicy(self.config)
        self.telemetry = TelemetryStore(self.config.window_seconds)
        self.risk_engine = RiskEngine(self.config)
        self.vault = SnapshotVault(self.config.vault_dir, self.config.quarantine_dir,
                                   self.config.vault_capacity_bytes,
                                   self.config.snapshot_max_file_bytes)
        self.canaries = CanaryManager(self.config.state_path,
                                      self.config.canaries_per_root)
        self.event_log = EventLog(self.config.log_dir,
                                  self.config.event_log_max_bytes,
                                  self.config.event_log_backups)
        self.enable_response = enable_response and self.config.respond_to_processes
        self._incidents: dict[str, Incident] = {}
        self._suspended: dict[str, int] = {}
        # Per-process copy-on-write tracking for auto-restore: the first
        # snapshot of each original path, rename original->target pairs,
        # and sensitive files the process created. On a conclusive
        # incident these are used to return every touched file to its
        # original name and content.
        self._tracked_snapshots: dict[str, dict[str, str]] = {}
        self._tracked_renames: dict[str, list[tuple[str, str]]] = {}
        self._tracked_created: dict[str, list[str]] = {}
        # Every path this process created (any classification), for
        # scoring: later writes to it are creation, not mutation of a
        # pre-existing user file. Separate from _tracked_created,
        # which is the narrower auto-restore removal list.
        self._created_paths: dict[str, set[str]] = {}
        # When tracking for a process began; bounds the sibling-variant
        # sweep in auto-restore so pre-existing user files are preserved.
        self._tracked_since: dict[str, float] = {}
        # Restore sessions retained across the settle re-check pass.
        self._restore_sessions: dict[str, dict] = {}
        self._restore_threads: list[threading.Thread] = []
        # Paths this process is currently auto-restoring; our own restore
        # writes must never be scored or blocked by ourselves.
        self._restoring_paths: set[str] = set()
        # Processes conclusively identified as ransomware-like:
        # every subsequent mutating operation is denied at once.
        # Deny-only (default): the process is NOT terminated, so
        # e.g. a simulator GUI stays open showing the blocks.
        self._blocked_processes: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()
        self._started_at = time.time()
        self._decisions = 0
        self._blocked = 0

    # ------------------------------------------------------------------
    def decide(self, event: FileEvent, *, execute_response: bool = True) -> Decision:
        identity = event.process
        # Our own auto-restore writes: always allow, never score. The
        # restore runs on its own thread, so these events arrive through
        # the normal driver path while the guard set is populated.
        if identity.pid == os.getpid() and self._restoring_paths:
            win32 = to_win32_path(event.path).lower()
            with self._lock:
                restoring = set(self._restoring_paths)
            if win32 in restoring or any(
                    win32.startswith(p) for p in restoring):
                return Decision(action=Action.ALLOW,
                                risk=RiskAssessment(score=0.0, indicators=[]),
                                trust=TrustLevel.SYSTEM,
                                reason="RavenSEC auto-restore write")
        trust = self.policy.classify_process(identity)
        if event.operation.is_mutating and self.config.mode != "monitor_only":
            with self._lock:
                entry = self._blocked_processes.get(identity.key)
                blocked_reason = None
                if entry is not None:
                    reason_text, marked_at = entry
                    if (time.time() - marked_at
                            >= self.config.blocked_process_cooldown_seconds):
                        # Cooldown expired: back to normal scoring.
                        # Telemetry/risk history for the incident is
                        # cleared too, or the retained conclusive
                        # indicators would re-block benign work from
                        # the same process; a renewed attack still
                        # hits the early conclusive rule by its second
                        # extension-changing rename.
                        self._blocked_processes.pop(identity.key, None)
                        self.telemetry.clear(identity.key)
                        self.risk_engine.clear(identity.key)
                        # Full reset: incident tracking must not leak
                        # into post-cooldown scoring/restore either.
                        # Denied attempts during cooldown never reach
                        # telemetry/risk (early return below), so they
                        # neither extend the cooldown nor retain
                        # indicators.
                        for tracked in (self._tracked_snapshots,
                                        self._tracked_renames,
                                        self._tracked_created,
                                        self._created_paths,
                                        self._tracked_since,
                                        self._restore_sessions):
                            tracked.pop(identity.key, None)
                    else:
                        blocked_reason = reason_text
            if blocked_reason:
                decision = Decision(
                    action=Action.DENY,
                    risk=RiskAssessment(score=100.0, indicators=[]),
                    trust=trust,
                    reason=f"process blocked ({blocked_reason}); "
                           "mutation denied, process left running")
                with self._lock:
                    self._decisions += 1
                    self._blocked += 1
                    decision.incident_id = self._record_incident_locked(
                        event, decision).incident_id
                self.event_log.append("decision", {
                    "event": event.to_dict(),
                    "decision": decision.to_dict()})
                return decision
        # Classify on Win32-normalized paths: driver events carry NT
        # device paths (\Device\HarddiskVolume3\...), against which
        # drive-letter protected/excluded roots never match -- in the
        # 1.1.10 VM run ProgramData\Microsoft\Search and AppData cache
        # noise was therefore scored (score 38) and snapshotted on the
        # single message worker instead of taking the fast path,
        # delaying attack decisions past the driver timeout.
        win32_path = to_win32_path(event.path)
        win32_target = to_win32_path(event.target_path) if event.target_path else ""
        classification = self.policy.classify_path(win32_path, win32_target)
        is_canary = (self.canaries.is_canary(event.path)
                     or self.canaries.is_canary(win32_path)
                     or bool(event.flags & 2))
        backup_tamper = (
            classification.backup_critical and event.operation.is_mutating
        ) or self.policy.is_backup_tamper_text(identity.command_line)
        # Fast path: ordinary writes by trusted/system processes, and
        # writes to excluded OS cache/log subtrees by ANY process, must
        # not queue behind risk assessment/snapshotting on the single
        # driver message worker, or real attack events time out in the
        # driver (2 s) and fall back to local allow -- the 1.1.10 VM
        # regression. Unknown-process mutations anywhere else are
        # still fully scored and tracked (1.1.10 variant fix): only
        # the narrow excluded cache/log subtrees bypass, and renames/
        # deletes even there are still scored.
        if (not classification.protected and not is_canary
                and not backup_tamper and not classification.defense_owned
                and event.operation.value in (1, 2, 5, 6)
                and (classification.excluded
                     or (not classification.sensitive
                         and trust in (TrustLevel.SYSTEM,
                                       TrustLevel.TRUSTED)))):
            return Decision(action=Action.ALLOW,
                            risk=RiskAssessment(score=0.0, indicators=[]),
                            trust=trust, reason="non-protected path")
        # Did this mutation hit a file that already existed, or is the
        # process creating a new one (backup-copy destination, archive,
        # log)? The driver holds the operation pre-write, so existence
        # on disk is ground truth; a file this same process created
        # earlier in the window is still a creation, not an existing
        # user file being mutated. Conclusive burst scoring uses only
        # existing-file mutations -- in the 1.1.13 VM run benign
        # backup copies + archive + logs counted as 12 distinct
        # sensitive mutations and floored the score to 90.
        existing_mutation = False
        if event.operation.is_mutating:
            if event.operation in (Operation.RENAME, Operation.DELETE,
                                   Operation.SET_INFORMATION):
                existing_mutation = True
            else:
                with self._lock:
                    process_created = win32_path in self._created_paths.get(
                        identity.key, set())
                if not process_created:
                    if event.file_size > 0:
                        # Driver reports the pre-write end-of-file:
                        # nonzero means existing content is at stake.
                        existing_mutation = True
                    elif os.name != "nt" and (
                            (len(win32_path) > 2 and win32_path[1] == ":")
                            or win32_path.lower().startswith("\\device\\")):
                        # Windows drive path that cannot be stat'ed
                        # from this OS (synthetic/driver-shaped event
                        # in tests): existence is unverifiable, so do
                        # not blind the conclusive rules.
                        existing_mutation = True
                    else:
                        try:
                            existing_mutation = Path(win32_path).is_file()
                        except OSError:
                            existing_mutation = False
        stats = self.telemetry.record(
            event, sensitive=bool(classification.sensitive
                                  or classification.protected),
            existing_mutation=existing_mutation)

        risk = self.risk_engine.assess(event, identity, stats, classification,
                                       trust, is_canary=is_canary,
                                       backup_tamper=bool(backup_tamper))
        action, reason = self._choose_action(event, trust, classification,
                                             is_canary, bool(backup_tamper), risk)

        snapshot_id = ""
        allowed = action in (Action.ALLOW, Action.MONITOR, Action.THROTTLE)
        # Track every allowed mutation by an unknown/restricted process
        # that reaches scoring (the fast path above already excluded
        # ordinary non-sensitive system noise). Gating tracking on
        # protected/sensitive classification let the first renamed
        # variant of a non-sensitive file (e.g. .log outside a
        # protected root) escape auto-restore in the 1.1.9 VM run.
        if (allowed and event.operation.is_mutating
                and not classification.excluded
                and trust in (TrustLevel.UNKNOWN, TrustLevel.RESTRICTED)):
            snapshot_id = self._track_before_mutation(
                event, win32_path, win32_target, classification)

        delay_ms = 250 if action is Action.THROTTLE else 0
        decision = Decision(action=action, risk=risk, trust=trust, reason=reason,
                            delay_ms=delay_ms, snapshot_id=snapshot_id)

        if self.config.mode == "monitor_only" and action.blocks_operation:
            decision = Decision(action=Action.MONITOR, risk=risk, trust=trust,
                                reason=f"monitor-only mode; would have: {reason}",
                                snapshot_id=snapshot_id)

        # A plain DENY (score >= deny threshold, not conclusive) of a
        # mutating sensitive/protected operation by an unknown or
        # restricted process also marks it blocked and triggers
        # auto-restore. In the 1.1.10 VM run the only attack decision
        # that landed in time was one DENY score=57; because it was
        # not conclusive the process was not marked, so the attack
        # simply continued file by file. Deny-only still applies:
        # the process is left running, GUI stays open.
        mark_blocked = (
            decision.action.blocks_operation
            and self.config.mode != "monitor_only"
            and (risk.conclusive
                 or decision.action in (Action.DENY_AND_SUSPEND,
                                        Action.DENY_TERMINATE_QUARANTINE)
                 or (decision.action is Action.DENY
                     and event.operation.is_mutating
                     and trust in (TrustLevel.UNKNOWN,
                                   TrustLevel.RESTRICTED)
                     and (classification.sensitive
                          or classification.protected))))
        with self._lock:
            self._decisions += 1
            if decision.action.blocks_operation:
                self._blocked += 1
                incident = self._record_incident_locked(event, decision)
                decision.incident_id = incident.incident_id
                if mark_blocked:
                    self._blocked_processes[identity.key] = (reason, time.time())
                    if len(self._blocked_processes) > 1024:
                        self._blocked_processes.pop(
                            next(iter(self._blocked_processes)), None)

        self.event_log.append("decision", {
            "event": event.to_dict(), "decision": decision.to_dict()})

        if execute_response and self.enable_response:
            # Terminate/suspend first: auto-restore must never fight a
            # still-running attacker for the same files.
            self._execute_response(event, decision)
        if mark_blocked:
            if execute_response:
                # Background thread: restore writes generate new driver
                # events, and the single message worker must stay free to
                # answer them (the guard above allows them).
                thread = threading.Thread(
                    target=self._auto_restore_delayed,
                    args=(event.process.key,), daemon=True,
                    name="ravendefense-auto-restore")
                with self._lock:
                    self._restore_threads = [
                        t for t in self._restore_threads if t.is_alive()]
                    self._restore_threads.append(thread)
                thread.start()
            else:
                # Test/evaluation harness: no driver worker to deadlock,
                # restore synchronously for deterministic results.
                self.auto_restore(event.process.key)
        return decision

    # ------------------------------------------------------------------
    def _track_before_mutation(self, event: FileEvent, win32_path: str,
                               win32_target: str, classification) -> str:
        """Snapshot the original once per process+path; track renames and
        sensitive creations so a conclusive incident can be undone fully."""
        key = event.process.key
        with self._lock:
            self._tracked_since.setdefault(key, time.time())
        snapshot_id = ""
        try:
            exists = Path(win32_path).is_file()
        except OSError:
            exists = False
        # A file this same process just created (backup/staging copy,
        # archive, note) is not an original worth snapshotting, and it
        # is typically still open for writing with sharing denied --
        # hashing it raises PermissionError. Skip it; auto-restore
        # removes process-created files instead of restoring them.
        with self._lock:
            process_created = win32_path in self._created_paths.get(key, set())
        if self.config.copy_on_write and exists and not process_created:
            with self._lock:
                tracked = self._tracked_snapshots.setdefault(key, {})
                snapshot_id = tracked.get(win32_path.lower(), "")
            if not snapshot_id:
                try:
                    record = self.vault.snapshot_file(win32_path)
                except Exception as exc:  # snapshot is best-effort only
                    record = None
                    try:
                        self.event_log.append("snapshot_failed", {
                            "path": win32_path, "error": str(exc)})
                    except Exception:
                        pass
                if record:
                    snapshot_id = record.snapshot_id
                    with self._lock:
                        self._tracked_snapshots.setdefault(key, {})[
                            win32_path.lower()] = snapshot_id
        with self._lock:
            if len(self._tracked_snapshots) > 512:
                self._tracked_snapshots.pop(
                    next(iter(self._tracked_snapshots)), None)
            if event.operation is Operation.RENAME and win32_target:
                # Track EVERY allowed rename from the first event, even
                # for files outside protected roots / protected
                # extensions (e.g. a .log): in the 1.1.9 VM run the
                # first renamed variant survived because its rename was
                # never tracked, so auto-restore had no pair to undo.
                renames = self._tracked_renames.setdefault(key, [])
                if (win32_path, win32_target) not in renames:
                    renames.append((win32_path, win32_target))
            if event.operation is Operation.CREATE_WRITE and not exists:
                self._created_paths.setdefault(key, set()).add(win32_path)
            if (event.operation is Operation.CREATE_WRITE and not exists
                    and (classification.sensitive
                         or classification.ransom_note)):
                created = self._tracked_created.setdefault(key, [])
                if win32_path not in created:
                    created.append(win32_path)
        return snapshot_id

    def _auto_restore_delayed(self, process_key: str) -> None:
        time.sleep(0.25)  # let the deny reply reach the driver first
        self.auto_restore(process_key, final=False)
        # Settle re-check: a rename that landed just as the first pass
        # ran (or a variant whose unlink raced an open handle) is swept
        # on the second pass. Runs on this background thread, so the
        # single driver message worker stays free throughout.
        time.sleep(1.0)
        self.auto_restore(process_key, final=True)

    def wait_auto_restores(self, timeout: float = 30.0) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self._lock:
                threads = [t for t in self._restore_threads if t.is_alive()]
            if not threads:
                return
            for thread in threads:
                thread.join(timeout=max(0.0, deadline - time.time()))

    def _sweep_variants(self, originals: list[str], since: float,
                        known: set[str]) -> list[str]:
        """Renamed variants of snapshotted originals that tracking may
        have missed: siblings named '<original name>.<extra ext>'.

        Safety bounds, all required: the original was snapshotted
        because the now-blocked process touched it; the variant name is
        the original's full name plus an extra extension (the classic
        ransomware rename shape); and its mtime falls inside the
        incident window (tracking start, minus 2 s clock slack), so a
        pre-existing user file such as an old 'report.txt.bak' is never
        deleted. Only runs after a conclusive incident."""
        variants = []
        for original in originals:
            parent = Path(original).parent
            prefix = Path(original).name + "."
            try:
                siblings = list(parent.iterdir())
            except OSError:
                continue
            for sibling in siblings:
                if not sibling.name.lower().startswith(prefix.lower()):
                    continue
                if sibling.name == Path(original).name:
                    continue
                if str(sibling).lower() in known:
                    continue
                try:
                    if not sibling.is_file():
                        continue
                    if sibling.stat().st_mtime < since - 2.0:
                        continue
                except OSError:
                    continue
                variants.append(str(sibling))
        return variants

    def auto_restore(self, process_key: str, *, final: bool = True) -> dict:
        """Undo everything a conclusively-blocked process touched:
        remove renamed variants (tracked pairs plus a bounded sibling
        sweep) and created notes, restore snapshotted originals
        (SHA-256 verified by the vault). Repeatable across the settle
        re-check; tracking state is dropped only on the final pass."""
        with self._lock:
            session = self._restore_sessions.get(process_key)
            if session is None:
                session = {
                    "snapshots": dict(
                        self._tracked_snapshots.pop(process_key, {})),
                    "renames": list(
                        self._tracked_renames.pop(process_key, [])),
                    "created": list(
                        self._tracked_created.pop(process_key, [])),
                    "since": self._tracked_since.pop(
                        process_key, time.time()),
                }
                self._restore_sessions[process_key] = session
            snapshots = dict(session["snapshots"])
            renames = list(session["renames"])
            created = list(session["created"])
            since = session["since"]
            if final:
                self._restore_sessions.pop(process_key, None)
        # Original paths in true case, from the vault records.
        originals = []
        for snapshot_id in snapshots.values():
            try:
                originals.append(self.vault.get(snapshot_id).original_path)
            except Exception:
                continue
        known = {p.lower() for p in originals}
        known.update(t.lower() for _o, t in renames)
        swept = self._sweep_variants(originals, since, known)
        result = {"process_key": process_key, "restored": 0,
                  "renamed_variants_removed": 0, "created_removed": 0,
                  "swept_variants_removed": 0, "failed": []}
        guard_paths = {p.lower() for p in snapshots}
        guard_paths.update(o.lower() for o in originals)
        guard_paths.update(t.lower() for _o, t in renames)
        guard_paths.update(c.lower() for c in created)
        guard_paths.update(v.lower() for v in swept)
        with self._lock:
            self._restoring_paths.update(guard_paths)
        try:
            for _original, target in renames:
                try:
                    if Path(target).exists():
                        Path(target).unlink()
                        result["renamed_variants_removed"] += 1
                except OSError as exc:
                    result["failed"].append(f"{target}: {exc}")
            for variant in swept:
                try:
                    Path(variant).unlink()
                    result["swept_variants_removed"] += 1
                except OSError as exc:
                    result["failed"].append(f"{variant}: {exc}")
            for path in created:
                try:
                    if Path(path).exists():
                        Path(path).unlink()
                        result["created_removed"] += 1
                except OSError as exc:
                    result["failed"].append(f"{path}: {exc}")
            for snapshot_id in snapshots.values():
                try:
                    self.vault.restore(snapshot_id)
                    result["restored"] += 1
                except Exception as exc:  # verified restore; report, continue
                    result["failed"].append(f"{snapshot_id}: {exc}")
        finally:
            with self._lock:
                self._restoring_paths.difference_update(guard_paths)
        self.event_log.append("auto_restore", result)
        return result

    def _choose_action(self, event, trust, classification, is_canary,
                       backup_tamper, risk: RiskAssessment) -> tuple[Action, str]:
        cfg = self.config
        if trust is TrustLevel.BLOCKED and event.operation.is_mutating:
            return Action.DENY_TERMINATE_QUARANTINE, "process hash is blocklisted"
        if trust in (TrustLevel.SYSTEM, TrustLevel.TRUSTED):
            # Trusted is not absolute: conclusive behavior still blocks.
            if risk.conclusive and event.operation.is_mutating:
                if cfg.terminate_on_conclusive:
                    return Action.DENY_AND_SUSPEND, \
                        "trusted process exhibited conclusive ransomware behavior"
                return Action.DENY, \
                    "trusted process exhibited conclusive ransomware " \
                    "behavior; denied and marked blocked (not terminated)"
            return Action.ALLOW, f"{trust.value} process"
        if not event.operation.is_mutating:
            if risk.score >= cfg.deny_threshold:
                return Action.MONITOR, "high-risk process under observation"
            return Action.ALLOW, "non-mutating operation"
        if is_canary:
            if cfg.terminate_on_conclusive:
                return Action.DENY_TERMINATE_QUARANTINE, \
                    "canary file modification blocked"
            return Action.DENY, \
                "canary file modification blocked; process marked " \
                "blocked (not terminated)"
        if classification.defense_owned:
            # Defense tampering stays suspend-level even in deny-only
            # mode: the process is attacking the protector itself.
            return Action.DENY_AND_SUSPEND, "Defense state tampering blocked"
        if backup_tamper:
            if cfg.terminate_on_conclusive:
                return Action.DENY_AND_SUSPEND, \
                    "backup/shadow-copy tampering blocked"
            return Action.DENY, \
                "backup/shadow-copy tampering blocked; process marked " \
                "blocked (not terminated)"
        if risk.score >= cfg.terminate_threshold:
            if cfg.terminate_on_conclusive:
                return Action.DENY_TERMINATE_QUARANTINE, \
                    f"risk {risk.score:.0f} >= terminate threshold"
            return Action.DENY, \
                f"risk {risk.score:.0f} >= terminate threshold; denied " \
                "and marked blocked (not terminated)"
        if risk.score >= cfg.suspend_threshold:
            if cfg.terminate_on_conclusive:
                return Action.DENY_AND_SUSPEND, \
                    f"risk {risk.score:.0f} >= suspend threshold"
            return Action.DENY, \
                f"risk {risk.score:.0f} >= suspend threshold; denied " \
                "(not suspended)"
        if risk.score >= cfg.deny_threshold:
            return Action.DENY, f"risk {risk.score:.0f} >= deny threshold"
        if risk.score >= cfg.throttle_threshold:
            return Action.THROTTLE, f"risk {risk.score:.0f} >= throttle threshold"
        if classification.protected:
            return Action.MONITOR, "untrusted process modifying protected file; snapshotted"
        return Action.ALLOW, "below risk thresholds"

    def _record_incident_locked(self, event: FileEvent, decision: Decision) -> Incident:
        key = event.process.key
        existing = next((i for i in self._incidents.values()
                         if i.process.key == key and i.status == "blocked"), None)
        if existing:
            existing.files_blocked += 1
            existing.updated_at = time.time()
            existing.decision = decision
            existing.event = event
            return existing
        incident = Incident(process=event.process, decision=decision, event=event)
        self._incidents[incident.incident_id] = incident
        if len(self._incidents) > 1000:
            oldest = min(self._incidents.values(), key=lambda i: i.created_at)
            self._incidents.pop(oldest.incident_id, None)
        return incident

    def _execute_response(self, event: FileEvent, decision: Decision) -> None:
        pid = event.process.pid
        if pid <= 4:
            return
        result = None
        if decision.action is Action.DENY_AND_SUSPEND:
            result = suspend_tree(pid)
            with self._lock:
                self._suspended[event.process.key] = pid
        elif decision.action is Action.DENY_TERMINATE_QUARANTINE:
            result = terminate_tree(pid, force=True)
            image = event.process.image_path
            # Never quarantine a script interpreter or system binary:
            # the malicious behavior came from the script it ran, and
            # removing python.exe breaks the whole machine.
            interpreter = Path(image).name.lower() in {
                "python.exe", "pythonw.exe", "py.exe", "node.exe",
                "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe"}
            if image and Path(image).is_file() and not interpreter:
                try:
                    meta = self.vault.quarantine_file(image)
                    self.event_log.append("quarantine", meta)
                except Exception as exc:  # quarantine is best-effort
                    self.event_log.append("quarantine_failed",
                                          {"path": image, "error": str(exc)})
        if result is not None:
            self.event_log.append("response", result.to_dict())

    # ------------------------------------------------------------------
    def resume_process(self, process_key: str) -> dict:
        with self._lock:
            pid = self._suspended.pop(process_key, None)
        if pid is None:
            return {"resumed": False, "error": "process is not suspended by RavenSEC"}
        result = resume_tree(pid)
        self.event_log.append("response", result.to_dict())
        return {"resumed": result.ok, "result": result.to_dict()}

    def status(self) -> dict:
        with self._lock:
            incidents = len(self._incidents)
            decisions, blocked = self._decisions, self._blocked
        return {
            "service": "RavenSEC Defense", "version": VERSION,
            "mode": self.config.mode,
            "state_dir": str(self.config.state_path),
            "uptime_seconds": round(time.time() - self._started_at, 1),
            "decisions": decisions, "blocked_operations": blocked,
            "incidents": incidents,
            "protected_roots": self.config.expanded_protected_roots(),
            "vault_bytes": self.vault.total_bytes(),
            "vault_capacity_bytes": self.config.vault_capacity_bytes,
            "canaries": len(self.canaries.paths()),
            "suspended_processes": list(self._suspended),
            "coverage": self.config.coverage_summary(),
        }

    def incidents(self, limit: int = 100) -> list[dict]:
        with self._lock:
            items = sorted(self._incidents.values(), key=lambda i: i.updated_at,
                           reverse=True)[: max(1, min(limit, 1000))]
            return [i.to_dict() for i in items]

    def add_allowlist(self, path: str, sha256: str, publisher: str = "") -> dict:
        entry = {"path": path, "sha256": sha256.lower(), "publisher": publisher}
        candidate = DefenseConfig.from_dict({**self.config.to_dict(),
                                             "allowlist": self.config.allowlist + [entry]})
        self.config.allowlist = candidate.allowlist
        self.policy = TrustPolicy(self.config)
        self.event_log.append("allowlist_add", entry)
        return entry

    def remove_allowlist(self, path: str, sha256: str) -> bool:
        before = len(self.config.allowlist)
        self.config.allowlist = [
            e for e in self.config.allowlist
            if not (e.get("path") == path and e.get("sha256", "").lower() == sha256.lower())]
        removed = len(self.config.allowlist) != before
        if removed:
            self.policy = TrustPolicy(self.config)
            self.event_log.append("allowlist_remove", {"path": path, "sha256": sha256})
        return removed
