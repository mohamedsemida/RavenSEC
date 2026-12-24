"""Core decision engine.

Pipeline per file event:
  identity -> trust -> path classification -> telemetry -> risk ->
  graduated action, with copy-on-write snapshotting before an untrusted
  process is allowed to modify a protected file, so anything damaged before
  the block threshold can be restored and verified.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path

from .canary import CanaryManager
from .config import VERSION, DefenseConfig
from .entropy import file_entropy
from .eventlog import EventLog
from .models import (Action, Decision, FileEvent, Incident, Operation,
                     ProcessIdentity, RiskAssessment, TrustLevel)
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
        self._lock = threading.Lock()
        self._started_at = time.time()
        self._decisions = 0
        self._blocked = 0

    # ------------------------------------------------------------------
    def decide(self, event: FileEvent, *, execute_response: bool = True) -> Decision:
        identity = event.process
        trust = self.policy.classify_process(identity)
        classification = self.policy.classify_path(event.path, event.target_path)
        is_canary = self.canaries.is_canary(event.path) or bool(event.flags & 2)
        backup_tamper = (
            classification.backup_critical and event.operation.is_mutating
        ) or self.policy.is_backup_tamper_text(identity.command_line)
        # Fast path: ordinary writes to non-protected, non-sensitive
        # paths (browser caches, temp files) must not queue behind
        # risk assessment, or real attack events time out in the
        # driver and fall back to local allow.
        if (not classification.protected and not classification.sensitive
                and not is_canary and not backup_tamper
                and event.operation.value in (1, 2, 5)):
            from .risk import RiskAssessment
            return Decision(action=Action.ALLOW,
                            risk=RiskAssessment(score=0.0, indicators=[]),
                            trust=trust, reason="non-protected path")
        stats = self.telemetry.record(event)

        risk = self.risk_engine.assess(event, identity, stats, classification,
                                       trust, is_canary=is_canary,
                                       backup_tamper=bool(backup_tamper))
        action, reason = self._choose_action(event, trust, classification,
                                             is_canary, bool(backup_tamper), risk)

        snapshot_id = ""
        if (action in (Action.ALLOW, Action.MONITOR, Action.THROTTLE)
                and self.config.copy_on_write and event.operation.is_mutating
                and classification.protected
                and trust in (TrustLevel.UNKNOWN, TrustLevel.RESTRICTED)
                and Path(event.path).is_file()):
            record = self.vault.snapshot_file(event.path)
            if record:
                snapshot_id = record.snapshot_id

        delay_ms = 250 if action is Action.THROTTLE else 0
        decision = Decision(action=action, risk=risk, trust=trust, reason=reason,
                            delay_ms=delay_ms, snapshot_id=snapshot_id)

        if self.config.mode == "monitor_only" and action.blocks_operation:
            decision = Decision(action=Action.MONITOR, risk=risk, trust=trust,
                                reason=f"monitor-only mode; would have: {reason}",
                                snapshot_id=snapshot_id)

        with self._lock:
            self._decisions += 1
            if decision.action.blocks_operation:
                self._blocked += 1
                incident = self._record_incident_locked(event, decision)
                decision.incident_id = incident.incident_id

        self.event_log.append("decision", {
            "event": event.to_dict(), "decision": decision.to_dict()})

        if execute_response and self.enable_response:
            self._execute_response(event, decision)
        return decision

    def _choose_action(self, event, trust, classification, is_canary,
                       backup_tamper, risk: RiskAssessment) -> tuple[Action, str]:
        cfg = self.config
        if trust is TrustLevel.BLOCKED and event.operation.is_mutating:
            return Action.DENY_TERMINATE_QUARANTINE, "process hash is blocklisted"
        if trust in (TrustLevel.SYSTEM, TrustLevel.TRUSTED):
            # Trusted is not absolute: conclusive behavior still blocks.
            if risk.conclusive and event.operation.is_mutating:
                return Action.DENY_AND_SUSPEND, \
                    "trusted process exhibited conclusive ransomware behavior"
            return Action.ALLOW, f"{trust.value} process"
        if not event.operation.is_mutating:
            if risk.score >= cfg.deny_threshold:
                return Action.MONITOR, "high-risk process under observation"
            return Action.ALLOW, "non-mutating operation"
        if is_canary:
            return Action.DENY_TERMINATE_QUARANTINE, "canary file modification blocked"
        if classification.defense_owned:
            return Action.DENY_AND_SUSPEND, "Defense state tampering blocked"
        if backup_tamper:
            return Action.DENY_AND_SUSPEND, "backup/shadow-copy tampering blocked"
        if risk.score >= cfg.terminate_threshold:
            return Action.DENY_TERMINATE_QUARANTINE, \
                f"risk {risk.score:.0f} >= terminate threshold"
        if risk.score >= cfg.suspend_threshold:
            return Action.DENY_AND_SUSPEND, f"risk {risk.score:.0f} >= suspend threshold"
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
