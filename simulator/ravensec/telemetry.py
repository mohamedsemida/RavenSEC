from __future__ import annotations

from typing import Any

from .logger import GroundTruthLogger


class TelemetryGenerator:
    """
    Type B Synthetic Telemetry Generator.
    Emits clearly labeled synthetic events ONLY. Zero real OS, registry,
    service, credential, backup, event-log, or network operations are executed.
    """

    def __init__(self, logger: GroundTruthLogger) -> None:
        self.logger = logger

    def emit_profile_events(self, profile: dict[str, Any]) -> int:
        count = 0
        for behavior_name, mitre_id, description in profile.get("events", []):
            event_name = behavior_name.lower().replace(" ", "_") + "_synthetic"
            self.logger.emit(
                behavior=behavior_name,
                event_name=event_name,
                event_type="synthetic",
                classification="detect_only",
                mitre_attck_id=mitre_id,
                defender_decision="not_applicable",
                status="simulated",
                synthetic_marker=True,
                description=description,
                note="SYNTHETIC TELEMETRY ONLY — never report as a blocked attack.",
            )
            count += 1
        return count
