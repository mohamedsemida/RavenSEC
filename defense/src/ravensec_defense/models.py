"""Core data models shared by every RavenSEC Defense component."""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum, IntEnum
from typing import Any


class Operation(IntEnum):
    CREATE_WRITE = 1
    WRITE = 2
    RENAME = 3
    DELETE = 4
    CREATE_READ = 5
    SET_INFORMATION = 6

    @property
    def is_mutating(self) -> bool:
        return self in {Operation.CREATE_WRITE, Operation.WRITE, Operation.RENAME,
                        Operation.DELETE, Operation.SET_INFORMATION}


class Action(IntEnum):
    ALLOW = 0
    MONITOR = 1
    THROTTLE = 2
    DENY = 3
    DENY_AND_SUSPEND = 4
    DENY_TERMINATE_QUARANTINE = 5

    @property
    def blocks_operation(self) -> bool:
        return self >= Action.DENY


class TrustLevel(str, Enum):
    SYSTEM = "system"
    TRUSTED = "trusted"
    UNKNOWN = "unknown"
    RESTRICTED = "restricted"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class ProcessIdentity:
    """PID-reuse-safe process identity. Name is descriptive, never a trust key."""
    pid: int
    creation_time: float = 0.0
    image_path: str = ""
    parent_pid: int = 0
    parent_image_path: str = ""
    user: str = ""
    session_id: int | None = None
    sha256: str = ""
    publisher: str = ""
    signed: bool = False
    command_line: str = ""

    @property
    def key(self) -> str:
        return f"{self.pid}:{self.creation_time:.6f}"

    @property
    def name(self) -> str:
        return self.image_path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileEvent:
    operation: Operation
    path: str
    process: ProcessIdentity
    target_path: str = ""
    timestamp: float = field(default_factory=time.time)
    file_size: int = 0
    flags: int = 0
    entropy_before: float | None = None
    entropy_after: float | None = None
    source: str = "service"
    request_id: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["operation"] = self.operation.name.lower()
        data["process"] = self.process.to_dict()
        return data


@dataclass(frozen=True)
class Indicator:
    code: str
    points: float
    description: str
    conclusive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskAssessment:
    score: float
    indicators: list[Indicator] = field(default_factory=list)
    conclusive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"score": round(self.score, 2), "conclusive": self.conclusive,
                "indicators": [i.to_dict() for i in self.indicators]}


@dataclass
class Decision:
    action: Action
    risk: RiskAssessment
    trust: TrustLevel
    reason: str
    delay_ms: int = 0
    snapshot_id: str = ""
    incident_id: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {"action": self.action.name.lower(), "action_code": int(self.action),
                "risk": self.risk.to_dict(), "trust": self.trust.value,
                "reason": self.reason, "delay_ms": self.delay_ms,
                "snapshot_id": self.snapshot_id, "incident_id": self.incident_id,
                "timestamp": self.timestamp}


@dataclass
class Incident:
    process: ProcessIdentity
    decision: Decision
    event: FileEvent
    incident_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    status: str = "blocked"
    files_blocked: int = 1
    files_damaged: int = 0
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {"incident_id": self.incident_id, "status": self.status,
                "process": self.process.to_dict(), "decision": self.decision.to_dict(),
                "event": self.event.to_dict(), "files_blocked": self.files_blocked,
                "files_damaged": self.files_damaged, "created_at": self.created_at,
                "updated_at": self.updated_at}
