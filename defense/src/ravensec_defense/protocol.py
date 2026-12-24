"""Fixed-size little-endian driver protocol. See docs/PROTOCOL.md.

Layouts (must match driver/RavenSecProtocol.h):
  header 24, event 2112, decision 40, policy update 1064 bytes.
Note: the event body omits the reserved uint32 listed in PROTOCOL.md;
with it the event would be 2116 bytes. Both sides honour 2112.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum, IntFlag

MAGIC = 0x52534446  # "RSDF"
VERSION = 1
HEADER_SIZE = 24
EVENT_SIZE = 2112
DECISION_SIZE = 40
POLICY_SIZE = 1064
MAX_PATH_CHARS = 512

_HEADER = struct.Struct("<IHHIIQ")
_EVENT_BODY = struct.Struct("<QIIIIIIQ")
_DECISION_BODY = struct.Struct("<IIII")
_POLICY_BODY = struct.Struct("<IIII")
_PATH = struct.Struct("<1024s")
assert _HEADER.size == HEADER_SIZE
assert HEADER_SIZE + _EVENT_BODY.size + 2 * _PATH.size == EVENT_SIZE
assert HEADER_SIZE + _DECISION_BODY.size == DECISION_SIZE
assert HEADER_SIZE + _POLICY_BODY.size + _PATH.size == POLICY_SIZE


class MessageType(IntEnum):
    EVENT = 1
    DECISION = 2
    POLICY_UPDATE = 3
    HEARTBEAT = 4
    STATUS = 5


class EventFlag(IntFlag):
    NONE = 0
    PROTECTED_CANDIDATE = 1
    CANARY_CANDIDATE = 2
    SENSITIVE_PATH = 4
    BACKUP_PATH = 8
    VAULT_PATH = 16
    DEFENSE_PATH = 32
    DIRECTORY = 64
    PAGING_IO = 128


class PolicyCommand(IntEnum):
    CACHE_PROCESS_DECISION = 1
    CLEAR_PROCESS_DECISION = 2
    ADD_PROTECTED_ROOT = 3
    REMOVE_PROTECTED_ROOT = 4
    SET_MODE = 5


class DriverMode(IntEnum):
    MONITOR_ONLY = 0
    ENFORCE = 1
    FAIL_CLOSED_PROTECTED_ROOTS = 2


class ProtocolError(ValueError):
    pass


@dataclass(frozen=True)
class Header:
    message_type: MessageType
    total_size: int
    request_id: int = 0
    reserved: int = 0
    magic: int = MAGIC
    version: int = VERSION

    def pack(self) -> bytes:
        return _HEADER.pack(self.magic, self.version, int(self.message_type),
                            self.total_size, self.reserved, self.request_id)

    @classmethod
    def unpack(cls, data: bytes) -> "Header":
        if len(data) < HEADER_SIZE:
            raise ProtocolError(f"message too short for header: {len(data)} bytes")
        magic, version, mtype, total, reserved, request_id = _HEADER.unpack_from(data)
        if magic != MAGIC:
            raise ProtocolError(f"bad magic 0x{magic:08x}")
        if version != VERSION:
            raise ProtocolError(f"unsupported protocol version {version}")
        try:
            message_type = MessageType(mtype)
        except ValueError as exc:
            raise ProtocolError(f"unknown message type {mtype}") from exc
        if total != len(data):
            raise ProtocolError(f"declared size {total} != actual {len(data)}")
        return cls(message_type, total, request_id, reserved, magic, version)


def _encode_path(path: str) -> bytes:
    if "\x00" in path:
        raise ProtocolError("path contains NUL")
    encoded = path[: MAX_PATH_CHARS - 1].encode("utf-16-le")
    return encoded.ljust(_PATH.size, b"\x00")


def _decode_path(raw: bytes) -> str:
    text = raw.decode("utf-16-le", errors="strict")
    return text.split("\x00", 1)[0]


@dataclass
class DriverEvent:
    request_id: int = 0
    timestamp_filetime: int = 0
    process_id: int = 0
    thread_id: int = 0
    operation: int = 0
    flags: int = 0
    desired_access: int = 0
    file_attributes: int = 0
    file_size: int = 0
    path: str = ""
    target_path: str = ""

    def pack(self) -> bytes:
        header = Header(MessageType.EVENT, EVENT_SIZE, self.request_id)
        body = _EVENT_BODY.pack(self.timestamp_filetime, self.process_id, self.thread_id,
                                self.operation, self.flags, self.desired_access,
                                self.file_attributes, self.file_size)
        return header.pack() + body + _encode_path(self.path) + _encode_path(self.target_path)

    @classmethod
    def unpack(cls, data: bytes) -> "DriverEvent":
        header = Header.unpack(data)
        if header.message_type is not MessageType.EVENT or len(data) != EVENT_SIZE:
            raise ProtocolError("not a valid event message")
        values = _EVENT_BODY.unpack_from(data, HEADER_SIZE)
        off = HEADER_SIZE + _EVENT_BODY.size
        return cls(request_id=header.request_id, timestamp_filetime=values[0],
                   process_id=values[1], thread_id=values[2], operation=values[3],
                   flags=values[4], desired_access=values[5], file_attributes=values[6],
                   file_size=values[7],
                   path=_decode_path(data[off:off + _PATH.size]),
                   target_path=_decode_path(data[off + _PATH.size:off + 2 * _PATH.size]))


@dataclass
class DecisionReply:
    request_id: int = 0
    action: int = 0
    risk_score: int = 0
    delay_ms: int = 0
    flags: int = 0

    def pack(self) -> bytes:
        header = Header(MessageType.DECISION, DECISION_SIZE, self.request_id)
        return header.pack() + _DECISION_BODY.pack(
            int(self.action), int(max(0, min(100, self.risk_score))),
            int(max(0, self.delay_ms)), int(self.flags))

    @classmethod
    def unpack(cls, data: bytes) -> "DecisionReply":
        header = Header.unpack(data)
        if header.message_type is not MessageType.DECISION or len(data) != DECISION_SIZE:
            raise ProtocolError("not a valid decision message")
        action, risk, delay, flags = _DECISION_BODY.unpack_from(data, HEADER_SIZE)
        return cls(header.request_id, action, risk, delay, flags)


@dataclass
class PolicyUpdate:
    request_id: int = 0
    command: int = 0
    process_id: int = 0
    action: int = 0
    ttl_seconds: int = 0
    path: str = ""

    def pack(self) -> bytes:
        header = Header(MessageType.POLICY_UPDATE, POLICY_SIZE, self.request_id)
        return (header.pack() + _POLICY_BODY.pack(int(self.command), self.process_id,
                int(self.action), int(self.ttl_seconds)) + _encode_path(self.path))

    @classmethod
    def unpack(cls, data: bytes) -> "PolicyUpdate":
        header = Header.unpack(data)
        if header.message_type is not MessageType.POLICY_UPDATE or len(data) != POLICY_SIZE:
            raise ProtocolError("not a valid policy update message")
        command, pid, action, ttl = _POLICY_BODY.unpack_from(data, HEADER_SIZE)
        off = HEADER_SIZE + _POLICY_BODY.size
        return cls(header.request_id, command, pid, action, ttl,
                   _decode_path(data[off:off + _PATH.size]))


def pack_heartbeat(request_id: int = 0) -> bytes:
    return Header(MessageType.HEARTBEAT, HEADER_SIZE, request_id).pack()
