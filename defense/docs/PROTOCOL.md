# RavenSEC Defense Driver Protocol

Version 1 is a fixed-size, little-endian protocol between the Windows
file-system minifilter and the RavenSEC Defense Service. The same layouts are
implemented in `driver/RavenSecProtocol.h` and
`src/ravensec_defense/protocol.py`. Do not change one side without the other.

## Common header (24 bytes)

| Offset | Type | Field |
|---:|---|---|
| 0 | uint32 | magic (`0x52534446`, "RSDF") |
| 4 | uint16 | version (`1`) |
| 6 | uint16 | message type |
| 8 | uint32 | total message size |
| 12 | uint32 | reserved |
| 16 | uint64 | request id |

Message types: `1=event`, `2=decision`, `3=policy_update`, `4=heartbeat`,
`5=status`.

## Event message (2112 bytes)

Header, then: `timestamp_filetime:uint64`, `process_id:uint32`,
`thread_id:uint32`, `operation:uint32`, `flags:uint32`,
`desired_access:uint32`, `file_attributes:uint32`,
`file_size:uint64`, `path:wchar[512]`, `target_path:wchar[512]`.
Paths are NUL-terminated UTF-16LE and may be NT device paths.

Operations: `1=create_write`, `2=write`, `3=rename`, `4=delete`,
`5=create_read`, `6=set_information`.

Event flags: `1=protected_candidate`, `2=canary_candidate`,
`4=sensitive_path`, `8=backup_path`, `16=vault_path`, `32=defense_path`,
`64=directory`, `128=paging_io`.

## Decision reply (40 bytes)

Header, then `action:uint32`, `risk_score:uint32`, `delay_ms:uint32`,
`flags:uint32`.

Actions: `0=allow`, `1=monitor`, `2=throttle`, `3=deny`,
`4=deny_and_suspend`, `5=deny_terminate_quarantine`.

## Policy update message (1064 bytes)

Header, then `command:uint32`, `process_id:uint32`, `action:uint32`,
`ttl_seconds:uint32`, `path:wchar[512]`.

Commands: `1=cache_process_decision`, `2=clear_process_decision`,
`3=add_protected_root`, `4=remove_protected_root`, `5=set_mode`.
For `set_mode`, `action` is `0=monitor_only`, `1=enforce`,
`2=fail_closed_protected_roots`.

## Failure behavior

The driver waits at most two seconds for a decision. On timeout or when no
service is connected it applies local rules: Defense, Vault, canary, backup,
and configured protected-root writes by non-system processes are denied in
fail-closed mode; ordinary operations outside protected roots are allowed so
Windows remains usable. The service must never allowlist by process name alone.
