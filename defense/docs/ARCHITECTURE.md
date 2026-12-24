# RavenSEC Defense Architecture

## 1. Goal and principle

RavenSEC Defense protects a Windows device against **ransomware behavior**,
not against a list of known program names. A process is judged by what it
does to files and recovery mechanisms: rapid mass modification, entropy
increase, extension changes, rename/delete bursts, canary access, ransom-note
creation, staging/archiving, backup or shadow-copy tampering, and attempts to
disable protection.

The decisive design point is **prevention before damage**: in full mode a
kernel file-system minifilter intercepts relevant operations before they
complete and can refuse them. User-mode-only monitoring is a fallback, not an
equivalent.

## 2. Components

### 2.1 Kernel minifilter (`driver/`)

- Attaches across volumes rather than watching one folder.
- Intercepts create-for-write, write, rename, delete, and set-information
  operations (see `docs/PROTOCOL.md` for operation codes).
- Sends event metadata to the Defense Service and enforces the returned
  decision: allow, monitor, throttle, deny, deny-and-suspend, or
  deny-terminate-quarantine.
- Applies local fail-closed rules for Defense, vault, canary, backup, and
  configured protected roots when the service is unreachable, while allowing
  ordinary operations elsewhere so Windows remains usable.
- Protects Defense binaries/configuration, the snapshot vault, canaries, and
  backup locations from tampering by non-system processes.

### 2.2 Defense Service (`python -m ravensec_defense service`)

- Receives minifilter events over the fixed-size protocol in
  `docs/PROTOCOL.md` (magic `RSDF`, version 1; event 2112 bytes, decision
  40 bytes, policy update 1064 bytes).
- Builds process identity and tree: PID + creation time, image path, hash,
  signature/publisher where available, parent chain, user/session, and
  privilege context. **Never allowlist by process name alone.**
- Aggregates behavioral indicators per process tree over sliding time
  windows, so splitting work across child processes does not reset risk.
- Applies trust policy and the risk engine, then issues graduated responses.
- Owns canaries, snapshot vault, quarantine, alerts, protected logs, the
  localhost API, and CLI/GUI state.

### 2.3 Canaries

Decoy files with plausible names/types placed in important locations and
protected by the minifilter. Legitimate software has almost no reason to
modify them, so canary access is a strong early-warning indicator. Canaries
are rotated/relocated so their positions are not trivially learned.

### 2.4 Snapshot Vault and recovery

Before an untrusted or suspicious process modifies a protected file, the
service preserves a copy-on-write snapshot in a protected vault (subject to
size/count limits), records SHA-256, and can restore damaged files after the
attack is stopped. The vault itself is deny-listed to other processes by the
minifilter and by filesystem ACLs.

### 2.5 CLI, GUI, and localhost API

`python -m ravensec_defense` is the single supported entry point for service,
status checks, evaluation, vault restore, canary management, allowlist
management, log verification, and
configuration validation. The GUI and API are local control surfaces only:
localhost binding plus a bearer token generated at install time.

## 3. Decision flow

```text
File operation
  -> minifilter pre-operation callback
  -> event to Defense Service (process, operation, path, flags)
  -> identity + tree lookup, trust state
  -> indicator update (rate, breadth, entropy, rename/delete, canary,
     backup tampering, note creation, staging)
  -> risk score for the process tree
  -> policy decision:
       low      allow + monitor/log
       medium   throttle + snapshot-before-write + silent alert
       high     deny write/rename/delete + suspend tree pending decision
       confirmed deny + terminate tree + quarantine + alert + restore offer
  -> decision reply to minifilter (2-second budget; local rules on timeout)
```

Risk decays during quiet periods so a single weak indicator does not
permanently condemn a legitimate program. Conversely, individually decisive
acts (canary modification plus mass writes, shadow-copy deletion plus
encryption-like writes) escalate immediately.

## 4. Trust policy

| State | Meaning | Treatment |
|---|---|---|
| Trusted | Signed, known publisher, behavior consistent with function | Light monitoring; still escalated on explicit encryption behavior |
| Unknown | Unsigned or new to the device | Full monitoring, tighter mass-modification limits |
| Restricted | Suspicious indicators observed | Denied sensitive paths, strict limits, snapshot-before-write |
| Blocked | Confirmed hostile behavior | File operations denied, tree stopped, quarantine |

Allowlists bind to full identity (path + hash + signature), expire when the
binary changes, and every exception is logged. Compression, backup, sync,
and installer workloads are handled through trust + graduated response, not
through blanket exemptions.

## 5. Modes

- **Monitor (fallback):** user-mode observation, scoring, alerting, snapshot,
  and process response. Works without the driver for development, but some
  files may change before response. Must be reported as detection/response,
  not pre-write prevention.
- **Enforce (full):** minifilter loaded; dangerous operations can be denied
  before completion.
- **Fail-closed protected roots:** if the service is unreachable, the driver
  denies non-system writes to protected roots/vault/canaries/backups while
  leaving the rest of Windows usable.

## 6. Data and logs

Incidents and decisions are recorded as structured local logs with timestamp,
process tree identity, target path, operation, indicators, risk score,
decision and reason, and snapshot/quarantine references where applicable.
Logs, configuration, token, vault, and canaries live under protected
`ProgramData` directories (see `docs/INSTALLATION.md`). Log integrity and
retention are covered in `docs/SECURITY.md` and `docs/OPERATIONS.md`.

## 7. Failure behavior

- Driver decision timeout: 2 seconds, then local rules (protocol document).
- Service crash/restart: driver keeps protecting sensitive roots; service
  recovers state from protected logs/configuration on restart.
- Vault full: oldest snapshots expire first; enforcement continues and the
  condition is alerted rather than silently disabling protection.
- Driver absent/unsigned: installer warns, service runs in monitor fallback,
  and status must clearly report that pre-write blocking is **not** active.
