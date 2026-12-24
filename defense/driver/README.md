# RavenSEC Defense — Kernel Minifilter (`driver/`)

This directory contains the Windows file-system minifilter that is the
enforcement point of RavenSEC Defense. It intercepts file
create/write/rename/delete operations on every attached volume
**before** they execute, asks the RavenSEC Defense Service for a
decision over a Filter Communication Port, and denies the operation in
the kernel when told to — so a protected file is never modified in the
first place.

> **Safety first:** a minifilter runs in the kernel. A bug can bugcheck
> (BSOD) the machine or corrupt data. Only ever load this driver in an
> isolated, snapshotted test VM until it has passed Driver Verifier
> and stress testing on Windows. Never enable test signing on a real
> machine.

## Files

| File | Purpose |
|---|---|
| `RavenSecProtocol.h` | Fixed-size wire protocol shared with the service (`docs/PROTOCOL.md`): 24-byte header, 2112-byte event, 40-byte decision, 1064-byte policy update. Layouts are static-asserted. |
| `RavenSecFilter.h` | Internal constants, cache/root entry types. |
| `RavenSecFilter.c` | The minifilter: registration, pre-operation callbacks, path classification, decision cache, protected roots, communication port, registry parameters, anti-tamper unload rules. |
| `RavenSecFilter.inf` | Installation INF (service, instance, altitude, default parameters). |
| `RavenSecFilter.vcxproj` / `.filters` / `RavenSecDefenseDriver.sln` | Visual Studio + WDK project (x64/ARM64, Debug/Release). |

## How it works

1. **Interception.** Pre-operation callbacks for `IRP_MJ_CREATE`
   (write/delete access, overwrite dispositions, delete-on-close),
   `IRP_MJ_WRITE`, `IRP_MJ_SET_INFORMATION` (rename, delete
   disposition, truncation) and `IRP_MJ_SET_SECURITY` (DACL/owner
   changes). Read opens are only evaluated for canary files.
2. **Bypasses that must never block:** paging I/O, kernel-mode
   requestors, the System process, the Defense Service process
   itself, and critical Windows processes touching Windows paths
   (boot/servicing safety valve). Nothing waits above `APC_LEVEL`.
3. **Classification.** The normalized NT path (and rename target) is
   flagged as Defense / vault / canary / backup / sensitive /
   protected-root material based on location — never on the
   requesting process name.
4. **Decision.** Unless a cached decision applies, the filter sends
   an event to the service (`\RavenSecDefensePort`) and waits at most
   **2 seconds** for the reply. `deny*` completes the operation with
   `STATUS_ACCESS_DENIED`; suspend/terminate/quarantine are performed
   by the service, which receives the event before replying.
   `throttle` delays the thread by a bounded amount (max 1000 ms,
   PASSIVE_LEVEL only).
5. **Cache.** Deny/throttle decisions are cached per process
   (PID + create time) so a blocked process cannot flood the service.
   Allow decisions are only cached when the service explicitly sends
   a `cache_process_decision` policy update, and a cached allow only
   skips the round-trip for plain writes — creates, renames and
   deletes still go to the service, and anything that looks like
   Defense/vault/canary/backup material is always fully evaluated.
6. **Fail-closed local rules.** With no service connected, a timeout,
   or a malformed reply: writes to the Defense root, vault and
   canaries are denied in enforce/fail-closed modes; in fail-closed
   mode backup, sensitive and protected-root writes are denied too.
   Ordinary I/O elsewhere is allowed so Windows stays usable. Reads
   are never denied locally. Monitor-only mode never denies.
7. **Anti-tamper.** The filter refuses manual unload/detach while
   enforcing (see `AllowUnload` below), does not support service
   stop, and only accepts a service connection from SYSTEM/
   Administrators whose image lives under the Defense root
   (`RequireServicePath`).

## Registry parameters

`HKLM\SYSTEM\CurrentControlSet\Services\RavenSecFilter\Parameters`

| Value | Type | Default | Meaning |
|---|---|---|---|
| `Mode` | DWORD | `1` | `0` monitor only, `1` enforce, `2` fail-closed protected roots. The service can also change this at runtime with a policy update. |
| `AllowUnload` | DWORD | `0` | Set to `1` to permit `fltmc unload` / detach for maintenance. Read dynamically; no reboot needed. |
| `RequireServicePath` | DWORD | `1` | `1` = connecting service image must be under `ServiceRoot` (or `DefenseRoot` when `ServiceRoot` is absent). Set `0` only for development runs from a build directory. |
| `DefenseRoot` | SZ | `\??\C:\ProgramData\RavenSECDefense` | Defense state directory (config, logs, vault, canaries). DOS paths are converted to NT device paths at load when the directory exists. |
| `ServiceRoot` | SZ | *(installer-set)* | Directory containing the Defense Service executable/interpreter (for example the Python directory). |
| `VaultRoot` | SZ | `\??\C:\ProgramData\RavenSECDefense\vault` | Snapshot vault directory. |
| `ProtectedRoots` | MULTI_SZ | `\??\C:\Users` | Roots flagged for the service and denied locally in fail-closed mode. The service can add/remove roots at runtime. |

The instance altitude lives in
`...\Services\RavenSecFilter\Instances\RavenSecFilter Instance\Altitude`
(written by the INF) and is read back for logging.

## Building (Windows only)

Prerequisites: Visual Studio 2022, the Windows 11/10 SDK, and the
Windows Driver Kit (WDK) with its VS extension. The driver targets
Windows 10 version 2004+ (`ExAllocatePool2`).

1. Open `RavenSecDefenseDriver.sln`.
2. If VS offers to retarget the project to your installed SDK/WDK,
   accept.
3. Build `Debug|x64` (or `Release|x64` / ARM64). Output:
   `x64\Debug\RavenSecFilter\RavenSecFilter.sys` plus the INF.
4. Fix any warnings before proceeding — the project builds at
   `/W4` with SDL checks. Treat new warnings as bugs.

This source was authored without a WDK available, so the first build
on Windows is also the first real compile: expect to fix small
SDK-version differences, and do not skip the verification steps below.

## Test signing and installation (isolated VM only)

1. Snapshot the VM. Confirm it has no network access to anything you
   care about.
2. Enable test signing **inside the VM only**, then reboot:
   `bcdedit /set testsigning on`
3. Create a test certificate and sign the driver + catalog, e.g. with
   `makecert`/`signtool` from the WDK, or let Visual Studio test-sign
   (Project Properties → Driver Signing → Test Sign). Install the
   test certificate into the VM's Trusted Root / Trusted Publishers
   stores.
4. Copy `RavenSecFilter.sys` and `RavenSecFilter.inf` to the VM.
5. Install:
   `RUNDLL32.EXE SETUPAPI.DLL,InstallHinfSection DefaultInstall 132 .\RavenSecFilter.inf`
6. Load and verify:
   ```
   fltmc load RavenSecFilter
   fltmc filters
   fltmc instances RavenSecFilter
   ```
   Debug output (`RavenSecFilter: loaded ...`) is visible in WinDbg /
   DebugView with kernel capture enabled.
7. Start the Defense Service (elevated, from the Defense root). It
   connects to `\RavenSecDefensePort` with
   `FilterConnectCommunicationPort` and answers events per
   `docs/PROTOCOL.md`.

### Unload / uninstall

```
reg add HKLM\SYSTEM\CurrentControlSet\Services\RavenSecFilter\Parameters /v AllowUnload /t REG_DWORD /d 1 /f
fltmc unload RavenSecFilter
RUNDLL32.EXE SETUPAPI.DLL,InstallHinfSection DefaultUninstall 132 .\RavenSecFilter.inf
bcdedit /set testsigning off   (then reboot)
```

Without `AllowUnload=1` the unload is refused while enforcing — that
is the anti-tamper behaviour working as designed.

## Debugging and verification

- **WinDbg kernel debugging** against the VM is strongly recommended
  before the first load. Set a breakpoint on `DriverEntry` and on
  `RsPreOperation`.
- **Driver Verifier** on the test VM, then reboot and exercise file
  I/O, the simulator scenarios, service stop/start, and unload:
  ```
  verifier /flags 0x209BB /driver RavenSecFilter.sys
  ```
  (special pool, force IRQL checking, pool tracking, deadlock
  detection, I/O verification, etc. — review the exact flag set for
  your Windows build). Any Verifier bugcheck is a release blocker.
- **Stress:** large file copies, builds, Office-style save patterns,
  backup tools, and the benign workload must not be blocked or
  noticeably slowed; the protected-vs-unprotected simulator runs must
  show files intact (SHA-256) on the protected VM.
- **Failure drills:** kill the service mid-attack (local rules must
  hold), delay service replies past 2 s (timeout path), disconnect
  and reconnect the service, attempt `fltmc unload` while enforcing
  (must be refused), attempt to connect a fake service from outside
  the Defense root (must be rejected).

## Honest limits

- **Altitude:** `328010` in the INF is a development placeholder in
  the FSFilter Anti-Virus range. Shipping requires an altitude
  allocated by Microsoft for RavenSEC; using an unallocated altitude
  in production is not acceptable and may collide with real products.
- **Signing:** test signing is for isolated VMs only. Production
  requires an EV code-signing certificate and Microsoft attestation
  or HLK signing for the driver package.
- **Start type:** the INF uses demand start for development safety.
  Production should use system start so protection precedes logon,
  after boot-path testing.
- **Scope:** this filter enforces decisions about file operations.
  Detection quality (risk scoring, trust policy, suspend/terminate/
  quarantine, recovery) lives in the Defense Service; a weak service
  policy means weak protection even with a perfect filter.
- **Not a guarantee:** no minifilter can promise 100% ransomware
  prevention, especially against an attacker already running as
  administrator/kernel or one that only steals data without touching
  files. The claim is behavioural prevention evaluated against the
  project's scenarios, with fail-closed protection of the Defense,
  vault, canaries, backups and protected roots.
- **Protocol note:** `docs/PROTOCOL.md` lists a reserved `uint32` in
  the event message that would make it 2116 bytes; the specified
  total is 2112, so the reserved field is omitted in
  `RavenSecProtocol.h` (path at offset 64). Keep both sides in sync
  if this is ever revisited.
