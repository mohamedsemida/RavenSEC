# Changelog

## 1.1.7 — 2026-12-24

- Validated in isolated VMware VM: LockBit V1 and BlackCat V1/V2/V3
  protected runs blocked (PermissionError, 0 files renamed vs 36/36
  unprotected; final decision action=5 score=90), BENIGN completed
  with 0 blocked.
- Client: explicit fltlib ctypes signatures, event magic-offset
  parsing, per-PID identity cache, single message worker (parallel
  workers on one port handle returned empty messages), decision
  logging. Process identity parent lookup depth-limited.
- Risk: mass-mutation points retuned so mass alone throttles;
  mass mutation + extension-changing renames is conclusive.
  DENY at threshold regardless of protected classification.
  mass_mutation_threshold 25 -> 15 (BlackCat V3 initially passed).
- Launchers 8-11 now included in the package (test-sign, Defender
  exclusion, load driver, allow service connect).

## 1.1.6 — 2026-12-24

- Fixed VM bugcheck 0x3B (SYSTEM_SERVICE_EXCEPTION, c0000005) on the
  first decision request after the service connected. Root cause found
  from crash dump 122326-9046-01.dmp: RsRequestDecision called
  FltObjectReference/FltObjectDereference on the PFLT_PORT client
  port, but those routines only accept filter/instance/volume
  objects, so the port object was corrupted and FltSendMessage
  faulted reading address -1 in ntoskrnl. In-flight requests now hold
  an EX_RUNDOWN_REF; disconnect waits for it to drain before
  FltCloseClientPort. Driver must be rebuilt on the host and
  test-signed in the VM again; not yet validated on Windows.

## 1.1.5 — 2026-12-23
- Fix: driver project now stages the built RavenSecFilter.sys into the driver package (FilesToPackage), so Inf2Cat signability passes. The .sys already compiled and linked cleanly in 1.1.4 (0 warnings).

## 1.1.4 — 2026-12-23
- Fix: declare PsGetProcessImageFileName (not in ntifs.h), fix signed/unsigned FIELD_OFFSET comparisons, and skip InfVerif/ApiValidator MSBuild tasks that cannot load on Build Tools-only installs (INF still stamped; validate separately before production signing).

## 1.1.3 — 2026-12-23
- Fix: 7_Build_Driver.bat now passes the detected WDK version and km/shared include + km lib paths explicitly, so Build Tools-only installs (no WDK VS extension registration) can find ntifs.h/fltKernel.h.

## 1.1.2 — 2026-12-23

- `7_Build_Driver.bat` now also works inside the offline EWDK build
  environment (mounted ISO + `LaunchBuildEnv.cmd`, no Visual Studio
  install and no network needed): WDK headers are located via
  `WDKContentRoot` / `WindowsSdkDir` when the installed-kits path is
  absent. No protection logic changed.

## 1.1.1 — 2026-12-23

- Fixed `7_Build_Driver.bat` failing immediately on Windows with
  "for was unexpected at this time": the parenthesised block expanded
  `%ProgramFiles(x86)%`, whose parentheses broke batch parsing. The
  script now uses goto flow and delayed expansion, with no
  parenthesised blocks. `6_Install_Service_Admin.bat` rewritten the
  same way for safety. No protection logic changed.

## 1.1.0 — 2026-12-22

Stronger, easy-to-run release. Protection scope is whole-Windows user
data; dummy files remain only canaries and the safe lab evaluation.

- Whole-device coverage: known data folders for every user profile plus
  protected-extension files anywhere on fixed volumes, with Windows/
  system exclusions in the Python policy, the minifilter classification,
  and the installer registry/config wiring (all fixed-drive Users trees,
  all profiles' known folders, non-system drive roots).
- Portable first-run config: shipped `config/default.json` is now a
  Windows env-var template (no baked Linux/home paths); new
  `ensure-config` creates `%LOCALAPPDATA%\RavenSEC\Defense\config.json`
  on first run and never overwrites an invalid existing config.
- New `doctor` self-check: Python, platform, config, protected roots,
  state writability, canaries, vault, event-log chain, API port,
  coverage, and honest driver-vs-fallback protection level. `status`
  now reports version and coverage too.
- Expanded dummy-file evaluation: 7 scenarios (mass write/encrypt,
  canary touch, mass rename, mass delete, ransom note, backup-tamper
  command, benign workloads) with per-scenario metrics; benign false
  positives stay at 0. Rename/delete burst signals strengthened so mass
  rename/delete is blocked earlier; a single `.bak`/README edit is no
  longer treated as conclusive backup tampering.
- One-click Windows launchers: `1_Run_GUI.bat`, `2_Run_Protection.bat`,
  `3_Run_Demo_Evaluation.bat`, `4_Run_Tests.bat`, `5_Status_Doctor.bat`,
  `6_Install_Service_Admin.bat` (elevates; enforce with a built driver,
  monitor fallback otherwise), `7_Build_Driver.bat` (locates VS/MSBuild
  + WDK, clear error if missing; never enables test signing).
- Arabic step-by-step guide `START_HERE_AR.md` / `.txt`; README quick
  start rewritten to match the launchers exactly.

Windows driver build/load and protected-vs-unprotected validation remain
required in an isolated Windows VM; see `VERIFICATION_REPORT.md`.

## 1.0.0 — 2026-12-22

Initial complete RavenSEC Defense implementation:

- Python Defense Service with process identity/tree tracking, behavioral
  telemetry, explainable risk scoring, trust policy, graduated response,
  canaries, copy-on-write snapshot vault, quarantine, verified restore,
  hash-chained event logs, CLI, Tkinter GUI, localhost token API, polling
  fallback, native Windows SCM hosting, and dummy-file evaluation.
- Windows kernel file-system minifilter source with pre-write/rename/delete
  interception, secure Filter Communication Port protocol, decision cache,
  protected roots, local fail-closed rules, and anti-tamper controls.
- PowerShell installer/uninstaller, Inno Setup bootstrapper, release/test
  scripts, CI workflow, architecture/security/operations/testing docs, demo
  script, and T01–T19 traceability.

Windows driver build/load and protected-vs-unprotected validation remain
required in an isolated Windows VM; see `VERIFICATION_REPORT.md`.
