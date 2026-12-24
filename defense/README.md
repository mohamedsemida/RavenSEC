# RavenSEC Defense

RavenSEC Defense is a Windows endpoint-protection prototype focused on
**behavioral ransomware defense**. It is designed to observe suspicious
mass-file modification, rename, deletion, backup-tampering, and canary-access
behavior; score the responsible process tree; and respond in graduated steps
from monitoring through blocking, suspension, termination, quarantine, and
recovery from protected snapshots.

The full design combines:

- a user-mode **Defense Service** (`python -m ravensec_defense`), and
- a kernel **file-system minifilter driver** under `driver/` that can refuse
  dangerous file operations before they complete.

> **Status:** graduation-project / lab software. The Python service can run in
> a fallback monitor/response mode without the driver, but true pre-write
> blocking requires the signed (or lab test-signed) Windows minifilter running
> in a Windows VM. No Windows driver result should be claimed until the VM
> validation in `docs/TESTING_AND_EVALUATION.md` has actually been performed.

## What it is / is not

**It is:**

- a whole-device, behavior-based ransomware defense design;
- a local Windows service plus minifilter, with a local CLI/GUI and a
  token-authenticated localhost API;
- canary, snapshot-vault, anti-tamper, backup-protection, alerting, and
  recovery oriented;
- intended to be evaluated with dummy files in an isolated lab against
  controlled ransomware-like workloads, protected vs. unprotected.

**It is not:**

- a general antivirus, anti-phishing product, network IDS, or credential-theft
  defense;
- a guarantee against every ransomware family or variant, especially
  kernel/admin-level attackers or data-theft-only extortion;
- a website. A dashboard may display results later, but protection must run
  locally on the endpoint;
- safe to test against real user files or real malware outside an isolated,
  snapshotted lab.

## Architecture at a glance

```text
Applications / suspicious process tree
                |
                v
Kernel file-system minifilter (driver/)
  intercepts create/write/rename/delete before completion
                |  fixed-size protocol (docs/PROTOCOL.md)
                v
Defense Service (python -m ravensec_defense)
  process identity/tree -> behavioral indicators -> risk score
  trust policy -> graduated response -> alerts/logs
                |
                +--> Canaries (early warning)
                +--> Snapshot Vault (protected recovery copies)
                +--> Quarantine / restore
                +--> Local CLI / GUI / localhost API
```

See `docs/ARCHITECTURE.md` for components, decision flow, trust states, and
failure behavior. The driver/service wire format is specified in
`docs/PROTOCOL.md` and must not be changed on only one side.

## Quick start

**Protection scope:** whole-Windows user data -- known data folders
(Documents, Desktop, Pictures, Downloads, Music, Videos, OneDrive, ...)
for user profiles, plus protected-extension files anywhere else on fixed
volumes. Windows/system folders are excluded from ordinary scoring to
avoid breaking the OS; Defense/vault/backup tampering is still blocked.
Dummy files are **only** canaries and the safe lab evaluation -- never
the protection scope. Arabic step-by-step guide: `START_HERE_AR.md`
(also `START_HERE_AR.txt`).

### A. One-click portable mode (Windows, no admin)

Prerequisite: Python 3.11+ from python.org with **Add python.exe to
PATH** ticked. Unzip to a fixed folder, then double-click in order:

1. `5_Status_Doctor.bat` -- readiness, coverage, driver/fallback level
   (creates `%LOCALAPPDATA%\RavenSEC\Defense\config.json` on first run).
2. `3_Run_Demo_Evaluation.bat` -- safe dummy-file lab test (7 scenarios).
3. `2_Run_Protection.bat` -- protection on your real files; Ctrl+C stops.
4. `1_Run_GUI.bat` -- desktop interface. `4_Run_Tests.bat` -- test suite.

Without the built/signed minifilter this is **polling fallback**:
detection/response after changes land, not guaranteed pre-write
blocking across Windows.

### B. Full Windows driver mode (isolated VM only)

1. Install Visual Studio 2022 (C++) + Windows Driver Kit, then run
   `7_Build_Driver.bat` to build the `.sys` (clear error if WDK missing).
2. Test-sign **only inside an isolated, snapshotted VM**. Nothing here
   silently enables test signing.
3. Run `6_Install_Service_Admin.bat` (elevates, installs the service;
   enforce mode when a built driver is present, monitor fallback with a
   clear warning otherwise).
4. Verify: `sc.exe query RavenSECDefense`, `fltmc.exe filters`, and
   `5_Status_Doctor.bat` (`protection_level` should report the
   minifilter loaded).

Manual equivalents:

```powershell
$env:PYTHONPATH = "$PWD\src"
python -m ravensec_defense --help
python -m ravensec_defense doctor
python -m ravensec_defense evaluate
python -m ravensec_defense serve
```

Full details: `docs/INSTALLATION.md` and `docs/OPERATIONS.md`.

## CLI, GUI, and API

The supported Python entry point is:

```text
python -m ravensec_defense <command> [options]
```

Expected command surface (run `--help` on the installed build for the exact
flags it provides):

| Command | Purpose |
|---|---|
| `service` | Run as the Windows service (native SCM) or console fallback. |
| `serve [--no-driver] [--no-polling]` | Run API + monitor/driver in the foreground until Ctrl+C. |
| `gui` | Open the local desktop status/alerts interface. |
| `status` | Show mode, coverage, vault and canary health. |
| `doctor` | Self-check: Python, config, roots, state, canaries, vault, log, coverage, driver/fallback level. |
| `ensure-config <path>` | Create a portable config if missing, else validate the existing one. |
| `evaluate` | Run the controlled dummy-file evaluation and emit metrics. |
| `vault list` / `vault restore <id>` / `vault prune` | Manage protected snapshots. |
| `canary deploy` / `canary verify` | Create or verify canary files. |
| `allowlist list/add/remove` | Manage path+hash allowlist entries (never name-only). |
| `verify-log` | Verify the hash-chained event log. |
| `init-config <path>` | Write a default JSON configuration file. |

Configuration is selected with the global option before the subcommand, e.g.
`python -m ravensec_defense --config C:\ProgramData\RavenSECDefense\config\config.json status` (service install) or `--config %LOCALAPPDATA%\RavenSEC\Defense\config.json` (portable mode).
The protection mode (`monitor_only`, `enforce`, or `fail_closed`) and state
directory live in that JSON configuration.

The local API is intended for the GUI and lab tooling only:

- binds to **localhost** by default;
- requires the installer-generated API token (`Authorization: Bearer <token>`);
- exposes health/status, incidents/alerts, quarantine, restore, and policy
  operations;
- must never be exposed to a LAN or the Internet without a separate,
  reviewed authentication and transport design.

See `docs/OPERATIONS.md` and `docs/SECURITY.md`.

## Safety and lab-only testing

- Test attack-like behavior only in an isolated, snapshotted VM with dummy
  files. Never point evaluation workloads at real documents.
- Do not allowlist a test workload and do not run it as Administrator during
  protected-vs-unprotected evaluation; that would invalidate the comparison.
- Synthetic/log-only events are not real endpoint actions and must not be
  counted as blocked attacks.
- Keep the snapshot vault, canaries, logs, configuration, and API token under
  the protected `ProgramData` directories created by the installer.
- Read `docs/LIMITATIONS.md` before making protection claims.

## Project layout

```text
ravensec-defense/
  src/ravensec_defense/   Python Defense Service, CLI/GUI, risk engine
  driver/                 Windows minifilter driver source and build outputs
  config/                 Default configuration shipped with the app
  tests/                  Python tests
  installer/              install.ps1, uninstall.ps1, Inno Setup script
  scripts/                Release build, test, and evaluation wrappers
  docs/                   Architecture, installation, operations, security,
                          testing/evaluation, limitations, traceability, demo
  .github/workflows/      CI definitions
```

## Documentation

- `docs/ARCHITECTURE.md` — components and decision flow
- `docs/INSTALLATION.md` — fallback vs. full driver installation
- `docs/OPERATIONS.md` — running, checking, updating, and removing
- `docs/SECURITY.md` — trust boundaries and hardening
- `docs/TESTING_AND_EVALUATION.md` — how to prove (or refute) protection
- `docs/LIMITATIONS.md` — honest scope and residual risk
- `docs/TASK_TRACEABILITY.md` — Defense plan tasks T01–T19 mapped to artifacts
- `docs/DEMO_SCRIPT.md` — protected vs. unprotected dummy-file demonstration
- `docs/PROTOCOL.md` — driver/service protocol (authoritative)
