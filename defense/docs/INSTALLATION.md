# Installation

RavenSEC Defense has two installation levels. Be explicit about which one is
running; they do not provide the same protection.

| Level | Components | Protection |
|---|---|---|
| Fallback monitor | Python service only | Detection, scoring, alerts, snapshots, user-mode response. **No guaranteed pre-write blocking.** |
| Full driver mode | Python service + minifilter | Dangerous file operations can be denied before completion. Requires Windows VM validation. |

## Prerequisites

- Windows 10 version 2004 (build 19041) or later, or Windows 11, 64-bit.
  Server equivalents may work but are not a validated target.
- Python 3.11 or later available to the service account (the installer can be
  pointed at a specific `python.exe` with `-PythonPath`).
- Administrator rights for installation, service registration, ACLs, and
  driver installation.
- For full mode: a built driver package (`.sys` + `.inf`) under `driver/`,
  produced with Visual Studio + Windows Driver Kit (WDK).
- A snapshotted, isolated VM for any attack-like testing. Never evaluate on a
  machine containing real user data.

## Driver signing and test signing

Production Windows requires properly signed drivers. A lab driver may be
test-signed, which requires the operator to deliberately enable test-signing
mode **inside the isolated VM** following Microsoft documentation and to
reboot as required.

The installer:

- checks and reports test-signing/Secure Boot state where it can;
- **never silently enables test signing** and never changes boot policy;
- warns clearly if the driver cannot load, and either rolls back or continues
  in monitor fallback only when the operator explicitly allows fallback
  (`-AllowFallback`).

Do not enable test signing on a personal or production machine to run this
prototype.

## Install with PowerShell

Run from an elevated PowerShell session. The scripts use strict mode and do
not change execution policy; sign the scripts or run them under your
organization's approved policy.

```powershell
# Full install (driver required if present; fail rather than silently degrade)
.\installer\install.ps1 -Mode enforce

# Explicit fallback monitor install (no driver)
.\installer\install.ps1 -Mode monitor -SkipDriver

# Custom Python and locations
.\installer\install.ps1 -PythonPath "C:\Program Files\Python312\python.exe" `
    -InstallDir "C:\Program Files\RavenSECDefense" `
    -DataDir "C:\ProgramData\RavenSECDefense" -Mode enforce -AllowFallback
```

### What the installer does

1. Verifies elevation and Windows version/build.
2. Locates Python and validates it runs.
3. Copies the application to `Program Files\RavenSECDefense` (app payload:
   `src`, `config`, `docs`, `installer`, `scripts`, README, `pyproject.toml`
   when present).
4. Creates protected data directories under `ProgramData\RavenSECDefense`:
   `config`, `data`, `logs`, `vault`, `canaries`, `quarantine`.
5. Applies ACLs: SYSTEM and Administrators full control; the API token,
   configuration, vault, and canaries are not readable by ordinary users.
6. Generates a random API token if none exists and preserves it on upgrade.
7. Preserves existing configuration/data on upgrade; backs up the previous
   application directory for rollback.
8. Registers and starts the `RavenSECDefense` Windows service via `sc.exe`,
   running `python -m ravensec_defense --config <config> service` with the
   installed `src` on `PYTHONPATH`. The `service` entry point hosts itself
   under the Service Control Manager via the native SCM entry
   point in `service.py` (no pywin32 required); run manually it falls back to console
   mode, which is not a real Windows service.
9. If a driver `.inf`/`.sys` is present and `-SkipDriver` was not given,
   installs it with `pnputil` and loads the filter with `fltmc`; writes mode
   and path parameters to the registry.
10. Rolls back service/driver/application changes on failure. Data is
    preserved unless an authorized uninstall explicitly removes it.

## Install with Inno Setup

`installer/RavenSECDefense.iss` packages the payload and invokes the same
PowerShell installer/uninstaller so there is one installation logic path.
Compile it with Inno Setup 6 on Windows, then run the produced setup as
Administrator. The setup does not bypass PowerShell execution policy; if
policy blocks the script, sign the scripts or adjust policy through your
organization's approved process.

## Verify installation

```powershell
sc.exe query RavenSECDefense
fltmc.exe filters            # full mode: RavenSEC filter should be listed
python -m ravensec_defense status
python -m ravensec_defense verify-log
```

`status` must distinguish monitor fallback from enforce/driver mode. If the
driver is not loaded, do not describe the machine as pre-write protected.

## Upgrade

Re-run `install.ps1` from the newer package. Configuration, token, logs,
vault, canaries, and quarantine data under `ProgramData` are preserved; the
application directory is replaced and the service is restarted. Take a VM
snapshot before upgrading a lab machine.

## Uninstall

```powershell
# Remove app + service (+ driver unload), preserve data for review/recovery
.\installer\uninstall.ps1

# Authorized full removal including data/vault/logs/token
.\installer\uninstall.ps1 -RemoveData -RemoveDriver
```

Data removal requires explicit `-RemoveData` and confirmation unless `-Force`
is also supplied by an authorized operator. See `docs/OPERATIONS.md`.
