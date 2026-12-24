# Verification Report — RavenSEC Defense 1.1.0

Date: 2026-12-22
Environment: Linux development VM, Python 3.12.3

Protection scope is whole-Windows user data (all profiles' known data
folders plus protected-extension files anywhere on fixed volumes, with
Windows/system exclusions). Dummy files are only canaries and the safe
lab evaluation below.

## Verified here

- Python unit/integration tests: **45 passed** with
  `PYTHONPATH=src python3 -m unittest discover -s tests -q`, including
  new coverage tests (protected extension on another drive, system
  folders excluded, Defense state still protected, single `.bak`/README
  edit not blocked), portable-config tests (shipped config has no baked
  Linux paths, `ensure-config` creates once and never overwrites an
  invalid config), doctor tests, launcher consistency tests (CRLF,
  no test-signing enablement), and version-sync tests.
- Python bytecode compilation: `python3 -m compileall -q src tests`
  passed.
- CLI smoke checks: `--help`, `--version` (1.1.0), `ensure-config`,
  `doctor` (ready, `protection_level: polling_fallback` in this Linux
  environment, coverage scope `whole_device`), `status`, and
  `evaluate` all ran.
- Dummy-file evaluation, **7/7 scenarios passed**, benign false
  positives **0/17**:
  - Mass write/encrypt (60 files): **58 writes blocked**, first block
    at file index **2**, prevention rate **0.9667**, 2 files damaged
    before the block and **both restored** from copy-on-write
    snapshots, ransom-note creation blocked.
  - Canary touch: blocked on the **first** operation.
  - Mass rename (40 files): **35 blocked**, first block at index **5**,
    35 files intact.
  - Mass delete (40 files): **35 blocked**, first block at index **5**,
    35 files intact.
  - Ransom note after mass mutation: blocked.
  - Backup-tamper command (`vssadmin delete shadows`): blocked on the
    **first** operation.
  - Benign workloads (allowlisted editor saves, single `.bak` edit,
    single README edit): **0 blocked**.
- The packaged ZIP was extracted to a clean directory and the full
  test suite plus evaluation were re-run from the extracted copy with
  the same results. `SHA256SUMS` inside the package covers every file
  except itself; the package contains no `__pycache__`, local state,
  logs, or API tokens.

## Not verified here — required before any Windows protection claim

- Building the minifilter with Visual Studio + WDK
  (`7_Build_Driver.bat` is provided for that machine).
- Loading the driver in an isolated, snapshotted Windows VM (test
  signing for lab builds only; Microsoft altitude allocation and
  attestation/HLK signing for production). Nothing in this package
  silently enables test signing.
- Driver Verifier, stress, boot-path, service-stop, and fail-closed
  drills.
- Protected-vs-unprotected runs against the existing simulator and
  benign workloads on Windows, with SHA-256 comparison and repeated
  scenarios.
- PowerShell installer/uninstaller, Inno Setup, and the `.bat`
  launchers executing on Windows.
- Native SCM service hosting, Filter Communication Port exchange,
  Windows process identity/signature checks, and process
  suspend/terminate paths.

The evaluation numbers above validate the Python decision engine on
dummy files. Python-only polling fallback cannot guarantee pre-write
blocking across Windows; that requires the built/signed minifilter
running. These numbers are not a Windows endpoint protection result
and must not be presented as one until the VM validation above is
performed and recorded.
