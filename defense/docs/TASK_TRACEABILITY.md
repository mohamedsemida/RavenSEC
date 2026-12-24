# Task Traceability — Defense Plan T01–T19

This matrix maps the RavenSEC Defense plan tasks to implementation artifacts
in this repository and to the verification each task still needs.

**Status meanings**

- **Implemented in source** — the artifact exists in source form; correctness
  still depends on the listed tests/checks actually being run and passing.
- **Requires Windows VM validation** — source may exist, but no protection
  claim is valid until exercised in a Windows VM with the service/driver in
  the stated mode.
- **Documentation complete** — the deliverable is the document itself.

No entry in this file claims that an unperformed Windows or driver test has
passed. Update the status only with dated evidence (test output, VM run,
hashes, logs) attached to the evaluation record.

| Task | Plan task | Implementation artifacts | Verification status |
|---|---|---|---|
| T01 | Isolated development and test environment | `docs/TESTING_AND_EVALUATION.md`, `docs/DEMO_SCRIPT.md`, CI in `.github/workflows/ci.yml` | Documentation complete; lab VM setup itself requires operator execution and snapshot evidence |
| T02 | Architecture, policy, and boundary design | `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, `docs/LIMITATIONS.md`, `docs/PROTOCOL.md` | Documentation complete |
| T03 | Core Defense Service structure | `src/ravensec_defense/` service entry point `python -m ravensec_defense serve`; installer service registration in `installer/install.ps1` | Implemented in source; requires Python tests plus Windows service start/stop validation in VM |
| T04 | Process identity and tree tracking | `src/ravensec_defense/` process identity/tree modules; identity rules in `docs/ARCHITECTURE.md` | Implemented in source; requires unit tests and Windows process-tree validation |
| T05 | Behavioral indicator collection (telemetry) | `src/ravensec_defense/` indicator collection; event format in `docs/PROTOCOL.md` | Implemented in source; requires unit tests and Windows event validation |
| T06 | Policies, trust, and allowlists | `src/ravensec_defense/` policy/trust logic; `config/` defaults; trust model in `docs/ARCHITECTURE.md` | Implemented in source; requires unit tests including name-only-allowlist rejection |
| T07 | Risk scoring engine | `src/ravensec_defense/` risk engine | Implemented in source; requires unit tests and threshold calibration in controlled evaluation |
| T08 | Canary files | `src/ravensec_defense/` canary management (`canary deploy/verify`); installer canary directory + ACLs | Implemented in source; requires Windows VM validation that canary access is detected/denied |
| T09 | Minifilter — interception and monitoring | `driver/` minifilter source; `docs/PROTOCOL.md` event messages | Requires Windows VM validation (WDK build, signing/test-signing, filter load, event delivery) |
| T10 | Minifilter — actual blocking | `driver/` deny decisions; decision actions in `docs/PROTOCOL.md` | Requires Windows VM validation that write/rename/delete are refused before completion |
| T11 | Secure kernel and user-mode connection | `driver/` + `src/ravensec_defense/` protocol implementations; `docs/PROTOCOL.md` | Requires Windows VM validation (connect, heartbeat, timeout, fail-closed behavior) |
| T12 | Graduated response engine | `src/ravensec_defense/` response logic (monitor/throttle/deny/suspend/terminate/quarantine) | Implemented in source; requires unit tests plus Windows VM process-response validation |
| T13 | Snapshot Vault and recovery | `src/ravensec_defense/` vault/restore; installer vault directory + ACLs | Implemented in source; requires hash-verified restore tests and Windows VM validation |
| T14 | Anti-tamper and backup protection | `driver/` protected-path rules; installer ACLs; `docs/SECURITY.md` | Requires Windows VM validation (tamper and shadow-copy/backup attempts with dummy targets) |
| T15 | Alerts and protected logs | `src/ravensec_defense/` alerting/logging; installer log directory + ACLs; `docs/OPERATIONS.md` | Implemented in source; requires tests and Windows log-protection validation |
| T16 | Performance, stability, and false-positive reduction | Risk/policy tuning in `src/ravensec_defense/`; metrics in `docs/TESTING_AND_EVALUATION.md` | Requires measured benign-workload and stability runs; no performance claim until recorded |
| T17 | Controlled testing and evaluation | `tests/`; `scripts/run_tests.*`; `scripts/evaluate.py` wrapper to `python -m ravensec_defense evaluate`; `docs/TESTING_AND_EVALUATION.md` | Test harness implemented in source; protected-vs-unprotected results require Windows VM runs |
| T18 | Packaging, installation, and uninstallation | `installer/install.ps1`, `installer/uninstall.ps1`, `installer/RavenSECDefense.iss`, `scripts/build_release.ps1` | Implemented in source; requires Windows VM install/upgrade/rollback/uninstall validation |
| T19 | Documentation and presentation readiness | `README.md`, `docs/*.md` including `docs/DEMO_SCRIPT.md` and this matrix | Documentation complete; final presentation must insert only measured T17 results |

## Integration checks before claiming completion

1. Confirm every `src/ravensec_defense/` artifact named above exists in the
   integrated tree and that `python -m ravensec_defense --help` matches the
   documented CLI surface.
2. Confirm `driver/` builds with the documented WDK and that protocol layouts
   still match `docs/PROTOCOL.md` on both sides.
3. Run Python tests/compile checks on Linux and Windows via CI or
   `scripts/run_tests.*` and record the output.
4. Complete the Windows VM checklist in `docs/TESTING_AND_EVALUATION.md`.
5. Only then upgrade any status from "implemented in source" or "requires
   Windows VM validation" to a validated claim, with date and evidence.
