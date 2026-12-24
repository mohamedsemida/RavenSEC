# RavenSEC — Ransomware Defender and Forensics

Graduation project (El-Sewedy University of Technology, Network and Cyber Security, project code 27SUTGP226).

## Contents

- `simulator/` — Safe ransomware behavior simulator v3: 6 family profiles
  (LockBit, Conti, BlackCat/ALPHV, Cl0p, WannaCry, Akira) + COMMON-001 +
  BENIGN-001, reversible dummy-file modification, Path Guard, Kill Switch,
  ground-truth JSONL, SHA-256 baseline and verified restore. Dangerous
  actions (shadow-copy deletion, credential access, exfiltration) are logged
  only, never executed.
- `defense/` — RavenSEC Defense 1.1.7: behavior-based Windows endpoint
  protection. Python defense service + C file-system minifilter driver,
  canary files, snapshot vault/restore, quarantine, graduated response
  (allow / monitor / throttle / deny / suspend / terminate+quarantine).

## Validated results (isolated VMware VM, 2026-12-24)

- Unprotected: LockBit modified and renamed 36/36 dummy files.
- Protected: LockBit and BlackCat (V1/V2/V3), WannaCry, Akira and
  COMMON-001 blocked before completion (0 files renamed in the LockBit
  run); BENIGN workload completed with 0 blocked.
- The driver is test-signed inside the isolated VM only. Without the
  connected minifilter, Defense runs in polling fallback
  (detect/respond, not guaranteed pre-write blocking).

## Safety

Never run the simulator outside an isolated VM with dummy files.
Never enable test signing on a real machine.
