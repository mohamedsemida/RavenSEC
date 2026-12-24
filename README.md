# RavenSEC — Ransomware Defender and Forensics

Graduation project (El-Sewedy University of Technology, Network and Cyber Security, project code 27SUTGP226).

## Contents

- `simulator/` — Safe ransomware behavior simulator v3: 6 family profiles
  (LockBit, Conti, BlackCat/ALPHV, Cl0p, WannaCry, Akira) + COMMON-001 +
  BENIGN-001, reversible dummy-file modification, Path Guard, Kill Switch,
  ground-truth JSONL, SHA-256 baseline and verified restore. Dangerous
  actions (shadow-copy deletion, credential access, exfiltration) are logged
  only, never executed.
- `defense/` — RavenSEC Defense 1.1.14: behavior-based Windows endpoint
  protection. Python defense service + C file-system minifilter driver,
  canary files, snapshot vault/restore, quarantine, graduated response
  (allow / monitor / throttle / deny / suspend / terminate+quarantine).
  Conclusive ransomware behavior is denied without terminating the
  process, so the offending application stays open but every mutating
  operation is blocked; touched files are auto-restored unchanged.

## Validated results (isolated VMware VM, 2026-12-24)

- Unprotected: LockBit modified and renamed 36/36 dummy files.
- Protected (Defense 1.1.14): LockBit impact blocked early, the
  simulator GUI stayed open showing Permission denied, and the dummy
  lab was found unchanged — simulator Verify SHA-256 passed 37/37
  with `extra: []` and `hash_mismatch: []`. BENIGN run afterwards
  from the same simulator process (after the 60 s blocked-process
  cooldown) completed with `files_blocked_by_os: 0`.
- Earlier same-day VM runs also blocked BlackCat (V1/V2/V3), WannaCry,
  Akira and COMMON-001 before completion. Conti and Cl0p clean-run
  blocking is not yet confirmed.
- Automated tests: 77/77 pass. Dummy-file evaluation: 7/7 scenarios,
  benign_blocked = 0, files_intact = 60/60 after auto-restore.
- The driver is test-signed inside the isolated VM only; official
  driver signing is pending. Protection currently runs as an
  administrator-launched window; automatic SYSTEM service startup is
  still pending. Without the connected minifilter, Defense runs in
  polling fallback (detect/respond, not guaranteed pre-write blocking).

## Safety

Never run the simulator outside an isolated VM with dummy files.
Never enable test signing on a real machine.
