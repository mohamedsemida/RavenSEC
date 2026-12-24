# Testing and Evaluation

## Honesty rule

Separate three kinds of evidence and never merge them:

1. **Unit/integration tests** of Python logic (can run on Linux/Windows).
2. **Fallback monitor tests** on Windows without the driver.
3. **Full driver validation** in a Windows VM with the minifilter loaded.

Only (3) can support claims about pre-write blocking. If (3) has not been
run, say so. Synthetic or log-only events are not blocked attacks.

## Automated tests

```powershell
.\scripts\run_tests.ps1
```

```bash
./scripts/run_tests.sh
```

The wrappers compile the Python package and run the test suite under `tests/`
(pytest when available, otherwise unittest discovery). CI runs the same checks
on Linux and Windows; the driver build is a separate manual workflow because
it needs a WDK-equipped Windows environment (see `.github/workflows/ci.yml`).

## Lab setup for behavioral evaluation

- Two comparable Windows VMs (or one VM restored from the same clean snapshot
  for each arm): **unprotected** and **protected**.
- Identical dummy-file corpus in both arms: documents, spreadsheets, images,
  archives, and nested folders with recorded SHA-256 hashes. No real data.
- Isolated/host-only networking for attack-like workloads. No Internet.
- Protected arm: RavenSEC installed, mode and filter state verified with
  `python -m ravensec_defense status`, `sc.exe query RavenSECDefense`, and
  `fltmc.exe filters`.
- The test workload is **not** allowlisted and does **not** run as
  Administrator in either arm.
- Restore the clean snapshot before every run so arms and repetitions are
  comparable.

## Controlled workloads

Evaluate behavior classes, not brand names:

- rapid full-content modification of many files;
- partial/intermittent modification and slower low-and-slow variants;
- rename/extension-change bursts, with and without content modification;
- delete-and-replace patterns;
- canary-first and canary-avoiding orderings;
- ransom-note creation across folders;
- staging/archiving of collected files;
- attempted backup/shadow-copy deletion or service tampering (lab only);
- benign controls: office editing, compression, backup, sync, software
  installation, and bulk rename by a legitimate tool.

Vary speed, ordering, file counts, directory breadth, and process-tree shape
(child processes) so the defense must generalize rather than memorize one
workload.

## Metrics

Record per run and aggregate across repetitions:

| Metric | Definition |
|---|---|
| Prevention rate | Scenarios blocked before protected-file modification / total scenarios |
| Files intact / damaged | SHA-256 unchanged vs. changed, per arm |
| Time to detect / block | First hostile operation to monitor, deny, suspend, terminate |
| False positives | Benign workloads blocked, throttled, or quarantined |
| Recovery rate | Damaged files restored byte-identical from vault (hash-verified) |
| Performance overhead | Benign file-operation latency/throughput vs. no-Defense baseline |
| Stability | Crashes, blue screens, service restarts, log/vault errors |

A blocked rename after content was already modified is **not** prevention;
count intact files by hash. Report distributions and failures, not only the
best run.

## Evaluation command

```powershell
python -m ravensec_defense evaluate --help
python .\scripts\evaluate.py --help
```

`scripts/evaluate.py` is a thin wrapper that forwards arguments to the Python
CLI evaluation command; it contains no separate scoring logic. Point it only
at dummy-file lab directories.

## Acceptance guidance

Align claims with the project proposal: for example, blocking at least 80%
of defined scenarios before protected-file modification, protected vs.
unprotected comparison, false-positive rate, prevention time, and recovery
verification. Meeting a target in fallback monitor mode does not prove the
same result in driver mode, and vice versa; label every result with mode,
build, VM configuration, and date.

## Required Windows VM validation checklist

- [ ] Driver builds with the documented WDK version; signing/test-signing
      state recorded.
- [ ] Installer succeeds, rolls back on induced failure, upgrades preserving
      data/token, and uninstalls with and without data removal.
- [ ] Filter loads (`fltmc.exe filters`), service connects, protocol
      heartbeat/status succeeds.
- [ ] Deny decisions actually prevent write/rename/delete completion.
- [ ] Service stop/crash leaves protected roots fail-closed and Windows
      usable elsewhere.
- [ ] Canary, vault snapshot/restore, quarantine, anti-tamper, and backup
      protection verified with dummy files and hashes.
- [ ] Benign workloads measured for false positives and performance.
- [ ] No blue screens or data corruption across repetitions; logs complete.

Until every applicable box is checked from real runs, Windows/driver status
is **requires Windows VM validation**, regardless of how complete the source
code looks.
