# Demo Script — Protected vs. Unprotected

Purpose: show, with dummy files only, that the same controlled
ransomware-like workload succeeds without RavenSEC Defense and is blocked or
contained with it — and to state honestly which mode produced the result.

## Before the demo

- Use an isolated, snapshotted Windows VM. No real documents, no Internet,
  no live malware.
- Prepare two identical dummy-file folders (or restore the same snapshot for
  each arm): mixed documents/images/archives in nested folders.
- Record SHA-256 hashes of the corpus before each run.
- Decide and announce the mode:
  - **Enforce/driver mode** for pre-write blocking claims, or
  - **Monitor fallback** for detection/response only.
- Verify protected-arm state:

```powershell
sc.exe query RavenSECDefense
fltmc.exe filters
python -m ravensec_defense status
python -m ravensec_defense verify-log
```

- Confirm the workload is not allowlisted and will not run as Administrator.

## Script

### 1. Frame the claim (30 seconds)

"RavenSEC judges behavior, not program names: mass modification, renames,
canary access, backup tampering. We will run the identical dummy-file
workload twice — without Defense, then with Defense — and compare file
hashes."

### 2. Unprotected arm

1. Restore the clean snapshot / fresh dummy corpus. Show a few files opening
   normally and note the baseline hash count.
2. Run the controlled workload against the dummy folder only.
3. Show the result: modified/renamed files, notes if the workload creates
   them, and the changed-hash count.
4. Say explicitly: "Without Defense, the behavior completed."

### 3. Protected arm

1. Restore the identical clean snapshot/corpus. Show RavenSEC status and, in
   enforce mode, the loaded filter.
2. Run the **same** workload with the same parameters and privileges.
3. Show the alert/decision: indicators, risk score, deny/suspend/terminate
   or quarantine action, and time to block.
4. Compare hashes: files intact vs. damaged. Open representative intact
   files.
5. If any file was damaged before the block, restore it from the vault and
   verify its hash; state the damaged count plainly rather than hiding it.

### 4. Benign control

Run a legitimate bulk operation (for example compressing or copying the dummy
corpus with a known tool) and show that it completes, or explain any
throttling/false positive and the policy reason. A defense that blocks
everything is not a success.

### 5. Close with limits

- State the mode used and whether the driver was loaded.
- Give the numbers: scenarios, repetitions, intact/damaged files, block
  time, false positives, recovery result.
- State the limit: controlled dummy-file behavior in a lab, not a guarantee
  against every real ransomware variant, admin/kernel attackers, or
  data-theft-only extortion.

## Evidence to capture

- Before/after hash listings for both arms.
- RavenSEC status/verify-log output and filter list (no API token in frame).
- Incident log excerpt: indicators, score, decision, timestamps.
- Screenshots/video of alert, intact files, and any restore verification.
- Exact workload parameters so the demo is reproducible.

## Failure handling during the demo

If the protected arm does not block, do not improvise a claim. Show the logs,
state which indicator/threshold/mode failed, restore the snapshot, and treat
it as an evaluation finding. A truthful failure with analysis is stronger
than a staged success.
