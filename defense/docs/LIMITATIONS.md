# Limitations

RavenSEC Defense is a focused ransomware-behavior defense prototype. Its
limits are part of the design and must be stated wherever results are
presented.

## Scope limits

- **Ransomware behavior only.** It is not a general antivirus and does not
  primarily address phishing, credential theft, network intrusion, malicious
  macros before execution, or silent data theft without file modification.
  Data-theft-only extortion may produce staging indicators, but preventing
  exfiltration requires additional network/DLP controls.
- **No 100% guarantee.** Novel, slow, intermittent, partial-encryption, or
  environment-aware attacks may damage some files before thresholds are
  reached. Snapshot recovery reduces impact; it does not erase it.
- **Privileged attackers.** A malicious administrator, kernel exploit,
  compromised driver/boot chain, or physical access can defeat endpoint
  controls. Platform hardening and offline backups remain necessary.
- **Legitimate mass-file tools.** Backup, sync, compression, encryption, and
  installer software can resemble ransomware. Trust policy and graduated
  response reduce false positives but cannot eliminate the trade-off.
- **Performance and stability.** A minifilter sits in the file-operation
  path. Poorly tuned indicators or driver bugs can slow the machine or cause
  blue screens. Driver work belongs in a snapshotted VM until validated.

## Mode limits

- **Fallback monitor mode** (Python only) detects and responds at user-mode
  speed. Files may be modified before a process is suspended or terminated.
  Results from this mode must not be described as pre-write prevention.
- **Full driver mode** depends on correct WDK build, signing/test-signing in
  the lab, filter load order, and Windows version compatibility. Until the
  checklist in `docs/TESTING_AND_EVALUATION.md` is completed in a Windows VM,
  driver behavior is implemented-in-source at most, not validated.
- **Service outage:** fail-closed rules protect configured roots, vault,
  canaries, Defense files, and backups, while ordinary operations elsewhere
  are allowed so Windows remains usable. That usability choice leaves
  unprotected locations exposed during an outage.

## Recovery limits

- The snapshot vault has finite size/count limits; very large files, rapid
  churn, or attacks before snapshot capture may exceed it.
- Restore is hash-verified but only as good as the snapshot taken before
  modification. Files created and encrypted entirely between snapshots may
  not be recoverable from the vault.
- The vault is not an offline backup. Ransomware with sufficient privilege,
  disk failure, or VM loss can still destroy local recovery data.

## Evaluation limits

- Dummy-file controlled workloads prove behavior against those workloads,
  not against every real family or variant. Report scenario definitions,
  repetitions, mode, and failures alongside any percentage.
- Synthetic/log-only lifecycle events are ground truth for comparison; they
  are not real endpoint actions and cannot be counted as blocked.
- Small lab samples produce wide uncertainty. Avoid over-precise claims from
  a handful of runs.

## Operational limits

- The localhost API/GUI is a local control surface, not a multi-tenant
  management plane. Remote management would need a separate authenticated,
  encrypted, audited design.
- Token loss/rotation, allowlist management, threshold tuning, and log
  review require an operator who understands the trade-offs.
- Uninstall with data removal destroys recovery material. Preserve data
  unless removal is explicitly authorized.
