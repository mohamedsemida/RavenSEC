# Changelog

## 1.1.14 — 2026-12-24

- VM benign failure fix (1.1.13: LockBit blocked, Verify passed
  37/37; but BENIGN from the same GUI process after >2 min scored
  action=1 score=23 on archive writes, then action=3 score=90 --
  the conclusive floor -- on
  RavenSEC_Dummy/Backups/sample_025_config.ini, the final
  same-extension rename). Root cause: the distinct-sensitive burst
  counted CREATIONS (backup-copy destinations, the archive, logs)
  as distinct sensitive mutations and reached 12 during ordinary
  benign work. Fix: telemetry now tracks mutations of files that
  already existed separately from creations (engine checks
  pre-write existence on disk / driver-reported file size, and
  remembers paths the process itself created); conclusive burst
  rules, mass/elevated mutation, many-directories/extensions and
  the early extension-rename rule all use existing-file counters.
  Archive reads and backup copies no longer count as ransomware
  mutations. Benign existing-file mutations are only the 2 edits +
  1 rename; LockBit still conclusive by the second
  extension-changing rename, deny-only, folder unchanged.
  Regression test replays the exact benign shape (logs, 2 edits
  with backup copies, 3 backup copies, archive reading 25 files,
  same-extension rename of the Backups .ini) asserting 0 blocked,
  no conclusive, max score below deny; attack blocked early with
  zero variants; benign after cooldown, then attack again.
  Driver unchanged, no rebuild or re-signing. NOT validated on
  Windows yet -- VM retest required.

## 1.1.13 — 2026-12-24

- VM partial pass + benign failure fix (1.1.12: LockBit protected
  BLOCKED conclusively action=3 score=90, simulator GUI stayed
  open, Verify SHA-256 passed 37/37 extra=[] hash_mismatch=[]; but
  BENIGN from the same GUI process was still denied minutes later,
  score 48-53 on archive/log writes then DENY 63 on a backup
  copy). Root cause: with never-THROTTLE-on-wire every benign
  event now reaches scoring, and mass_mutation counted raw write
  events -- zipfile writing one archive chunk by chunk plus log
  appends crossed deny by themselves; staging-archive (reads>=10)
  and many-directories points from ordinary backup+archive work
  added more. It was not retained attack state: cooldown expiry
  already cleared telemetry/risk, and the benign run was minutes
  after the attack. Fix: mass/elevated mutation measured in
  DISTINCT mutated files; staging-archive requires reads>=30;
  many-directories requires >=12. Cooldown expiry now also clears
  incident tracking/restore sessions; denied attempts during
  cooldown never reach telemetry/risk, so they neither extend the
  cooldown nor retain indicators. Regression test replays
  attack -> benign during cooldown denied -> past cooldown benign
  completes 0 blocked -> renewed attack blocked, folder unchanged;
  benign alone also 0 blocked. Driver unchanged, no rebuild or
  re-signing. NOT validated on Windows yet -- VM retest required.

## 1.1.12 — 2026-12-24

- VM failure fix (1.1.11 LockBit protected run COMPLETED,
  files_blocked_by_os=0, notes_created=6; protection log showed
  only ~10 decision lines, all action=2 throttle score 38-47, no
  DENY, no conclusive). Root cause, in the driver: a THROTTLE
  decision is cached per process for 5 s
  (RS_AUTO_THROTTLE_CACHE_TTL_SECONDS) and applied locally to EVERY
  later operation -- including renames -- without asking the
  service. The first throttle therefore blinded the service for the
  rest of the run: rename events never arrived, telemetry never
  accumulated, score plateaued below deny. Fix: the service never
  replies THROTTLE to the driver (MONITOR on the wire, delay 0);
  throttling remains an internal scoring state only. No driver
  rebuild or re-signing needed.
- Decision-path latency: event log is now an async queued writer
  (was open+fsync per decision on the single message worker);
  snapshot copy hashes once (was hash+copy+hash), vault index
  persistence is batched, prune only when over capacity; telemetry
  aggregates are incremental O(1) (was full window rescan per
  event); policy roots are precomputed once (was re-expanded and
  re-normalized per event). Decision latency is logged per
  non-allow decision and slow decisions (>=500 ms) are flagged
  against the driver's 2000 ms timeout. Local burst profile
  (200 driver-shaped events): mean decide 0.22 ms -> 0.10 ms,
  p95 0.52 ms -> 0.26 ms on Linux; Windows fsync removal is the
  larger win and is unmeasured until the VM retest.
- Conclusive rule on signals that demonstrably arrive: >=12
  distinct sensitive files mutated across >=3 directories
  (>=14 mutations) by an unsigned unknown process is conclusive,
  calibrated above the benign workload (at most 10 distinct
  sensitive paths: 2 edits + 5 backup copies + archive + rename +
  log). Deny-only (GUI stays open), 45 s cooldown, any-DENY marks
  blocked, auto-restore unchanged folder: all kept.
- Burst regression tests replay a LockBit-like sequence honoring
  decisions (blocked by file <=6, zero renamed variants, originals
  hash-identical, p95 decide latency <50 ms), a no-rename-events
  variant, benign sequence zero blocked, and THROTTLE-never-on-wire.
- Not yet validated on Windows; VM retest pending (wait >60 s after
  the attack before the benign run: driver deny cache is 60 s).

## 1.1.11 — 2026-12-24

- VM regression fix (1.1.10 LockBit protected run renamed every
  Desktop dummy file; only one plain DENY score=57 landed, no
  conclusive decision, and WebCache/Explorer/OneDrive log noise
  scored 38 on the single message worker). Root causes: path
  classification ran on raw NT device paths, so drive-letter
  protected/excluded roots never matched and OS cache/log noise was
  fully scored and snapshotted, delaying attack decisions past the
  2 s driver timeout (local allow); and a plain DENY did not mark
  the process blocked, so the attack continued after it.
- Classification now uses Win32-normalized paths; excluded OS
  cache/log subtrees (WebCache, Explorer thumbcache, INetCache,
  OneDrive logs, EdgeUpdate, ProgramData\Microsoft) take a fast
  path for writes by any process and skip identity lookup,
  telemetry and snapshotting. Unknown-process mutations anywhere
  else are still fully scored and tracked (1.1.10 variant fix kept).
- Any DENY of a mutating sensitive/protected operation by an
  unknown/restricted process now marks it blocked (deny-only, GUI
  stays open, 45 s cooldown kept) and triggers auto-restore.
- Rename detection hardened for real driver event shapes: a rename
  with an empty target of a file the same process just mutated
  counts as an extension-changing rename. Regression tests use raw
  packed driver events (operation codes, NT paths).
- Driver source unchanged: no rebuild or re-signing needed. Not
  yet validated on Windows; VM retest pending (wait >60 s after the
  attack before the benign run: the driver deny cache is 60 s).

## 1.1.10 — 2026-12-24

- First-variant auto-restore fix from the 1.1.9 VM run: LockBit was
  denied with the simulator GUI left open and every original restored
  content-identical, but Verify SHA-256 failed on one extra file
  (Backups/sample_005_activity.log.rvn_lockbit). Root cause: tracking
  was gated on protected/sensitive classification and unknown-process
  writes to non-sensitive extensions took a fast path that bypassed
  telemetry, snapshotting and rename tracking, so the first renamed
  variant could escape auto-restore. Now every allowed mutation by an
  unknown/restricted process is tracked, every allowed rename is
  recorded from the first event, and auto-restore also sweeps bounded
  sibling variants ('<original>.<extra ext>', mtime inside the
  incident window only, so pre-existing user files are preserved),
  with a settle re-check pass on the background restore thread.
- Blocked-process cooldown: the deny-only blocked mark now expires
  45 s after the conclusive incident (config
  blocked_process_cooldown_seconds; denied attempts do not extend
  it), clearing incident telemetry/risk history so benign work from
  the same process passes again — in the VM the benign scenario run
  afterwards from the same simulator GUI was denied. A renewed
  attack re-blocks via the early conclusive rule.
- Regression tests for the surviving variant, the sweep safety bound,
  and same-process benign-after-cooldown. Driver source unchanged:
  no rebuild or re-signing needed. Not yet validated on Windows;
  VM retest pending.

## 1.1.9 — 2026-12-24

- Crash fix from the first 1.1.8 VM test: snapshotting a backup copy
  the simulator was still writing raised PermissionError (sharing
  violation), which ended the minifilter message loop and left the
  attack unblocked (files_blocked_by_os=0). Snapshots are now
  strictly best-effort: any stat/hash/copy failure returns no
  snapshot and the decision proceeds; files the same process just
  created (backup/staging copies) are not snapshotted at all.
- Message-loop resilience: a per-message exception is caught and
  logged, answered with a safe fallback decision (deny for mutating
  sensitive/protected paths, allow otherwise), and the loop keeps
  serving — one bad event can no longer kill protection.
- Deny-only conclusive response (default): conclusive ransomware
  behavior (early extension-rename rule, burst rule, canary,
  backup tamper) now DENIES the operation and marks the process
  blocked so every subsequent mutation is denied immediately,
  without terminating/suspending/quarantining it — the process
  stays alive (e.g. a simulator GUI stays open showing Permission
  denied / blocked counts) while auto-restore returns touched
  files unchanged. Tradeoff: a live but fully denied process can
  keep trying; every mutation is denied, and defense-tamper still
  suspends. Set terminate_on_conclusive=true in config to restore
  the old terminate-on-conclusive behavior.
- Regression tests for both failures and for deny-only blocking. Driver source unchanged from
  1.1.6/1.1.7/1.1.8: no rebuild or re-signing needed. Not yet
  validated on Windows; VM retest pending.

## 1.1.8 — 2026-12-24

- Early conclusive detection: the second extension-changing rename
  combined with file mutations is now conclusive (previously the
  mass-mutation threshold had to be reached first, so many files
  changed before termination). Added a burst rule for an unsigned
  unknown process rapidly mutating many distinct sensitive files
  across directories. Benign work (edits, backup copies, archive, one
  same-extension rename) produces no extension-changing rename and
  stays below both rules.
- Auto-restore to unchanged: NT device paths from the minifilter
  (\Device\HarddiskVolumeN\...) are normalized to Win32 drive paths
  (QueryDosDevice), sensitive as well as protected files are
  snapshotted before an unknown/restricted process mutates them, and
  on a conclusive incident — after terminate/suspend — renamed
  variants and created notes are removed and originals are restored
  with SHA-256 verification, logged as an auto_restore event.
  Restore writes are guard-allowed so Defense never blocks itself.
- Driver source unchanged from 1.1.6/1.1.7: no rebuild or re-signing
  needed. Not yet validated on Windows; VM validation pending.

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
