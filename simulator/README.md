# RavenSEC Safe Ransomware Behavior Simulator v3.0
**Project:** RavenSEC – Ransomware Defender and Forensics (`27SUTGP226`)  
**Institution:** El Sewedy University of Technology (SUT) — Cyber Security Program (2026/2027)  
**Edition:** Graduation Project Ready — Aligned with Final Proposal & `11 points_v2` Specs

> **Strict Safety Notice:** This tool contains **zero live malware**, zero exploits, zero real encryption of user/system files, zero credential access, zero service/log tampering, and zero network traffic. All file operations run strictly inside an explicitly initialized dummy lab folder enforced by the **Path Guard** and **Kill Switch**.

---

## What Was Upgraded in v3.0 (Graduation-Ready)

| Area | Old v2 | Upgraded v3.0 |
|---|---|---|
| **Architecture** | Monolithic `engine.py` | Clean modular layout (`safety_guard.py`, `profiles.py`, `file_ops.py`, `telemetry.py`, `logger.py`, `restore.py`, `collector.py`, `scenario_engine.py`, `controller.py`) |
| **File Modification (Type A)** | Rename-only (no byte changes) | **Real reversible key-based modification** (`full` AND `partial`/intermittent) raising Shannon entropy ($\Delta H$) to truly test Defender entropy & pre-write blocking |
| **Scenarios** | 6 families only | All **6 families** (`LOCKBIT-001`, `CONTI-001`, `BLACKCAT-001`, `CLOP-001`, `WANNACRY-001`, `AKIRA-001`) + **`COMMON-001`** (Type B only) + **`BENIGN-001`** (FPR baseline) |
| **CLOP-001** | Copy only | **Local Data Staging + real `.zip` Data Compression** + synthetic `T1041` telemetry (originals untouched) |
| **Variations (V1/V2/V3)** | V3 stopped halfway | True Stage 8 v2 variations: `V1` (default tuning), `V2` (speed/order/batch), `V3` (full↔partial mode, extension, note name) |
| **Lab Structure & Notes** | Flat dir only | Realistic subdirectories (`Documents/`, `Finance/`, `Projects/`, `Desktop/`, `Backups/`), dedicated canary file, and per-dir / root / desktop note placement |
| **Path Guard** | Basic checks | Refuses outside paths, `..` traversal, symlinks, **Windows NTFS junctions**, and logs every refusal to `safety_refusals.jsonl` |
| **Unified Schema** | v2.0 partial fields | **Schema v3.0 JSON Lines** (`ground_truth.jsonl`) matching Defense Plan, Forensics, and FastAPI Backend contracts |
| **Restore Utility** | Backup copy only | Reverses test-key modification + renames + removes notes + **verifies 100% SHA-256 against baseline** |
| **Forensics & Backend** | None | Auto-generates `forensics_manifest.json` (SHA-256 per artifact) + optional FastAPI ingest hook (`--backend-url`) |
| **OS Pre-Write Block Detection** | None | Gracefully records `PermissionError` as `status: "blocked"` when Defender denies pre-op I/O |

---

## Quick Start (Windows PowerShell / CMD)

```bash
# 1. Initialize dedicated dummy lab (isolated from workspace)
python main.py init --count 35

# 2. Run Safety Self-Check (must pass 100%)
python main.py self-check

# 3. Run a scenario (e.g., LockBit v1 on unprotected baseline VM)
python main.py run --family lockbit --mode impact --variation v1 --vm-role unprotected

# 4. Run Cl0p staging + ZIP compression (zero modification to originals)
python main.py run --family cl0p --mode exfil_only --variation v1

# 5. Run COMMON-001 (pure Type B synthetic telemetry)
python main.py run --family common --mode telemetry --variation v1

# 6. Run BENIGN-001 (False Positive Rate benchmark)
python main.py run --family benign --mode benign --variation v1

# 7. Restore exact original dummy files & verify SHA-256
python main.py restore --run <RUN_ID> --cleanup-staging
python main.py verify

# 8. Repeatable benchmark (e.g., 5 runs + auto-restore)
python main.py benchmark --family lockbit --variation v2 --runs 5

# 9. Launch Desktop GUI
python main.py gui
```

## Packaging as Fixed-Name Executable (for Defender Testing)
Per Stage 10 v2 (`Development Plan`), package as a standalone executable with a consistent name:
```bash
pip install pyinstaller
pyinstaller --onefile --name ravensec_sim main.py
```

## Running Automated Tests
```bash
python -m unittest tests/test_simulator.py -v
```
