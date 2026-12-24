# RavenSEC Simulator v3.0 — Cross-Track Integration Guide

## 1. For the Defense Team (Stage 2)
- **Blockable Type A tests:** Run `lockbit`, `conti`, `blackcat`, `wannacry`, `akira` in `impact` mode with `--vm-role protected`.
- **Entropy & partial encryption tests:** `blackcat` and `akira` use **partial** (intermittent) mode by default; `lockbit`, `conti`, and `wannacry` use **full** mode. Variation `v3` flips modes automatically.
- **Canary tripwire test:** `conti` uses `ordering: "canary_first"`, targeting `Finance/!00_canary_budget_master.txt` first.
- **False Positive benchmark:** Run `benign` (`BENIGN-001`) — expected decision for every op is `ALLOW`.
- **Do NOT** detect by process name (`ravensec_sim.exe`) or extension prefix (`.rvn_`). Detect purely by behavior.

## 2. For the Forensics Team (Stage 3)
Every completed run produces:
- `ground_truth.jsonl` — independent reference timeline for measuring Proposal §6.1 target (`>= 90%` timeline coverage).
- `forensics_manifest.json` — SHA-256 hash manifest over every artifact inside the run folder for chain-of-custody verification.
- `report.json` — complete summary metadata (`run_id`, `vm_role`, `execution_time_ms`, `files_modified`, `files_renamed`, `files_blocked_by_os`, `synthetic_event_count`).

## 3. For the Backend & Dashboard Team (Stage 4)
- Optional live ingestion flag:
  ```bash
  python main.py run --family lockbit --vm-role protected --backend-url http://127.0.0.1:8000
  ```
- Simulator sends a `POST /api/v1/simulations/ingest` JSON payload using Python stdlib (`urllib`), requiring zero extra dependencies.

## 4. For Testing & Evaluation (Protected vs. Unprotected)
1. Restore both VMs to clean snapshot.
2. Run identical commands on both VMs with `--vm-role unprotected` vs `--vm-role protected`.
3. Repeat at least **5 times** using `python main.py benchmark --family <name> --variation v2 --runs 5`.
4. Compare `report.json` across `unprotected` and `protected` to compute **Prevention Rate**, **Files Protected Ratio**, **False Positive Rate**, and **Generalization Gap** (`V1` vs `V2/V3`).
