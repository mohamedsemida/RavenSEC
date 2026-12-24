# Unified Event Schema Specification (`v3.0`)

Every event emitted by **RavenSEC Safe Simulator v3.0** is written as one self-contained JSON object per line (**JSON Lines**) into:
- `<workspace>/runs/<run_id>/ground_truth.jsonl` (primary per-run ground truth)
- `<workspace>/runs/<run_id>/events.jsonl` (compatibility mirror)
- `<workspace>/event_collection.jsonl` (global stream for collector/backend)

## Schema Fields

| Field | Type | Description |
|---|---|---|
| `schema_version` | string | `"3.0"` |
| `event_id` | string | Unique event ID (`sim-<12hex>`) |
| `run_id` | string | `<SCENARIO_ID>-<VAR>-<VM_ROLE>-<TIMESTAMP>-<HEX>` |
| `timestamp_utc` | string | ISO-8601 UTC timestamp with millisecond precision |
| `source` | string | Always `"Simulator"` (separate from `Sysmon`, `Windows`, `Defender`) |
| `event_type` | string | `"genuine"` (real dummy-file ops) or `"synthetic"` (Type B telemetry only) |
| `vm_role` | string | `"protected"` or `"unprotected"` |
| `family` | string | Profile key (`lockbit`, `conti`, `blackcat`, `cl0p`, `wannacry`, `akira`, `common`, `benign`) |
| `scenario_id` | string | Official ID (`LOCKBIT-001`, `COMMON-001`, `BENIGN-001`, etc.) |
| `mode` | string | `"impact"`, `"exfil_only"`, `"telemetry"`, `"benign"` |
| `variation` | string | `"v1"`, `"v2"`, `"v3"` |
| `behavior` | string | Stage 5 v2 behavior name |
| `event_name` | string | Machine-readable event key |
| `classification` | string | `"blockable"`, `"detect_only"`, `"benign"`, `"control"`, `"metadata"` |
| `mitre_attck_id` | string/null | Mapped ATT&CK technique ID (e.g., `T1486`, `T1074`, `T1560`, `T1490`) |
| `process` | object | `{ "pid", "name", "parent_pid" }` |
| `target_path` | string/null | Affected dummy file or archive path |
| `sha256_before` | string/null | Pre-operation SHA-256 hex digest |
| `sha256_after` | string/null | Post-operation SHA-256 hex digest |
| `entropy_before` | float/null | Shannon entropy (bits/byte, 0–8) before modification |
| `entropy_after` | float/null | Shannon entropy (bits/byte, 0–8) after modification |
| `defender_decision` | string | Always `"not_applicable"` on Simulator ground truth |
| `status` | string | `"ok"`, `"blocked"`, `"simulated"`, `"skipped"`, `"stopped"`, `"error"` |

## Academic Honesty Rule
- Events with `"event_type": "synthetic"` represent **Type B research indicators ONLY** and must **never** be counted as blocked attacks by Defense or Dashboard.
- When the Defender blocks a real file operation with OS `PermissionError`, the simulator logs `"status": "blocked"` with unchanged hashes.
