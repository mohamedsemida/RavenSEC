from __future__ import annotations

import argparse
import json
from pathlib import Path

from .controller import SimulatorController, default_paths


def main() -> None:
    d_target, d_workspace = default_paths()
    ctrl_probe = SimulatorController(d_target, d_workspace)
    profile_keys = list(ctrl_probe.list_profiles().keys())

    parser = argparse.ArgumentParser(
        prog="ravensec_sim",
        description="RavenSEC Safe Ransomware Behavior Simulator v3.0 (Graduation Project Edition)",
    )
    parser.add_argument("--target", type=Path, default=d_target, help="Dedicated dummy lab directory")
    parser.add_argument("--workspace", type=Path, default=d_workspace, help="Separate logs/runs/manifests directory")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize isolated multi-folder dummy lab + SHA-256 baseline")
    p_init.add_argument("--count", type=int, default=35)
    p_init.add_argument("--flat", action="store_true", help="Disable subdirectories")

    p_run = sub.add_parser("run", help="Run a controlled simulation scenario")
    p_run.add_argument("--family", required=True, choices=profile_keys)
    p_run.add_argument("--mode", choices=["impact", "exfil_only", "telemetry", "benign"], default=None)
    p_run.add_argument("--variation", choices=["v1", "v2", "v3"], default="v1")
    p_run.add_argument("--vm-role", choices=["protected", "unprotected"], default="unprotected")
    p_run.add_argument("--mod-mode", choices=["none", "rename_only", "full", "partial", "benign_edit"], default=None)
    p_run.add_argument("--seed", type=int, default=42)
    p_run.add_argument("--delay-scale", type=float, default=1.0)
    p_run.add_argument("--backend-url", type=str, default=None, help="Optional FastAPI base URL for report ingest")

    p_bench = sub.add_parser("benchmark", help="Run a repeatable multi-run benchmark for a single scenario")
    p_bench.add_argument("--family", required=True, choices=profile_keys)
    p_bench.add_argument("--variation", choices=["v1", "v2", "v3"], default="v1")
    p_bench.add_argument("--vm-role", choices=["protected", "unprotected"], default="unprotected")
    p_bench.add_argument("--runs", type=int, default=5)
    p_bench.add_argument("--delay-scale", type=float, default=0.0)

    p_res = sub.add_parser("restore", help="Restore dummy files from a run ID and verify SHA-256")
    p_res.add_argument("--run", required=True)
    p_res.add_argument("--cleanup-staging", action="store_true")

    sub.add_parser("verify", help="Verify dummy lab SHA-256 integrity against baseline.json")
    sub.add_parser("self-check", help="Run Path Guard safety refusal self-checks")
    sub.add_parser("list", help="List completed simulation runs")
    sub.add_parser("profiles", help="Print all configured profiles and scenarios")
    sub.add_parser("kill", help="Arm Kill Switch to halt an active simulation")
    sub.add_parser("reset-kill", help="Clear the Kill Switch stop flag")
    sub.add_parser("gui", help="Launch the RavenSEC Simulator v3.0 Desktop GUI")

    args = parser.parse_args()
    ctrl = SimulatorController(args.target, args.workspace)

    if args.cmd == "init":
        print(json.dumps(ctrl.init_lab(count=args.count, create_subdirs=not args.flat), indent=2))
    elif args.cmd == "run":
        prof = ctrl.list_profiles()[args.family]
        mode = args.mode or prof["modes"][0]
        res = ctrl.run_scenario(
            family=args.family,
            mode=mode,
            variation=args.variation,
            vm_role=args.vm_role,
            seed=args.seed,
            delay_scale=args.delay_scale,
            override_mod_mode=args.mod_mode,
            backend_url=args.backend_url,
        )
        summary = {k: v for k, v in res.items() if k != "file_records"}
        print(json.dumps(summary, indent=2))
    elif args.cmd == "benchmark":
        prof = ctrl.list_profiles()[args.family]
        mode = prof["modes"][0]
        results = []
        for idx in range(max(1, args.runs)):
            r = ctrl.run_scenario(
                family=args.family,
                mode=mode,
                variation=args.variation,
                vm_role=args.vm_role,
                seed=42 + idx,
                delay_scale=args.delay_scale,
            )
            restore_info = ctrl.restore(r["run_id"], cleanup_staging=True)
            results.append({
                "run_id": r["run_id"],
                "status": r["status"],
                "execution_time_ms": r["execution_time_ms"],
                "files_modified": r["files_modified"],
                "files_renamed": r["files_renamed"],
                "files_blocked_by_os": r["files_blocked_by_os"],
                "synthetic_event_count": r["synthetic_event_count"],
                "restore_passed": restore_info["verification"]["passed"],
            })
        print(json.dumps({"benchmark_runs": len(results), "results": results}, indent=2))
    elif args.cmd == "restore":
        print(json.dumps(ctrl.restore(args.run, cleanup_staging=args.cleanup_staging), indent=2))
    elif args.cmd == "verify":
        print(json.dumps(ctrl.verify(), indent=2))
    elif args.cmd == "self-check":
        print(json.dumps(ctrl.safety_self_check(), indent=2))
    elif args.cmd == "list":
        print(json.dumps(ctrl.list_runs(), indent=2))
    elif args.cmd == "profiles":
        print(json.dumps(ctrl.list_profiles(), indent=2))
    elif args.cmd == "kill":
        p = ctrl.arm_kill()
        print(f"Kill Switch armed at: {p}")
    elif args.cmd == "reset-kill":
        print("Kill Switch cleared:", ctrl.reset_kill())
    elif args.cmd == "gui":
        from .ui import launch
        launch(args.target, args.workspace)


if __name__ == "__main__":
    main()
