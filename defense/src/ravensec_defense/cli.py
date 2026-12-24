"""Command-line interface: ravensec-defense <command>."""
from __future__ import annotations

import argparse
import json
import sys
import time

from .config import VERSION, DefenseConfig, ensure_user_config
from .engine import DefenseEngine


def _engine(args) -> DefenseEngine:
    config = DefenseConfig.load(getattr(args, "config", None))
    return DefenseEngine(config)


def _print(payload) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ravensec-defense",
                                     description="RavenSEC Defense Service")
    parser.add_argument("--config", help="path to JSON config")
    parser.add_argument("--version", action="version",
                        version=f"RavenSEC Defense {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init-config",
                       help="write a portable default config file")
    p.add_argument("path")
    p = sub.add_parser("ensure-config",
                       help="create portable config if missing, else validate")
    p.add_argument("path")
    sub.add_parser("status", help="show protection status and coverage")
    sub.add_parser("doctor", help="self-check readiness and protection level")
    p = sub.add_parser("serve", help="run API + monitor/driver until Ctrl+C")
    p.add_argument("--no-driver", action="store_true")
    p.add_argument("--no-polling", action="store_true")
    p = sub.add_parser("evaluate",
                       help="run the safe dummy-file lab evaluation")
    p.add_argument("--files", type=int, default=60,
                   help="dummy files in the mass-write scenario (10-500)")
    sub.add_parser("gui", help="open the desktop interface")
    sub.add_parser("service", help="run as Windows service / console fallback")
    p = sub.add_parser("canary", help="deploy or verify canary files")
    p.add_argument("action", choices=["deploy", "verify"])
    p = sub.add_parser("vault", help="list, restore, or prune snapshots")
    p.add_argument("action", choices=["list", "restore", "prune"])
    p.add_argument("snapshot_id", nargs="?")
    p = sub.add_parser("allowlist", help="manage path+hash allowlist entries")
    p.add_argument("action", choices=["list", "add", "remove"])
    p.add_argument("--path", default="")
    p.add_argument("--sha256", default="")
    p.add_argument("--publisher", default="")
    sub.add_parser("verify-log", help="verify the hash-chained event log")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "init-config":
            DefenseConfig().save(args.path)
            print(f"wrote portable config {args.path}")
            return 0
        if args.command == "ensure-config":
            config, created = ensure_user_config(args.path)
            _print({"config_path": args.path, "created": created,
                    "mode": config.mode,
                    "state_dir": str(config.state_path),
                    "coverage": config.coverage_summary()})
            return 0
        if args.command == "doctor":
            from .doctor import run_doctor
            report = run_doctor(DefenseConfig.load(args.config), args.config)
            _print(report)
            return 0 if report["summary"]["ready"] else 1
        if args.command == "evaluate":
            if not 10 <= args.files <= 500:
                print("error: --files must be between 10 and 500",
                      file=sys.stderr)
                return 2
            from .evaluation import run_evaluation
            _print(run_evaluation(file_count=args.files))
            return 0
        if args.command == "gui":
            from .gui import run_gui
            return run_gui(DefenseConfig.load(args.config))
        if args.command == "service":
            from .service import run_service
            return run_service(DefenseConfig.load(args.config))

        engine = _engine(args)
        if args.command == "status":
            _print(engine.status())
        elif args.command == "serve":
            return _serve(engine, args)
        elif args.command == "canary":
            if args.action == "deploy":
                _print({"created": engine.canaries.deploy(
                    engine.config.expanded_protected_roots())})
            else:
                _print(engine.canaries.verify())
        elif args.command == "vault":
            if args.action == "list":
                _print({"snapshots": engine.vault.list_snapshots()})
            elif args.action == "prune":
                _print(engine.vault.prune())
            else:
                if not args.snapshot_id:
                    print("snapshot_id is required", file=sys.stderr)
                    return 2
                _print(engine.vault.restore(args.snapshot_id))
        elif args.command == "allowlist":
            if args.action == "list":
                _print({"allowlist": engine.config.allowlist})
            elif args.action == "add":
                _print(engine.add_allowlist(args.path, args.sha256, args.publisher))
            else:
                _print({"removed": engine.remove_allowlist(args.path, args.sha256)})
        elif args.command == "verify-log":
            _print(engine.event_log.verify())
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _serve(engine: DefenseEngine, args) -> int:
    from .api import DefenseAPIServer
    from .driver_client import DriverClient, DriverUnavailable
    from .fallback import PollingMonitor

    created = engine.canaries.deploy(
        engine.config.expanded_protected_roots())
    coverage = engine.config.coverage_summary()
    print(f"RavenSEC Defense {VERSION} | mode={engine.config.mode} | "
          f"coverage={coverage['scope']} "
          f"({len(coverage['protected_roots'])} configured roots, "
          f"{len(coverage['discovered_user_data_roots'])} discovered "
          f"user-data roots, extensions everywhere="
          f"{coverage['protect_extensions_everywhere']})")
    print("Protecting real Windows user files; dummy files are only "
          "canaries / lab evaluation.")
    if created:
        print(f"deployed {len(created)} canary files")
    api = DefenseAPIServer(engine)
    api.start()
    print(f"RavenSEC Defense API on http://{api.address[0]}:{api.address[1]} "
          f"(token in state directory)")
    monitor = None
    driver = None
    if not args.no_driver:
        driver = DriverClient(engine, engine.config.driver_port_name,
                              on_error=lambda m: print(f"driver: {m}", file=sys.stderr))
        try:
            driver.start()
            print("minifilter client started")
        except DriverUnavailable as exc:
            print(f"driver unavailable ({exc}); polling fallback active. "
                  "This detects/responds after changes land and does NOT "
                  "guarantee pre-write blocking across Windows; that "
                  "requires the built/signed minifilter.",
                  file=sys.stderr)
            driver = None
    if not args.no_polling:
        monitor = PollingMonitor(engine)
        monitor.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("stopping")
    finally:
        if monitor:
            monitor.stop()
        if driver:
            driver.stop()
        api.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
