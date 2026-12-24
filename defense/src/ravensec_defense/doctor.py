"""Self-check (`doctor`): is this machine actually ready to run Defense?

The report is deliberately honest about the protection level. Without a
built, signed (or lab test-signed) and loaded Windows minifilter, the
Python service is a polling fallback: it detects and responds after a
change lands and cannot guarantee pre-write blocking.
"""
from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from .config import VERSION, DefenseConfig
from .engine import DefenseEngine


def _check(name: str, status: str, detail: str) -> dict:
    return {"name": name, "status": status, "detail": detail}


def _driver_package_present() -> bool:
    here = Path(__file__).resolve()
    candidates = [Path.cwd() / "driver", here.parents[2] / "driver"]
    for folder in candidates:
        if folder.is_dir() and any(folder.rglob("*.sys")):
            return True
    return False


def _driver_loaded() -> bool | None:
    """True/False on Windows when fltmc answers; None when unknown."""
    if sys.platform != "win32":
        return None
    fltmc = shutil.which("fltmc.exe") or shutil.which("fltmc")
    if not fltmc:
        return None
    try:
        out = subprocess.run([fltmc, "filters"], capture_output=True,
                             text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return "ravensecfilter" in out.stdout.lower()


def run_doctor(config: DefenseConfig,
               config_path: str | None = None) -> dict:
    checks: list[dict] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(_check(
        "python", "ok" if py_ok else "fail",
        f"Python {platform.python_version()} at {sys.executable}"
        + ("" if py_ok else " -- 3.11+ is required")))

    checks.append(_check(
        "platform", "ok" if sys.platform == "win32" else "warn",
        f"{platform.system()} {platform.release()}"
        + ("" if sys.platform == "win32"
           else " -- full protection targets Windows 10/11; "
                "this platform can only run the fallback/demo")))

    try:
        config.validate()
        checks.append(_check("config", "ok",
                             f"mode={config.mode}, "
                             f"state_dir={config.state_path}"))
    except ValueError as exc:
        checks.append(_check("config", "fail", str(exc)))
    if config_path:
        exists = Path(config_path).exists()
        checks.append(_check(
            "config_file", "ok" if exists else "warn",
            f"{config_path}" + ("" if exists else " (not created yet; "
                                  "a launcher or ensure-config creates it)")))

    roots = config.expanded_protected_roots()
    existing = [r for r in roots if Path(r).is_dir()]
    missing = [r for r in roots if not Path(r).is_dir()]
    checks.append(_check(
        "protected_roots",
        "ok" if existing and not missing else
        "warn" if existing else "fail",
        f"{len(existing)}/{len(roots)} protected folders exist"
        + (f"; missing: {', '.join(missing)}" if missing else "")))

    engine: DefenseEngine | None = None
    try:
        engine = DefenseEngine(config, enable_response=False)
        probe_dir = config.state_path
        probe_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=probe_dir, delete=True):
            pass
        checks.append(_check("state_dir_writable", "ok", str(probe_dir)))
    except OSError as exc:
        checks.append(_check("state_dir_writable", "fail", str(exc)))

    if engine is not None:
        canary = engine.canaries.verify()
        total = sum(len(canary[k]) for k in ("intact", "tampered", "missing"))
        if total == 0:
            checks.append(_check(
                "canaries", "warn",
                "no canary files deployed yet (protection launcher "
                "deploys them, or run: canary deploy)"))
        elif canary["tampered"] or canary["missing"]:
            checks.append(_check(
                "canaries", "warn",
                f"{len(canary['intact'])} intact, "
                f"{len(canary['tampered'])} tampered, "
                f"{len(canary['missing'])} missing"))
        else:
            checks.append(_check("canaries", "ok",
                                 f"{len(canary['intact'])} intact"))
        vault_bytes = engine.vault.total_bytes()
        checks.append(_check(
            "vault", "ok" if vault_bytes <= config.vault_capacity_bytes
            else "warn",
            f"{vault_bytes} bytes used of "
            f"{config.vault_capacity_bytes} capacity"))
        log = engine.event_log.verify()
        checks.append(_check(
            "event_log", "ok" if log.get("valid") else "fail",
            f"hash chain valid={log.get('valid')}, "
            f"records={log.get('records', 0)}"))

    # API port: free is good; occupied usually means Defense already runs.
    try:
        with socket.socket() as sock:
            sock.settimeout(0.5)
            in_use = sock.connect_ex((config.api_host,
                                      int(config.api_port))) == 0
        checks.append(_check(
            "api_port", "warn" if in_use else "ok",
            f"{config.api_host}:{config.api_port} "
            + ("already in use (Defense may already be running)"
               if in_use else "free")))
    except OSError as exc:
        checks.append(_check("api_port", "warn", str(exc)))

    coverage = config.coverage_summary()
    checks.append(_check(
        "coverage",
        "ok" if coverage["whole_device"] else "warn",
        f"scope={coverage['scope']}, "
        f"{len(coverage['protected_roots'])} configured roots, "
        f"{len(coverage['discovered_user_data_roots'])} discovered "
        f"user-data roots, fixed volumes="
        f"{coverage['fixed_volumes'] or 'n/a'}, protected extensions "
        f"everywhere={coverage['protect_extensions_everywhere']}; "
        "dummy files are canaries/lab tests only"))
    package = _driver_package_present()
    loaded = _driver_loaded()
    if loaded:
        level = "minifilter_loaded"
        detail = ("RavenSecFilter is loaded; pre-write interception is "
                  "available (still validate in the lab VM)")
        status = "ok"
    elif sys.platform == "win32" and package:
        level = "driver_package_present_not_loaded"
        detail = ("a .sys package exists but the filter is not loaded; "
                  "polling fallback only until it is installed/loaded")
        status = "warn"
    else:
        level = "polling_fallback"
        detail = ("no built/loaded minifilter: detection + response after "
                  "changes land, NOT guaranteed pre-write blocking")
        status = "warn"
    checks.append(_check("driver", status, detail))

    failed = [c for c in checks if c["status"] == "fail"]
    warned = [c for c in checks if c["status"] == "warn"]
    return {
        "service": "RavenSEC Defense",
        "version": VERSION,
        "mode": config.mode,
        "protection_level": level,
        "driver_package_present": package,
        "driver_loaded": loaded,
        "state_dir": str(config.state_path),
        "protected_roots": roots,
        "coverage": coverage,
        "checks": checks,
        "summary": {
            "ok": len(checks) - len(failed) - len(warned),
            "warn": len(warned),
            "fail": len(failed),
            "ready": not failed,
        },
    }
