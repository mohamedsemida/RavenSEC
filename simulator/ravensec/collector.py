from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .logger import sha256_file, utc_now


def export_forensics_bundle(run_id: str, workspace: Path) -> dict[str, Any]:
    """
    Create a SHA-256 integrity manifest over all artifacts for a simulation run,
    ready for direct ingestion by the RavenSEC Digital Forensics module.
    """
    ws = workspace.expanduser().resolve()
    run_dir = ws / "runs" / run_id
    if not run_dir.is_dir():
        raise RuntimeError(f"Run directory not found: {run_dir}")

    files_manifest: dict[str, str] = {}
    for p in sorted(run_dir.rglob("*")):
        if p.is_file() and p.name != "forensics_manifest.json":
            rel = str(p.relative_to(run_dir)).replace("\\", "/")
            files_manifest[rel] = sha256_file(p)

    bundle = {
        "run_id": run_id,
        "generated_at_utc": utc_now(),
        "schema_version": "3.0",
        "files_count": len(files_manifest),
        "sha256_manifest": files_manifest,
    }
    out = run_dir / "forensics_manifest.json"
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return bundle


def push_to_backend(report: dict[str, Any], backend_url: str, timeout: float = 4.0) -> dict[str, Any]:
    """
    Optional hook to send a completed simulation run report to the RavenSEC FastAPI backend.
    Uses Python stdlib only (no external dependency required).
    """
    url = backend_url.rstrip("/") + "/api/v1/simulations/ingest"
    data = json.dumps(report).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"pushed": True, "status_code": resp.status, "url": url}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"pushed": False, "url": url, "error": str(exc)}
