#!/usr/bin/env python3
"""Thin evaluation wrapper.

Forwards all arguments to the Defense CLI evaluation command:

    python -m ravensec_defense evaluate [args...]

This wrapper intentionally contains no scoring or workload logic of its own,
so evaluation behavior lives in exactly one place (the Python package).
Point it only at dummy-file lab directories; see
docs/TESTING_AND_EVALUATION.md.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    src = repo_root / "src"
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(src) + (os.pathsep + existing if existing else "")
    cmd = [sys.executable, "-m", "ravensec_defense", "evaluate", *argv]
    return subprocess.call(cmd, env=env)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
