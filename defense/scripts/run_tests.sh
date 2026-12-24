#!/usr/bin/env bash
# Runs RavenSEC Defense Python compile checks and tests on Linux/macOS.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON:-python3}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Python not found (looked for: $PYTHON_BIN). Set PYTHON=/path/to/python3." >&2
  exit 1
fi

export PYTHONPATH="$REPO_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
echo "Using Python: $PYTHON_BIN"
"$PYTHON_BIN" --version

echo "Compiling Python sources..."
"$PYTHON_BIN" -m compileall -q "$REPO_ROOT/src" "$REPO_ROOT/tests"

if "$PYTHON_BIN" -c "import pytest" >/dev/null 2>&1; then
  echo "Running pytest..."
  "$PYTHON_BIN" -m pytest "$REPO_ROOT/tests" -q
else
  echo "pytest not available; running unittest discovery..."
  "$PYTHON_BIN" -m unittest discover -s "$REPO_ROOT/tests" -v
fi

echo "All Python checks passed."
