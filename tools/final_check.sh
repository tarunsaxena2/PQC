#!/usr/bin/env bash
# tools/final_check.sh - Week 4, Day 4/5: everything on a fresh clone (roadmap: "All tests on fresh clone. Evidence gate must pass").
# Usage:  bash tools/final_check.sh [branch]     (default branch: main; run it from inside your repository)
set -euo pipefail
BRANCH="${1:-main}"
REPO="$(git rev-parse --show-toplevel)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== fresh clone of $BRANCH into $WORK"
git clone --quiet --branch "$BRANCH" "$REPO" "$WORK/repo"
cd "$WORK/repo"
git submodule update --init --recursive --quiet 2>/dev/null || true

echo "== clean virtual environment"
python -m venv "$WORK/venv"
# shellcheck disable=SC1091
source "$WORK/venv/bin/activate" 2>/dev/null || source "$WORK/venv/Scripts/activate"
pip install --quiet -r requirements-dev.txt
# the JavaScript patch checks need node_modules (the CI does the same)
if command -v npm >/dev/null 2>&1; then npm ci --silent; else echo "WARNING: npm not found, JavaScript checks will be Syntax-verified only"; fi

echo "== fast tests"
python -m pytest -q
echo "== slow quantum tests"
python -m pytest -q -m slow
echo "== evidence gate"
python -m src.evidence_gate
echo "== one command per project"
python run_pipeline.py --project image >/dev/null && python run_pipeline.py --project video >/dev/null && python run_pipeline.py --project both >/dev/null
echo "== generated files must not be tracked"
if git ls-files | grep -E '(^|/)(day[0-9]+_out|full_out|legacy_log)\.txt$|(^|/)labels_backup/'; then
  echo "FAIL: generated files are committed"; exit 1
fi
echo "ALL CHECKS PASSED on a fresh clone of $BRANCH"
