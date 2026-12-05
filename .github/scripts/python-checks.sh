#!/usr/bin/env bash
# The Python checks, for the `python` job in .github/workflows/checks.yml.
# Works locally too, from anywhere in the repo, in a virtual environment:
#
#   python3.13 -m venv .venv && . .venv/bin/activate
#   pip install --require-hashes -r .github/requirements/python.txt
#   bash .github/scripts/python-checks.sh
#
# Runs, and reports, every check even after one fails:
#   ruff check, ruff format --check   every .py file except vendored code
#   bandit                            the same files, minus the tests
#   pytest                            each tests/ folder in its own process:
#                                     every service has a handler.py, so one
#                                     process would import the first for all
#
# Tests use moto (fake AWS) and never touch real AWS (conventions.md, Python).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# Third-party code we vendor as is. It's pinned and checked where it comes
# from, not reformatted here.
VENDORED="services/geo/layer/python/maxminddb"

in_ci() { [ "${GITHUB_ACTIONS:-}" = true ]; }
group() { if in_ci; then echo "::group::$1"; else echo "== $1"; fi; }
endgroup() { if in_ci; then echo "::endgroup::"; fi; }

failed=()
rows=()

# run <label> <command...>: run it, record the result, keep going.
run() {
  local label="$1"
  shift
  group "$label"
  if "$@"; then
    rows+=("| $label | ✅ |")
  else
    rows+=("| $label | ❌ |")
    failed+=("$label")
    if in_ci; then echo "::error::$label failed"; fi
  fi
  endgroup
}

run "ruff check" ruff check --extend-exclude "$VENDORED" services
run "ruff format" ruff format --check --extend-exclude "$VENDORED" services
run "bandit" bandit -q -r services -x "*/tests/*,$VENDORED/*"

# Every folder named tests/ that holds test_*.py files (Terraform's own
# tests/ folders hold .tftest.hcl files and are left out).
mapfile -t suites < <(find services infra -type f -name 'test_*.py' -path '*/tests/*' \
  -not -path '*/.terraform/*' -printf '%h\n' | sort -u)
if [ "${#suites[@]}" -eq 0 ]; then
  run "pytest: find the tests" false
fi
for suite in "${suites[@]}"; do
  run "pytest $suite" python -m pytest -p no:cacheprovider -q "$suite"
done

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Python checks"
    echo
    echo "| Check | Result |"
    echo "|---|---|"
    printf '%s\n' "${rows[@]}"
    echo
  } >>"$GITHUB_STEP_SUMMARY"
fi

if [ "${#failed[@]}" -gt 0 ]; then
  echo "Failed: ${failed[*]}" >&2
  exit 1
fi
echo "All Python checks passed (${#suites[@]} test suites)."
