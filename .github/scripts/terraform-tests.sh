#!/usr/bin/env bash
# `terraform test` for every module with a tests/ folder, for the
# `terraform test` job in .github/workflows/checks.yml. Works locally too,
# from anywhere in the repo, with Terraform installed:
#
#   bash .github/scripts/terraform-tests.sh
#
# The tests plan with a mocked AWS provider (mock_provider): no account and
# no credentials. Each module runs in a throwaway copy, so init's
# .terraform/ and lock file never land in the repo. Modules keep no lock
# file, so this tests against the newest provider their constraint allows;
# the stacks that use them pin their own (conventions.md, Terraform).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

in_ci() { [ "${GITHUB_ACTIONS:-}" = true ]; }
group() { if in_ci; then echo "::group::$1"; else echo "== $1"; fi; }
endgroup() { if in_ci; then echo "::endgroup::"; fi; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failed=()
rows=()

# test_module <module dir>: init without a backend, then test, in a copy.
test_module() {
  local copy
  copy="$work/$(basename "$1")"
  cp -R "$1" "$copy"
  rm -rf "$copy/.terraform" "$copy/.terraform.lock.hcl"
  terraform -chdir="$copy" init -backend=false -input=false -no-color &&
    terraform -chdir="$copy" test -no-color
}

mapfile -t modules < <(find infra/modules -type f -name '*.tftest.hcl' -path '*/tests/*' \
  -not -path '*/.terraform/*' -printf '%h\n' | sed 's#/tests$##' | sort -u)
if [ "${#modules[@]}" -eq 0 ]; then
  echo "No module tests found" >&2
  exit 1
fi

for module in "${modules[@]}"; do
  group "terraform test $module"
  if test_module "$module"; then
    rows+=("| \`$module\` | ✅ |")
  else
    rows+=("| \`$module\` | ❌ |")
    failed+=("$module")
    if in_ci; then echo "::error::terraform test failed in $module"; fi
  fi
  endgroup
done

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### terraform test"
    echo
    echo "| Module | Result |"
    echo "|---|---|"
    printf '%s\n' "${rows[@]}"
    echo
  } >>"$GITHUB_STEP_SUMMARY"
fi

if [ "${#failed[@]}" -gt 0 ]; then
  echo "Failed: ${failed[*]}" >&2
  exit 1
fi
echo "terraform test passed in ${#modules[@]} modules."
