#!/usr/bin/env bash
# Refuses to go on unless the `prod` environment requires a reviewer and
# allows only the main branch. Used by the apply job in terraform.yml and
# the destroy job in teardown.yml (.github/workflows/).
#
# GitHub creates a missing environment on first use, with no rules. gha-apply
# trusts any job in `prod`, so without this check a deleted or misconfigured
# environment would deploy (or destroy) with no one approving.
#
# Needs: gh, jq. Environment: GH_TOKEN, GITHUB_REPOSITORY.

set -euo pipefail

env_json="$(gh api "repos/$GITHUB_REPOSITORY/environments/prod")"
reviewers="$(jq '[.protection_rules[]? | select(.type == "required_reviewers")] | length' <<<"$env_json")"
custom="$(jq -r '.deployment_branch_policy.custom_branch_policies // false' <<<"$env_json")"
branches=""
if [ "$custom" = true ]; then
  branches="$(gh api "repos/$GITHUB_REPOSITORY/environments/prod/deployment-branch-policies" \
    --jq '[.branch_policies[].name] | sort | join(",")')"
fi
if [ "$reviewers" -lt 1 ] || [ "$branches" != main ]; then
  echo "::error::The prod environment must require a reviewer and allow only the main branch (Settings > Environments > prod)."
  exit 1
fi
echo "prod: approval required, main only."
