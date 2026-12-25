#!/usr/bin/env bash
# Runs Terraform on every stack under infra/live/ (any folder with a
# backend.tf), for .github/workflows/terraform.yml.
#
#   terraform-stacks.sh plan    PR check: fmt, init, plan. Changes nothing.
#   terraform-stacks.sh apply   After merge, in the approval-gated `prod` job:
#                               plan, then apply exactly that plan. Stops at
#                               the first stack that fails.
#   terraform-stacks.sh destroy Teardown only, in the approval-gated `destroy`
#                               job: plan -destroy, then apply that plan, in
#                               DESTROY_ORDER. Stops at the first stack that
#                               fails; a re-run skips stacks already empty
#                               (docs/runbooks/teardown.md).
#
# Stacks run in alphabetical path order, so infra/live/hub/... runs before
# infra/live/spoke-*/... (docs/conventions.md, "How changes reach AWS").
# Destroy runs the other way round: a stack goes before the stacks whose
# state or resources it reads.
#
# This repo is public, and so are its Actions logs. Terraform output can hold
# account IDs, sensor IPs and settings we never publish. So this script never
# prints raw Terraform output. It prints which resources change (names, not
# values), and error text only after scrubbing account IDs and IP addresses.
# The same summary goes to $SUMMARY_FILE (Markdown) for the PR comment.
#
# Needs: terraform, jq, perl (all on GitHub's Ubuntu runners). Environment
# (all optional):
#   STACKS_ROOT   where to look for stacks (default infra/live)
#   SUMMARY_FILE  where to write the Markdown summary (default terraform-summary.md)
#   HEAD_SHA      commit to name in the summary (default $GITHUB_SHA)
#   IMAGES_READY  apply only: "false" skips every stack that uses
#                 var.image_tags (default true)
set -euo pipefail

mode="${1:-}"
case "$mode" in
  plan | apply | destroy) ;;
  *) echo "usage: $0 plan|apply|destroy" >&2; exit 64 ;;
esac

# Teardown order (stack paths under $root). Readers of another stack's state
# (terraform_remote_state) come before it: sensors before hub/ecr and
# hub/ingestion, hub/parser before hub/geo, hub/workflow before hub/tables,
# spoke platforms before hub/platform (their trails write to its bucket), and
# hub/alerts last (everything emails hp-ops). Every stack must be listed.
DESTROY_ORDER=(
  spoke-c/sensors spoke-b/sensors
  hub/summarize hub/monitoring hub/parser hub/workflow hub/k3s hub/geo
  hub/ingestion hub/tables hub/ecr
  spoke-c/platform spoke-b/platform hub/platform
  hub/alerts
)

# Buckets that hold data and so have force_destroy: Terraform empties them on
# destroy only if state already says force_destroy = true. A targeted apply
# writes that into state first (no change in AWS).
declare -A FORCE_DESTROY_TARGETS=(
  [hub/ingestion]="aws_s3_bucket.raw"
  [hub/platform]="aws_s3_bucket.cloudtrail"
)

root="${STACKS_ROOT:-infra/live}"
summary="${SUMMARY_FILE:-terraform-summary.md}"
sha="${HEAD_SHA:-${GITHUB_SHA:-local}}"
run_url="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-local}/actions/runs/${GITHUB_RUN_ID:-0}"

# Hide account IDs (any run of exactly 12 digits, even inside a name) and
# IPv4 addresses (with an optional /prefix, even at the end of a sentence).
scrub() {
  perl -pe '
    s/(?<![0-9])[0-9]{12}(?![0-9])/<account-id>/g;
    s{(?<![0-9])(?<![0-9]\.)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?(?![0-9])(?!\.[0-9])}{<ip>}g;
  '
}

# Print a log file to the job log: scrubbed, last 60 lines, in a collapsible
# group. Workflow commands (lines like ::add-mask::) are switched off while it
# prints, so text inside the log can't drive the runner.
print_log() { # print_log <title> <file>
  local token
  token="end-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')"
  echo "::group::$1"
  echo "::stop-commands::$token"
  scrub <"$2" | tail -n 60
  echo "::$token::"
  echo "::endgroup::"
}

# One line per resource that would change: "<symbol> <action>  <address>".
# Reads only the plan's resource addresses and actions, never their values.
changed_resources() { # changed_resources <stack>
  terraform -chdir="$1" show -json tfplan | jq -r '
    .resource_changes[]? | .change.actions as $a
    | (if   $a == ["create"]                         then "+   create "
       elif $a == ["update"]                         then "~   update "
       elif $a == ["delete"]                         then "-   destroy"
       elif ($a | sort) == ["create", "delete"]      then "-/+ replace"
       else empty end) + "  " + .address'
}

rows=()    # table rows: | stack | result |
details=() # <details> sections with the resource lists
failed=0
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

mapfile -t stacks < <(find "$root" -name backend.tf -not -path '*/.terraform/*' -printf '%h\n' 2>/dev/null | sort -u)

if [ "$mode" = destroy ]; then
  ordered=()
  for name in "${DESTROY_ORDER[@]}"; do ordered+=("$root/$name"); done
  if [ "$(printf '%s\n' "${stacks[@]}" | sort)" != "$(printf '%s\n' "${ordered[@]}" | sort)" ]; then
    echo "::error::DESTROY_ORDER doesn't list exactly the stacks under $root. Add the missing ones in a safe place."
    exit 1
  fi
  stacks=("${ordered[@]}")
fi

if [ "$mode" = plan ] && [ "${#stacks[@]}" -gt 0 ]; then
  # Conventions: CI fails unformatted code. Prints file names only.
  if ! terraform fmt -check -recursive -no-color "$root" >"$log" 2>&1; then
    print_log "terraform fmt: these files need formatting" "$log"
    rows+=("| \`$root\` | ❌ Unformatted files. Run \`terraform fmt -recursive\` |")
    failed=1
  fi
fi

for stack in "${stacks[@]}"; do
  echo "=== $stack"
  rm -f "$stack/tfplan"

  # A stack that runs images (it uses var.image_tags) must not be applied
  # when this run's images weren't pushed: it would point a sensor at an
  # image that isn't in ECR. The other stacks still deploy.
  if [ "$mode" = apply ] && [ "${IMAGES_READY:-true}" != true ] &&
    grep -qs 'var\.image_tags' "$stack"/*.tf; then
    echo "Skipped: this stack runs images, and the images job didn't push them."
    rows+=("| \`$stack\` | ⏭️ Skipped: it runs images, and this run's images weren't pushed. Fix the images job, then re-run |")
    failed=1
    continue
  fi

  if ! terraform -chdir="$stack" init -input=false -no-color -lockfile=readonly >"$log" 2>&1; then
    print_log "$stack: init failed" "$log"
    rows+=("| \`$stack\` | ❌ \`init\` failed, see the [run log]($run_url) |")
    failed=1
    if [ "$mode" != plan ]; then break; else continue; fi
  fi

  plan_args=()
  if [ "$mode" = destroy ]; then
    plan_args=(-destroy)
    target="${FORCE_DESTROY_TARGETS[${stack#"$root"/}]:-}"
    if [ -n "$target" ] && grep -qx "$target" < <(terraform -chdir="$stack" state list 2>/dev/null); then
      if ! { terraform -chdir="$stack" plan -input=false -no-color -lock-timeout=5m \
        -target="$target" -out=tfsync &&
        terraform -chdir="$stack" apply -input=false -no-color -lock-timeout=5m tfsync; } >"$log" 2>&1; then
        print_log "$stack: setting force_destroy on $target failed" "$log"
        rows+=("| \`$stack\` | ❌ Setting \`force_destroy\` on \`$target\` failed, see the [run log]($run_url). Later stacks were skipped |")
        rm -f "$stack/tfsync"
        failed=1
        break
      fi
      rm -f "$stack/tfsync"
    fi
  fi

  set +e
  terraform -chdir="$stack" plan -input=false -no-color -lock-timeout=5m \
    "${plan_args[@]}" -detailed-exitcode -out=tfplan >"$log" 2>&1
  rc=$?
  set -e

  if [ "$rc" -eq 1 ]; then
    print_log "$stack: plan failed" "$log"
    rows+=("| \`$stack\` | ❌ \`plan\` failed, see the [run log]($run_url) |")
    failed=1
    if [ "$mode" != plan ]; then break; else continue; fi
  fi

  if [ "$rc" -eq 0 ]; then
    echo "No changes."
    rows+=("| \`$stack\` | ✅ No changes |")
    rm -f "$stack/tfplan"
    continue
  fi

  # rc 2: there are changes. Terraform's own count line holds no values.
  counts="$(grep -m1 -E '^Plan: ' "$log" || echo 'Only outputs change.')"
  list="$(changed_resources "$stack" | scrub)"
  echo "$counts"
  echo "$list"
  details+=("<details><summary><code>$stack</code></summary>" "" '```' "$list" '```' "</details>" "")

  if [ "$mode" = plan ]; then
    rows+=("| \`$stack\` | 📝 $counts |")
    rm -f "$stack/tfplan"
    continue
  fi

  # Apply the saved plan: exactly what was just planned, no prompt.
  if terraform -chdir="$stack" apply -input=false -no-color -lock-timeout=5m tfplan >"$log" 2>&1; then
    done_line="$(grep -m1 -E '^Apply complete!' "$log" || echo 'Apply complete.')"
    echo "$done_line"
    rows+=("| \`$stack\` | ✅ $done_line |")
    rm -f "$stack/tfplan"
  else
    print_log "$stack: apply failed" "$log"
    rows+=("| \`$stack\` | ❌ \`apply\` failed, see the [run log]($run_url). Later stacks were skipped |")
    rm -f "$stack/tfplan"
    failed=1
    break
  fi
done

{
  echo '<!-- hp-terraform-summary -->'
  echo "### Terraform $mode"
  echo
  echo "Commit \`${sha:0:7}\` · [run log]($run_url)"
  echo
  if [ "${#stacks[@]}" -eq 0 ]; then
    echo "No stacks under \`$root\` yet, so there's nothing to $mode."
  else
    echo '| Stack | Result |'
    echo '|---|---|'
    printf '%s\n' "${rows[@]}"
    echo
    if [ "${#details[@]}" -gt 0 ]; then printf '%s\n' "${details[@]}"; fi
  fi
  echo
  echo '<sub>Resource names only: this repo is public, so values stay out of comments and logs.'
  echo 'For the full plan of a hub stack, run <code>terraform plan</code> in it locally through <code>hp-team</code>.</sub>'
} | scrub >"$summary"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then cat "$summary" >>"$GITHUB_STEP_SUMMARY"; fi
exit "$failed"
