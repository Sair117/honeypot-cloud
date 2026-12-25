#!/usr/bin/env bash
# Teardown helpers for the `destroy` job in .github/workflows/terraform.yml
# (docs/runbooks/teardown.md).
#
#   teardown-leftovers.sh params     Deletes the /hp/ parameters Terraform never
#                                    managed: the hub's API keys and k3s join
#                                    token (ADR-0005, ADR-0007) and each
#                                    sensor's /hp/sensor/<code>/* (ADR-0004).
#   teardown-leftovers.sh inventory  Counts what's left in each account and
#                                    region, so the run shows whether anything
#                                    billable survived. Changes nothing.
#
# Runs as gha-apply in the hub, and through hp-deploy in accounts B and C.
# Prints parameter names and counts only: never values, account IDs or IPs.
# Needs: aws, jq. Environment: SPOKE_B_ACCOUNT_ID, SPOKE_C_ACCOUNT_ID.

set -euo pipefail

mode="${1:-}"
case "$mode" in
  params | inventory) ;;
  *) echo "usage: $0 params|inventory" >&2; exit 64 ;;
esac

# account, region, parameter path to clear
TARGETS=(
  "hub us-east-1 /hp"
  "B us-east-1 /hp/sensor"
  "B eu-west-1 /hp/sensor"
  "C ap-south-1 /hp/sensor"
)

# One profile per spoke: the CLI steps from gha-apply into its hp-deploy.
conf="$(mktemp)"
trap 'rm -f "$conf"' EXIT
for acct in B C; do
  var="SPOKE_${acct}_ACCOUNT_ID"
  : "${!var:?$var is not set}"
  cat >>"$conf" <<EOF
[profile spoke-$acct]
role_arn = arn:aws:iam::${!var}:role/hp-deploy
credential_source = Environment
role_session_name = teardown
EOF
done
export AWS_CONFIG_FILE="$conf"

awsx() { # awsx <account> <region> <aws args...>
  local acct="$1" region="$2"
  shift 2
  if [ "$acct" = hub ]; then
    aws --region "$region" --output json "$@"
  else
    aws --profile "spoke-$acct" --region "$region" --output json "$@"
  fi
}

param_names() { # param_names <account> <region> <path>
  awsx "$1" "$2" ssm get-parameters-by-path --path "$3" --recursive \
    --query 'Parameters[].Name' | jq -r '.[]'
}

if [ "$mode" = params ]; then
  for spec in "${TARGETS[@]}"; do
    read -r acct region path <<<"$spec"
    mapfile -t names < <(param_names "$acct" "$region" "$path")
    if [ "${#names[@]}" -eq 0 ]; then
      echo "$acct $region: nothing under $path"
      continue
    fi
    for ((i = 0; i < ${#names[@]}; i += 10)); do # delete-parameters takes 10
      awsx "$acct" "$region" ssm delete-parameters --names "${names[@]:i:10}" >/dev/null
    done
    printf '%s %s: deleted %s\n' "$acct" "$region" "${names[*]}"
  done
  exit 0
fi

count() { # count <account> <region> <aws args...>: a number, or "?" if the call fails
  local out
  if out="$(awsx "$@" 2>/dev/null)"; then echo "$out"; else echo "?"; fi
}

{
  echo "### What's left after the teardown"
  echo
  echo "| Account | Region | Instances | Elastic IPs | Volumes | VPCs (not default) | Lambdas \`hp-\` | Log groups \`hp\` | Topics \`hp-\` | Tables \`hp-\` | \`/hp\` parameters |"
  echo "|---|---|---|---|---|---|---|---|---|---|---|"
  for spec in "${TARGETS[@]}"; do
    read -r acct region _ <<<"$spec"
    row="| $acct | $region"
    row+=" | $(count "$acct" "$region" ec2 describe-instances --filters Name=instance-state-name,Values=pending,running,stopping,stopped --query 'length(Reservations[].Instances[])')"
    row+=" | $(count "$acct" "$region" ec2 describe-addresses --query 'length(Addresses)')"
    row+=" | $(count "$acct" "$region" ec2 describe-volumes --query 'length(Volumes)')"
    row+=" | $(count "$acct" "$region" ec2 describe-vpcs --filters Name=is-default,Values=false --query 'length(Vpcs)')"
    row+=" | $(count "$acct" "$region" lambda list-functions --query "length(Functions[?starts_with(FunctionName, 'hp-')])")"
    row+=" | $(count "$acct" "$region" logs describe-log-groups --query "length(logGroups[?contains(logGroupName, 'hp-') || contains(logGroupName, '/hp')])")"
    row+=" | $(count "$acct" "$region" sns list-topics --query "length(Topics[?contains(TopicArn, ':hp-')])")"
    row+=" | $(count "$acct" "$region" dynamodb list-tables --query "length(TableNames[?starts_with(@, 'hp-')])")"
    row+=" | $(count "$acct" "$region" ssm get-parameters-by-path --path /hp --recursive --query 'length(Parameters)')"
    echo "$row |"
  done
  echo
  echo "| Account | Buckets \`hp-\` | Budgets \`hp-\` | Trails \`hp-trail\` | ECR repositories |"
  echo "|---|---|---|---|---|"
  for acct in hub B C; do
    case "$acct" in
      hub) region=us-east-1 id="$(aws sts get-caller-identity --query Account --output text)" ;;
      B) region=us-east-1 id="$SPOKE_B_ACCOUNT_ID" ;;
      C) region=ap-south-1 id="$SPOKE_C_ACCOUNT_ID" ;;
    esac
    row="| $acct"
    row+=" | $(count "$acct" "$region" s3api list-buckets --query "length(Buckets[?starts_with(Name, 'hp-')])")"
    row+=" | $(count "$acct" us-east-1 budgets describe-budgets --account-id "$id" --query "length(Budgets[?starts_with(BudgetName, 'hp-')] || \`[]\`)")"
    row+=" | $(count "$acct" "$region" cloudtrail describe-trails --include-shadow-trails --query "length(trailList[?Name=='hp-trail'])")"
    if [ "$acct" = hub ]; then
      row+=" | $(count hub us-east-1 ecr describe-repositories --query 'length(repositories)')"
    else
      row+=" | -"
    fi
    echo "$row |"
  done
  echo
  echo "Expected: zeros everywhere, except the hub's one \`hp-tfstate-\` bucket, which"
  echo "\`bootstrap/hub\` removes from a laptop afterwards. A \`?\` means the call failed."
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
