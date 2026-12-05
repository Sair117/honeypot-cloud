#!/usr/bin/env bash
# The hub's API keys: from the `prod` environment's secrets to Parameter Store
# in the hub (us-east-1), for the apply job in .github/workflows/terraform.yml.
# The same route as the sensors' secrets (ADR-0004), for values that Lambdas
# in the hub read at run time (ADR-0005).
#
#   hub-secrets.sh sync
#       CI only: the approved apply job, on main, before Terraform runs. For
#       each group whose secrets are set, check every value, then write its
#       parameters (SecureString, AWS-managed aws/ssm key, standard tier) as
#       gha-apply, only if the value changed. A bad value or a failed write
#       fails the step, so the job stops before Terraform.
#
#   hub-secrets.sh check <SECRET_NAME>   (the value on stdin)
#       Anyone, locally, no AWS: the same check on one value, before it is
#       stored.
#
# Values are never printed and never put on a command line. In CI each one is
# also masked in the log. Messages name the problem, never the value.
#
# sync reads the secrets named in PARAMS (unset or empty: that group is
# skipped). AWS credentials: gha-apply, from the environment.
#
# Needs: bash, jq, sha256sum, and for sync the AWS CLI v2.
set -euo pipefail
umask 077

REGION=us-east-1

# group, prod secret, parameter, check. A group is written all together or
# not at all. To add a value: a row here, an env line in terraform.yml's step,
# and the parameter's name (never its value) in the stack that reads it.
PARAMS=(
  "geoip MAXMIND_ACCOUNT_ID  /hp/geoip/account-id  digits"
  "geoip MAXMIND_LICENSE_KEY /hp/geoip/license-key maxmind_key"
  "reputation ABUSEIPDB_API_KEY /hp/reputation/abuseipdb-key abuseipdb_key"
)

MAX_BYTES=4096 # the most a standard-tier parameter holds

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

in_ci() { [ "${GITHUB_ACTIONS:-}" = true ]; }
problem() { # problem <message>: a check failed. Never pass a value in here.
  if in_ci; then echo "::error::$1"; else echo "  - $1"; fi
}

# Drop CRs and surrounding whitespace: a pasted key often ends in a newline.
trim() { # trim <value>: prints the trimmed value (a builtin, no new process)
  local v="${1//$'\r'/}"
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  printf '%s' "$v"
}

# check <secret> <kind> <value>: 0 if good. Only the name goes in messages.
check() {
  local name="$1" kind="$2" value="$3"
  if [ -z "$value" ]; then
    problem "$name is empty"
    return 1
  fi
  if [ "${#value}" -gt "$MAX_BYTES" ]; then
    problem "$name is over $MAX_BYTES bytes (the standard-tier limit)"
    return 1
  fi
  # A key pasted twice in a row passes a pattern, so check that first. No
  # real key is the same text twice.
  local half=$((${#value} / 2))
  if [ "$kind" != digits ] && [ $((${#value} % 2)) -eq 0 ] &&
    [ "${value:0:half}" = "${value:half}" ]; then
    problem "$name is the same text twice: paste it once"
    return 1
  fi
  case "$kind" in
    digits)
      [[ "$value" =~ ^[0-9]{1,12}$ ]] && return 0
      problem "$name must be digits only (1 to 12)"
      ;;
    token)
      [[ "$value" =~ ^[A-Za-z0-9_-]{16,128}$ ]] && return 0
      problem "$name must be 16 to 128 letters, digits, _ or - (no spaces, quotes or line breaks)"
      ;;
    maxmind_key)
      # MaxMind keys are 40 characters today (16 for old ones). Up to 64
      # leaves room, and still refuses two keys run together (80).
      [[ "$value" =~ ^[A-Za-z0-9_-]{16,64}$ ]] && return 0
      problem "$name must be 16 to 64 letters, digits, _ or - (one key, no spaces, quotes or line breaks)"
      ;;
    abuseipdb_key)
      # AbuseIPDB doesn't publish a key format. One key of letters and digits,
      # 32 to 100 of them, leaves room and still refuses two keys run together.
      [[ "$value" =~ ^[A-Za-z0-9]{32,100}$ ]] && return 0
      problem "$name must be 32 to 100 letters and digits (one key, no spaces, quotes or line breaks)"
      ;;
    *)
      problem "$name has an unknown check '$kind' in PARAMS"
      ;;
  esac
  return 1
}

# The AWS error code only (e.g. AccessDenied): the message can name accounts.
error_code() { grep -oE '\(([A-Za-z]+(Exception|Error|Denied|NotFound)?)\)' "$1" | head -n 1 | tr -d '()' || true; }

case "${1:-}" in
  check)
    [ $# -eq 2 ] || { echo "usage: $0 check <SECRET_NAME>   (the value on stdin)" >&2; exit 64; }
    kind=""
    for row in "${PARAMS[@]}"; do
      read -r _ secret _ k <<<"$row"
      if [ "$secret" = "$2" ]; then kind="$k"; fi
    done
    [ -n "$kind" ] || { echo "$2 isn't one of the hub secrets in PARAMS" >&2; exit 64; }
    value="$(trim "$(cat)")"
    if check "$2" "$kind" "$value"; then
      echo "  OK: $2 passes."
      exit 0
    fi
    exit 1
    ;;
  sync) ;;
  *)
    echo "usage: $0 sync | check <SECRET_NAME>" >&2
    exit 64
    ;;
esac

# --- sync -------------------------------------------------------------------
if ! in_ci || [ "${GITHUB_REF:-}" != refs/heads/main ]; then
  echo "sync runs only in the approved apply job on main." >&2
  exit 1
fi

groups=()
for row in "${PARAMS[@]}"; do
  read -r group _ <<<"$row"
  [[ " ${groups[*]} " == *" $group "* ]] || groups+=("$group")
done

rows=()
failed=0

for group in "${groups[@]}"; do
  names=() params=() kinds=()
  for row in "${PARAMS[@]}"; do
    read -r g secret param kind <<<"$row"
    [ "$g" = "$group" ] || continue
    names+=("$secret") params+=("$param") kinds+=("$kind")
  done

  set_count=0
  for secret in "${names[@]}"; do
    [ -n "${!secret:-}" ] && set_count=$((set_count + 1))
  done
  if [ "$set_count" -eq 0 ]; then
    echo "$group: no secrets set, skipped"
    for i in "${!names[@]}"; do rows+=("| \`${names[$i]}\` | \`${params[$i]}\` | not set, skipped |"); done
    continue
  fi
  if [ "$set_count" -ne "${#names[@]}" ]; then
    problem "$group: set all of ${names[*]}, or none"
    for i in "${!names[@]}"; do rows+=("| \`${names[$i]}\` | \`${params[$i]}\` | ❌ group incomplete, not written |"); done
    failed=1
    continue
  fi

  # Trim, mask and check every value before writing any.
  ok=0
  for i in "${!names[@]}"; do
    secret="${names[$i]}"
    value="$(trim "${!secret}")"
    # One mask per line: a pasted value may hold a line break, and a mask
    # command only covers the line it is on. (GitHub masks the raw secret too.)
    mapfile -t lines <<<"$value"
    for line in "${lines[@]}"; do
      [ -n "$line" ] || continue
      echo "::add-mask::${line//'%'/'%25'}"
    done
    # printf is a builtin: the value never appears on a command line.
    printf '%s' "$value" >"$work/$secret"
    check "$secret" "${kinds[$i]}" "$value" || ok=1
  done
  unset value lines line
  if [ "$ok" -ne 0 ]; then
    problem "$group: not written. Fix the secret(s) above, then rerun the deploy"
    for i in "${!names[@]}"; do rows+=("| \`${names[$i]}\` | \`${params[$i]}\` | ❌ failed the checks, not written |"); done
    failed=1
    continue
  fi

  for i in "${!names[@]}"; do
    secret="${names[$i]}" name="${params[$i]}" file="$work/${names[$i]}"
    new="$(sha256sum <"$file")"
    if aws ssm get-parameter --region "$REGION" --name "$name" --with-decryption \
      --output json >"$work/current.json" 2>"$work/err"; then
      current="$(jq -j '.Parameter.Value' "$work/current.json" | sha256sum)"
      rm -f "$work/current.json"
      if [ "$current" = "$new" ]; then
        echo "$group: $name unchanged"
        rows+=("| \`$secret\` | \`$name\` | unchanged |")
        continue
      fi
      action=updated
    elif grep -q ParameterNotFound "$work/err"; then
      action=created
    else
      problem "$group: can't read $name ($(error_code "$work/err"))"
      rows+=("| \`$secret\` | \`$name\` | ❌ can't read |")
      failed=1
      continue
    fi
    rm -f "$work/current.json"
    if aws ssm put-parameter --region "$REGION" --name "$name" \
      --type SecureString --tier Standard --overwrite --value "file://$file" \
      --description "From the prod secret $secret (ADR-0005). Written by CI; never print it." \
      >/dev/null 2>"$work/err"; then
      echo "$group: $name $action"
      rows+=("| \`$secret\` | \`$name\` | $action |")
    else
      problem "$group: writing $name failed ($(error_code "$work/err"))"
      rows+=("| \`$secret\` | \`$name\` | ❌ write failed |")
      failed=1
    fi
  done
done

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Hub secrets (ADR-0005)"
    echo
    echo "| Secret | Parameter (hub, $REGION) | Result |"
    echo "|---|---|---|"
    printf '%s\n' "${rows[@]}"
    echo
  } >>"$GITHUB_STEP_SUMMARY"
fi
exit "$failed"
