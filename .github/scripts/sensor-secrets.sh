#!/usr/bin/env bash
# The sensors' persona and login rules: from the `prod` environment's
# secrets to Parameter Store in each sensor's own account and region
# (ADR-0004), for the apply job in .github/workflows/terraform.yml.
#
#   sensor-secrets.sh sync
#       CI only: the approved apply job, on main, before Terraform runs. For
#       each sensor whose secrets are set, check both values, then write
#       /hp/sensor/<code>/persona and /hp/sensor/<code>/userdb (SecureString,
#       AWS-managed aws/ssm key, standard tier) through hp-deploy, only if the
#       value changed. Any bad value or failed write fails the step, so the
#       job stops before Terraform.
#
#   sensor-secrets.sh check <persona.env> <userdb.txt>
#       Anyone, locally, no AWS: the same checks, on your files, before you
#       send them to be stored.
#
# Values are never printed and never put on a command line. They pass only
# through files that only this user can read, deleted on exit, and in CI every
# line is also masked in the log. Messages name the problem, never the value.
#
# sync reads: SPOKE_B_ACCOUNT_ID, SPOKE_C_ACCOUNT_ID, and for each of USE1,
# EUW1, APS1: SENSOR_<CODE>_PERSONA and SENSOR_<CODE>_USERDB (unset or empty:
# that sensor is skipped). AWS credentials: gha-apply, from the environment.
#
# Needs: bash, jq, sha256sum, and for sync the AWS CLI v2.
set -euo pipefail
umask 077

# code, the variable holding its account ID, region (docs/conventions.md).
SENSORS=(
  "use1 SPOKE_B_ACCOUNT_ID us-east-1"
  "euw1 SPOKE_B_ACCOUNT_ID eu-west-1"
  "aps1 SPOKE_C_ACCOUNT_ID ap-south-1"
)

# The 7 variables in sensor/persona/persona.env.example. Any one missing falls
# back to Cowrie's public default, a known honeypot fingerprint.
PERSONA_KEYS=(
  COWRIE_HONEYPOT_HOSTNAME COWRIE_SSH_VERSION COWRIE_SHELL_SSH_VERSION
  COWRIE_SHELL_KERNEL_VERSION COWRIE_SHELL_KERNEL_BUILD_STRING
  COWRIE_SHELL_HARDWARE_PLATFORM COWRIE_SHELL_OPERATING_SYSTEM
)

MAX_BYTES=4096 # the most a standard-tier parameter holds

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

in_ci() { [ "${GITHUB_ACTIONS:-}" = true ]; }
ctx="" # the sensor being checked, so each message says which one
problem() { # problem <message>: a check failed. Never pass a value in here.
  if in_ci; then echo "::error::${ctx:+$ctx: }$1"; else echo "  - $1"; fi
}

# Windows editors save CRLF, and a CR would end up inside the SSH banner.
# Also make sure the file ends with a newline.
normalize() { # normalize <in> <out>
  tr -d '\r' <"$1" >"$2"
  if [ -s "$2" ] && [ "$(tail -c 1 "$2")" != "" ]; then echo >>"$2"; fi
}

# Mask every line, and every persona value, so not even a fragment can reach
# the public log. (GitHub already masks the secret as a whole.)
mask() { # mask <file>
  in_ci || return 0
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    for v in "$line" "${line#*=}"; do
      [ -n "$v" ] || continue
      v="${v//'%'/'%25'}"
      echo "::add-mask::$v"
    done
  done <"$1"
}

rules() { grep -vE '^[[:space:]]*(#|$)' "$1" || true; } # non-comment lines

value_of() { # value_of <file> <KEY>: the value of the first KEY=... line
  { grep -m1 -E "^$2=" "$1" || true; } | cut -d= -f2-
}

check_persona() { # check_persona <file>: 0 if good
  local f="$1" ok=0 n key count banner shell values
  if [ "$(wc -c <"$f")" -gt "$MAX_BYTES" ]; then
    problem "persona is over $MAX_BYTES bytes (the standard-tier limit)"
    return 1
  fi
  n=0
  while IFS= read -r line; do
    n=$((n + 1))
    if [[ "$line" =~ ^[[:space:]]*(#|$) ]]; then continue; fi
    if ! [[ "$line" =~ ^[A-Z][A-Z0-9_]*= ]]; then
      problem "persona line $n isn't NAME=value"
      ok=1
    fi
  done <"$f"
  for key in "${PERSONA_KEYS[@]}"; do
    count="$(grep -cE "^$key=" "$f" || true)"
    if [ "$count" -eq 0 ] || [ -z "$(value_of "$f" "$key")" ]; then
      problem "persona variable $key is missing or empty"
      ok=1
    elif [ "$count" -gt 1 ]; then
      problem "persona variable $key is set more than once"
      ok=1
    fi
  done
  banner="$(value_of "$f" COWRIE_SSH_VERSION)"
  shell="$(value_of "$f" COWRIE_SHELL_SSH_VERSION)"
  if [ -n "$banner" ] && [[ "$banner" != SSH-2.0-* ]]; then
    problem "COWRIE_SSH_VERSION (the banner) must start with SSH-2.0-"
    ok=1
  fi
  # Proof test 5: `ssh -V` inside the honeypot names the same OpenSSH as the
  # banner. The banner is SSH-2.0-<version>; ssh -V is "<version>, OpenSSL ...".
  if [ -n "$banner" ] && [ -n "$shell" ] && [ "${banner#SSH-2.0-}" != "${shell%%, *}" ]; then
    problem "the banner (COWRIE_SSH_VERSION) and ssh -V (COWRIE_SHELL_SSH_VERSION) name different OpenSSH versions (proof test 5)"
    ok=1
  fi
  # The template's fakes would be a fingerprint too. (No `grep -q` at the end
  # of a pipeline: under pipefail its early exit can hide the match.)
  values="$(rules "$f" | cut -d= -f2-)"
  if grep -qiE 'example|0\.0p0' <<<"$values"; then
    problem "persona still has the template's placeholder values (example, 0.0p0)"
    ok=1
  fi
  return "$ok"
}

check_userdb() { # check_userdb <file>: 0 if good
  local f="$1" ok=0 n user pass any='^(\*|/\^?\.[*+]\$?/i?)$'
  if [ "$(wc -c <"$f")" -gt "$MAX_BYTES" ]; then
    problem "userdb is over $MAX_BYTES bytes (the standard-tier limit)"
    return 1
  fi
  if [ -z "$(rules "$f")" ]; then
    problem "userdb has no rules"
    return 1
  fi
  n=0
  while IFS= read -r line; do
    n=$((n + 1))
    if [[ "$line" =~ ^[[:space:]]*(#|$) ]]; then continue; fi
    if ! [[ "$line" =~ ^[^:]+:[^:]*:.+$ ]]; then
      problem "userdb line $n isn't user:x:password"
      ok=1
      continue
    fi
    # Cowrie splits on the first two colons: the password may contain more.
    user="${line%%:*}"
    pass="${line#*:}"
    pass="${pass#*:}"
    # "*" or a match-everything regex for BOTH the user and the password:
    # every login works, so "successful login" would mean nothing.
    if [[ "$user" =~ $any ]] && [[ "$pass" =~ $any ]]; then
      problem "userdb line $n accepts any password for any user"
      ok=1
    fi
  done <"$f"
  if grep -qiE 'example-password' "$f"; then
    problem "userdb still has the template's fake pairs (example-password)"
    ok=1
  fi
  return "$ok"
}

check_pair() { # check_pair <label> <persona file> <userdb file>
  local ok=0
  check_persona "$2" || ok=1
  check_userdb "$3" || ok=1
  return "$ok"
}

# The AWS error code only (e.g. AccessDenied): the message can name accounts.
error_code() { grep -oE '\(([A-Za-z]+(Exception|Error|Denied|NotFound)?)\)' "$1" | head -n 1 | tr -d '()' || true; }

case "${1:-}" in
  check)
    [ $# -eq 3 ] || { echo "usage: $0 check <persona.env> <userdb.txt>" >&2; exit 64; }
    for f in "$2" "$3"; do [ -r "$f" ] || { echo "can't read $f" >&2; exit 66; }; done
    normalize "$2" "$work/persona"
    normalize "$3" "$work/userdb"
    echo "Checking $2 and $3:"
    if check_pair local "$work/persona" "$work/userdb"; then
      echo "  OK: both pass. Send them privately to be stored (never in git or chat)."
      exit 0
    fi
    echo "  Fix the above, then check again."
    exit 1
    ;;
  sync) ;;
  *)
    echo "usage: $0 sync | check <persona.env> <userdb.txt>" >&2
    exit 64
    ;;
esac

# --- sync -------------------------------------------------------------------
if ! in_ci || [ "${GITHUB_REF:-}" != refs/heads/main ]; then
  echo "sync runs only in the approved apply job on main." >&2
  exit 1
fi

# One profile per spoke account: the AWS CLI steps into its hp-deploy with
# the gha-apply credentials in the environment. No keys pass through here.
export AWS_CONFIG_FILE="$work/aws-config"
: >"$AWS_CONFIG_FILE"

rows=()
failed=0

for spec in "${SENSORS[@]}"; do
  read -r code account_var region <<<"$spec"
  up="${code^^}"
  persona_var="SENSOR_${up}_PERSONA"
  userdb_var="SENSOR_${up}_USERDB"

  if [ -z "${!persona_var:-}" ] && [ -z "${!userdb_var:-}" ]; then
    echo "$code: no secrets set, skipped"
    rows+=("| \`$code\` | not set, skipped | not set, skipped |")
    continue
  fi
  if [ -z "${!persona_var:-}" ] || [ -z "${!userdb_var:-}" ]; then
    problem "$code: set both $persona_var and $userdb_var, or neither"
    rows+=("| \`$code\` | ❌ only one of the two is set | |")
    failed=1
    continue
  fi
  account="${!account_var:-}"
  if ! [[ "$account" =~ ^[0-9]{12}$ ]]; then
    problem "$code: $account_var isn't set to an account ID"
    rows+=("| \`$code\` | ❌ no account | |")
    failed=1
    continue
  fi

  # printf is a shell builtin: the value never appears on a command line.
  printf '%s\n' "${!persona_var}" >"$work/$code.persona.raw"
  printf '%s\n' "${!userdb_var}" >"$work/$code.userdb.raw"
  normalize "$work/$code.persona.raw" "$work/$code.persona"
  normalize "$work/$code.userdb.raw" "$work/$code.userdb"
  rm -f "$work/$code".*.raw
  mask "$work/$code.persona"
  mask "$work/$code.userdb"

  ctx="$code"
  if ! check_pair "$code" "$work/$code.persona" "$work/$code.userdb"; then
    problem "not written. Fix the secret(s) above, then rerun the deploy"
    ctx=""
    rows+=("| \`$code\` | ❌ failed the checks (see the log) | not written |")
    failed=1
    continue
  fi
  ctx=""

  profile="hp-deploy-$code"
  cat >>"$AWS_CONFIG_FILE" <<EOF
[profile $profile]
role_arn = arn:aws:iam::$account:role/hp-deploy
credential_source = Environment
role_session_name = hp-sensor-secrets-${GITHUB_RUN_ID:-local}
EOF

  results=()
  for kind in persona userdb; do
    name="/hp/sensor/$code/$kind"
    file="$work/$code.$kind"
    new="$(printf '%s' "$(cat "$file")" | sha256sum)"
    if aws ssm get-parameter --profile "$profile" --region "$region" --name "$name" \
      --with-decryption --output json >"$work/current.json" 2>"$work/err"; then
      current="$(printf '%s' "$(jq -r '.Parameter.Value' "$work/current.json")" | sha256sum)"
      rm -f "$work/current.json"
      if [ "$current" = "$new" ]; then
        echo "$code: $kind unchanged"
        results+=("unchanged")
        continue
      fi
      action=updated
    elif grep -q ParameterNotFound "$work/err"; then
      action=created
    else
      problem "$code: can't read $name ($(error_code "$work/err")). Is this account bootstrapped, and is hp-deploy there?"
      results+=("❌ can't read")
      failed=1
      continue
    fi
    rm -f "$work/current.json"
    if aws ssm put-parameter --profile "$profile" --region "$region" --name "$name" \
      --type SecureString --tier Standard --overwrite --value "file://$file" \
      --description "Sensor $code $kind (ADR-0004). Written by CI from the prod secret; never print it." \
      >/dev/null 2>"$work/err"; then
      echo "$code: $kind $action"
      results+=("$action")
    else
      problem "$code: writing $name failed ($(error_code "$work/err"))"
      results+=("❌ write failed")
      failed=1
    fi
  done
  rows+=("| \`$code\` | ${results[0]:-} | ${results[1]:-} |")
done

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Sensor secrets (ADR-0004)"
    echo
    echo "| Sensor | persona | userdb |"
    echo "|---|---|---|"
    printf '%s\n' "${rows[@]}"
    echo
  } >>"$GITHUB_STEP_SUMMARY"
fi
exit "$failed"
