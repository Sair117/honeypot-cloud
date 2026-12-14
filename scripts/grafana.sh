#!/usr/bin/env bash
# Opens the honeypot's Grafana from your laptop, in one command:
#   1. starts the hub's two k3s nodes if they're stopped, and waits for them;
#   2. opens a Session Manager tunnel to Grafana (document hp-grafana-tunnel);
#   3. opens http://localhost:<port> once Grafana answers.
# Grafana is read-only without a login. Ctrl+C closes the tunnel.
#
# The nodes stop themselves 6 hours after they boot. When the team is done,
# --stop stops them now: they cost money while they run.
#
# Needs the AWS CLI v2, its Session Manager plugin and curl, and a profile
# that gets into the hub: teammates use hp-team, as the profile hp-hub
# (bootstrap/hub/README.md). See scripts/README.md, "Grafana for the team".
#
#   scripts/grafana.sh --profile hp-hub          open Grafana
#   scripts/grafana.sh --profile hp-hub --stop   stop the nodes
#   scripts/grafana.sh --port 3001               another local port
set -euo pipefail

REGION=us-east-1
DOCUMENT=hp-grafana-tunnel
profile="${AWS_PROFILE:-}"
port=3000
stop=false

usage() { sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) profile="${2:?--profile needs a name}"; shift 2 ;;
    --port) port="${2:?--port needs a number}"; shift 2 ;;
    --stop) stop=true; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 64 ;;
  esac
done
case "$port" in
  '' | *[!0-9]*) echo "--port must be a number" >&2; exit 64 ;;
esac

aws_() {
  if [ -n "$profile" ]; then
    aws --region "$REGION" --profile "$profile" "$@"
  else
    aws --region "$REGION" "$@"
  fi
}

for tool in aws session-manager-plugin curl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "This needs $tool: see scripts/README.md, \"Grafana for the team\"." >&2
    exit 1
  fi
done

# The two nodes, one per line: name, instance ID, state. (The backticks are
# JMESPath's, not the shell's.)
# shellcheck disable=SC2016
list_nodes() {
  aws_ ec2 describe-instances \
    --filters Name=tag:Name,Values=hp-k3s-server,hp-k3s-agent \
    Name=instance-state-name,Values=pending,running,stopping,stopped \
    --query 'Reservations[].Instances[].[Tags[?Key==`Name`]|[0].Value,InstanceId,State.Name]' \
    --output text
}

nodes="$(list_nodes)"
server="$(awk '$1 == "hp-k3s-server" { print $2 }' <<<"$nodes")"
ids="$(awk '{ print $2 }' <<<"$nodes" | xargs)"
if [ -z "$server" ]; then
  echo "No hp-k3s-server found. Right profile (the hub, us-east-1)?" >&2
  exit 1
fi

if $stop; then
  # shellcheck disable=SC2086 # one argument per instance ID
  aws_ ec2 stop-instances --instance-ids $ids --output text >/dev/null
  echo "Stopping the nodes: $ids"
  exit 0
fi

# A node that's still stopping has to finish before it can start again.
stopping="$(awk '$3 == "stopping" { print $2 }' <<<"$nodes" | xargs)"
if [ -n "$stopping" ]; then
  echo "Waiting for $stopping to finish stopping..."
  # shellcheck disable=SC2086
  aws_ ec2 wait instance-stopped --instance-ids $stopping
  nodes="$(list_nodes)"
fi

stopped="$(awk '$3 == "stopped" { print $2 }' <<<"$nodes" | xargs)"
if [ -n "$stopped" ]; then
  echo "Starting the nodes ($stopped). Grafana is usually up about 4 minutes later."
  # shellcheck disable=SC2086
  aws_ ec2 start-instances --instance-ids $stopped --output text >/dev/null
fi
# shellcheck disable=SC2086
aws_ ec2 wait instance-running --instance-ids $ids

echo "Waiting for Session Manager to reach the server..."
ping=""
for _ in $(seq 60); do
  ping="$(aws_ ssm describe-instance-information \
    --filters "Key=InstanceIds,Values=$server" \
    --query 'InstanceInformationList[0].PingStatus' --output text)"
  [ "$ping" = Online ] && break
  sleep 5
done
if [ "$ping" != Online ]; then
  echo "The server isn't online in Session Manager after 5 minutes." >&2
  exit 1
fi

if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
  echo "Something on this computer already uses port $port. Try --port 3001." >&2
  exit 1
fi

# The Grafana-only document, once infra/live/hub/k3s has made it. Before
# that, admins fall back to AWS's own port forwarding (hp-team can't).
if aws_ ssm describe-document --name "$DOCUMENT" >/dev/null 2>&1; then
  tunnel=(--document-name "$DOCUMENT" --parameters "localPortNumber=$port")
else
  tunnel=(--document-name AWS-StartPortForwardingSession
    --parameters "portNumber=30300,localPortNumber=$port")
fi

url="http://localhost:$port"

# In the background: wait until Grafana answers through the tunnel (its pods
# start about 3.5 minutes after a boot), then open the browser.
(
  for _ in $(seq 150); do
    if curl -fsS -o /dev/null --max-time 5 "$url/api/health" 2>/dev/null; then
      echo
      echo "Grafana is ready: $url (read-only; Ctrl+C closes the tunnel)"
      if command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$url" >/dev/null 2>&1 || true
      elif command -v open >/dev/null 2>&1; then
        open "$url" || true
      elif command -v cmd.exe >/dev/null 2>&1; then
        cmd.exe /c start "" "$url" || true
      fi
      exit 0
    fi
    sleep 4
  done
  echo "Grafana didn't answer within 10 minutes; see infra/live/hub/k3s/README.md." >&2
) &
opener=$!
trap 'kill "$opener" 2>/dev/null || true' EXIT

# In the foreground, so Ctrl+C reaches the Session Manager plugin and it
# closes the session properly.
echo "Opening the tunnel to $server..."
aws_ ssm start-session --target "$server" "${tunnel[@]}"
