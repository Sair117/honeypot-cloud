#!/bin/bash
# hp-k3s: the k3s nodes' setup and deploy steps (infra/modules/k3s-cluster,
# ADR-0007). cloud-init installs it as /usr/local/sbin/hp-k3s; its settings
# are in /etc/hp-k3s/env, written by Terraform. It holds no secrets.
#
#   hp-k3s setup          before every k3s start: OS updates (once per boot),
#                         pinned binaries checked against their SHA-256, the
#                         k3s and image-pull config
#   hp-k3s fetch-token    agent, before every k3s-agent start: the join token
#                         from Parameter Store
#   hp-k3s publish-token  server, after k3s starts: the join token to
#                         Parameter Store, when it changed
#   hp-k3s deploy         server, every 5 minutes: install the release that
#                         the approved deploy wrote, when it's new
#
# Logs go to the journal: journalctl -u k3s (setup), -u hp-k3s-deploy, ...
#
# For tests, HP_K3S_ENV, HP_K3S_ROOT (a prefix for every path it writes) and
# HP_K3S_RUN (instead of /run) move it off the real system.
set -euo pipefail
umask 077

# shellcheck source=/dev/null
. "${HP_K3S_ENV:-/etc/hp-k3s/env}"
R=${HP_K3S_ROOT:-}
RUN_DIR=${HP_K3S_RUN:-/run/hp-k3s}
STATE_DIR="$R/var/lib/hp-k3s"
export AWS_DEFAULT_REGION="$REGION"

log() { echo "hp-k3s: $*"; }

# fetch <url> <sha256> <dest> <mode>: download over HTTPS, check the SHA-256
# pinned in Terraform, then install. Skipped when <dest> already matches.
fetch() {
  local url=$1 sum=$2 dest=$3 mode=$4 tmp attempt
  if [ -f "$dest" ] && echo "$sum  $dest" | sha256sum --check --status; then
    return 0
  fi
  tmp=$(mktemp)
  for attempt in 1 2 3 4 5; do
    if curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$tmp" "$url" &&
      echo "$sum  $tmp" | sha256sum --check --status; then
      install -D -m "$mode" "$tmp" "$dest"
      rm -f "$tmp"
      return 0
    fi
    log "download or checksum failed ($attempt/5): $url"
    sleep $((attempt * 10))
  done
  rm -f "$tmp"
  return 1
}

# --- setup ------------------------------------------------------------------

os_updates() {
  # Once per boot: k3s restarts (Restart=always) shouldn't each run dnf.
  [ -f "$RUN_DIR/updated" ] && return 0
  # Security fixes from the newest AL2023 release. A broken mirror doesn't
  # keep the cluster down: no inbound traffic reaches these nodes.
  if timeout 900 dnf -y -q upgrade --releasever=latest; then
    log "OS packages up to date"
  else
    log "dnf upgrade failed; continuing"
  fi
  install -d -m 0700 "$RUN_DIR"
  : >"$RUN_DIR/updated"
}

# The AL2023 AMI has these; install any that's missing rather than fail
# halfway through a deploy.
ensure_tools() {
  local missing=()
  command -v aws >/dev/null || missing+=(awscli-2)
  command -v tar >/dev/null || missing+=(tar)
  command -v flock >/dev/null || missing+=(util-linux)
  command -v python3 >/dev/null || missing+=(python3)
  [ "${#missing[@]}" -eq 0 ] && return 0
  log "installing ${missing[*]}"
  dnf -y -q install "${missing[@]}"
}

install_helm() {
  local marker="$STATE_DIR/helm-$HELM_SHA256" tmp
  if [ -x "$R/usr/local/bin/helm" ] && [ -f "$marker" ]; then return 0; fi
  tmp=$(mktemp -d)
  fetch "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz" "$HELM_SHA256" "$tmp/helm.tgz" 0600
  tar -xzf "$tmp/helm.tgz" -C "$tmp" linux-amd64/helm
  install -D -m 0755 "$tmp/linux-amd64/helm" "$R/usr/local/bin/helm"
  rm -rf "$tmp"
  install -D -m 0600 /dev/null "$marker"
}

write_configs() {
  # The kubelet pulls from the hub's ECR with the node role, through AWS's
  # credential provider (k3s reads this folder by default).
  install -d -m 0700 "$R/var/lib/rancher/credentialprovider"
  cat >"$R/var/lib/rancher/credentialprovider/config.yaml" <<EOF
apiVersion: kubelet.config.k8s.io/v1
kind: CredentialProviderConfig
providers:
  - name: ecr-credential-provider
    matchImages:
      - "*.dkr.ecr.$REGION.amazonaws.com"
    defaultCacheDuration: 12h
    apiVersion: credentialprovider.kubelet.k8s.io/v1
EOF

  install -d -m 0700 "$R/etc/rancher/k3s"
  if [ "$ROLE" = server ]; then
    # Only what the chart needs. Off: the ingress controller and load
    # balancer (nothing is exposed), metrics-server, the local volume
    # provisioner (nothing stores data here) and the HelmChart controller
    # (hp-k3s deploy runs helm itself).
    cat >"$R/etc/rancher/k3s/config.yaml" <<EOF
# Written by hp-k3s setup before every start (infra/modules/k3s-cluster).
node-name: $NODE_NAME
node-ip: $SERVER_IP
write-kubeconfig-mode: "0600"
secrets-encryption: true
disable-helm-controller: true
disable:
  - traefik
  - servicelb
  - metrics-server
  - local-storage
EOF
  else
    cat >"$R/etc/rancher/k3s/config.yaml" <<EOF
# Written by hp-k3s setup before every start (infra/modules/k3s-cluster).
node-name: $NODE_NAME
server: https://$SERVER_IP:6443
token-file: /etc/rancher/k3s/join-token
EOF
  fi
}

setup() {
  log "setup ($ROLE) start"
  os_updates
  ensure_tools
  # No admin SSH: Session Manager only (and no inbound traffic anyway).
  systemctl disable --now sshd.service >/dev/null 2>&1 || true

  fetch "https://github.com/k3s-io/k3s/releases/download/${K3S_VERSION//+/%2B}/k3s" \
    "$K3S_SHA256" "$R/usr/local/bin/k3s" 0755
  fetch "https://artifacts.k8s.io/binaries/cloud-provider-aws/$ECR_CP_VERSION/linux/amd64/ecr-credential-provider-linux-amd64" \
    "$ECR_CP_SHA256" "$R/var/lib/rancher/credentialprovider/bin/ecr-credential-provider" 0755
  write_configs

  if [ "$ROLE" = server ]; then
    install_helm
    install -d -m 0700 "$STATE_DIR"
    # A restart retries a release that failed before.
    rm -f "$STATE_DIR/failed"
  fi
  log "setup done"
}

# --- join token ---------------------------------------------------------------

get_token() {
  aws ssm get-parameter --name "$TOKEN_PARAM" --with-decryption \
    --query Parameter.Value --output text 2>/dev/null
}

fetch_token() {
  local file="$R/etc/rancher/k3s/join-token" value attempt
  for attempt in $(seq 1 60); do
    if value=$(get_token) && [ -n "$value" ] && [ "$value" != None ]; then
      install -D -m 0600 /dev/null "$file"
      printf '%s\n' "$value" >"$file"
      log "join token fetched"
      return 0
    fi
    log "join token not published yet ($attempt/60), waiting"
    sleep 10
  done
  log "no join token after 10 minutes"
  return 1
}

publish_token() {
  local file="$R/var/lib/rancher/k3s/server/token" current value tmp attempt
  for attempt in $(seq 1 60); do
    [ -s "$file" ] && break
    sleep 5
  done
  if [ ! -s "$file" ]; then
    log "k3s hasn't written its token"
    return 1
  fi
  value=$(cat "$file")
  current=$(get_token || true)
  if [ "$current" = "$value" ]; then
    log "join token unchanged"
    return 0
  fi
  # From a file, so the token never appears in a process listing.
  tmp=$(mktemp)
  printf '%s' "$value" >"$tmp"
  if aws ssm put-parameter --name "$TOKEN_PARAM" --type SecureString --overwrite \
    --value "file://$tmp" >/dev/null; then
    rm -f "$tmp"
    log "join token published"
  else
    rm -f "$tmp"
    log "publishing the join token failed"
    return 1
  fi
}

# --- deploy -----------------------------------------------------------------

deploy() {
  local etag work
  export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
  install -d -m 0700 "$STATE_DIR"
  exec 9>"$STATE_DIR/deploy.lock"
  flock -n 9 || { log "deploy: already running"; return 0; }

  if ! k3s kubectl get --raw /readyz >/dev/null 2>&1; then
    log "deploy: k3s isn't ready yet"
    return 0
  fi
  if ! etag=$(aws s3api head-object --bucket "$RELEASE_BUCKET" --key "$RELEASE_KEY" \
    --query ETag --output text 2>/dev/null); then
    log "deploy: no release yet (written once the hp-api image exists)"
    return 0
  fi
  if [ "$etag" = "$(cat "$STATE_DIR/applied" 2>/dev/null || true)" ]; then
    return 0
  fi
  if [ "$etag" = "$(cat "$STATE_DIR/failed" 2>/dev/null || true)" ]; then
    log "deploy: release $etag failed before; waiting for a new one (a reboot retries it)"
    return 0
  fi

  log "deploy: installing release $etag"
  work=$(mktemp -d)
  # shellcheck disable=SC2064 # expand $work now
  trap "rm -rf '$work'" EXIT
  # The object we just looked at, not one written since (412 otherwise; the
  # next run picks up the newer one).
  aws s3api get-object --bucket "$RELEASE_BUCKET" --key "$RELEASE_KEY" \
    --if-match "$etag" "$work/release.zip" >/dev/null
  python3 -I -m zipfile -e "$work/release.zip" "$work/release"

  k3s kubectl apply --server-side -f "$work/release/namespace.yaml"
  if helm upgrade hp "$work/release/honeypot" --install --namespace honeypot \
    --values "$work/release/release-values.yaml" \
    --wait --timeout 5m --rollback-on-failure --history-max 5; then
    printf '%s\n' "$etag" >"$STATE_DIR/applied"
    rm -f "$STATE_DIR/failed"
    log "deploy: release $etag installed"
  else
    printf '%s\n' "$etag" >"$STATE_DIR/failed"
    log "deploy: release $etag failed and was rolled back"
    return 1
  fi
}

case "${1:-}" in
  setup) setup ;;
  fetch-token) fetch_token ;;
  publish-token) publish_token ;;
  deploy) deploy ;;
  *)
    echo "usage: hp-k3s setup|fetch-token|publish-token|deploy" >&2
    exit 64
    ;;
esac
