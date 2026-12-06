#!/usr/bin/env bash
# Checks the Helm chart deploy/honeypot with no cluster and no AWS:
#   1. `helm lint`, with the placeholder values in deploy/ci-values.yaml;
#   2. it renders, and its guards refuse a missing registry, a registry
#      that isn't ECR, and a tag that isn't tree-<hash> (ADR-0003);
#   3. Checkov's Kubernetes checks on the rendered manifests, when checkov
#      is on PATH (the CI job that runs this has it).
# Every check runs; the exit code is non-zero if any failed.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

chart=deploy/honeypot
values=deploy/ci-values.yaml
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
failed=0

echo "helm $(helm version --short)"

echo "--- helm lint"
helm lint "$chart" -f "$values" || failed=1

echo "--- helm template"
if helm template hp "$chart" -n honeypot -f "$values" >"$out/rendered.yaml"; then
  echo "ok: renders ($(grep -c '^kind:' "$out/rendered.yaml") objects)"
else
  failed=1
fi

# Each case must FAIL to render.
refuses() {
  local what=$1
  shift
  if helm template hp "$chart" -n honeypot "$@" >/dev/null 2>&1; then
    echo "FAIL: renders with $what"
    failed=1
  else
    echo "ok: refuses $what"
  fi
}
refuses "no registry" --set api.image.tag=tree-0123456789ab --set grafana.image.tag=tree-0123456789ab
refuses "a registry that isn't ECR" -f "$values" --set registry=docker.io
refuses "a latest tag" -f "$values" --set api.image.tag=latest
refuses "no Grafana tag" -f "$values" --set grafana.image.tag=

echo "--- checkov (kubernetes)"
if command -v checkov >/dev/null; then
  checkov -f "$out/rendered.yaml" --framework kubernetes --compact --quiet || failed=1
else
  echo "checkov isn't on PATH: skipped here (CI runs it)"
fi

exit "$failed"
