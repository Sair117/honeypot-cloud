#!/usr/bin/env bash
# Builds, scans and pushes the project's container images (ADR-0003), for
# .github/workflows/terraform.yml.
#
#   images.sh tags             {"<image>": "tree-<hash>", ...}: every image's
#                              tag, for Terraform's var.image_tags.
#   images.sh changed <base>   ["<image>", ...]: images whose folder differs
#                              from <base>. Every image if .trivyignore or
#                              this script differ (the scan rules changed).
#   images.sh missing          ["<image>", ...]: images whose tag isn't in
#                              ECR yet. Needs AWS credentials (gha-images).
#   images.sh check            Build and scan images. Needs no credentials.
#   images.sh push             Push images whose tag isn't in ECR yet. Needs
#                              credentials, and `check` run first in the same
#                              job, so only scanned images can be pushed.
#
# check and push work on every image, or only on those named in the
# IMAGES_JSON environment variable (a JSON list, from `changed` or `missing`).
#
# An image is any folder with a Dockerfile directly under sensor/ or
# services/. Its ECR repository is hp-<folder name>. Its tag is
# tree-<the first 12 hex characters of git's hash of the folder>. The folder
# is the whole build context, so the same content always gets the same tag.
#
# The scan fails on HIGH or CRITICAL vulnerabilities that have a fix, and on
# HIGH or CRITICAL secrets baked into an image. Accepted exceptions go in
# .trivyignore, each with a reason and an `exp:` date. Trivy runs from its
# official image, pinned by digest, with only the image tarball mounted: no
# credentials, no Docker socket.
#
# Needs: git, docker (with buildx), jq; and for `missing` and `push`, the AWS CLI.
set -euo pipefail

TRIVY_IMAGE="aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
REGION="us-east-1"

mode="${1:-}"
case "$mode" in
  tags | changed | missing | check | push) ;;
  *) echo "usage: $0 tags|changed <base>|missing|check|push" >&2; exit 64 ;;
esac

cd "$(git rev-parse --show-toplevel)"
repo_root="$PWD"

# Image folders, sorted: sensor/cowrie, sensor/fluent-bit, ...
mapfile -t all_folders < <(find sensor services -mindepth 2 -maxdepth 2 -name Dockerfile -printf '%h\n' 2>/dev/null | sort)

tag_of() { echo "tree-$(git rev-parse "HEAD:$1" | cut -c1-12)"; }

json_list() { jq -cRn '[inputs | select(length > 0)]'; } # lines -> ["a","b"]

# Folders to work on: all, or only those named in IMAGES_JSON.
folders=("${all_folders[@]}")
if [ -n "${IMAGES_JSON:-}" ] && [ "$mode" != tags ] && [ "$mode" != changed ] && [ "$mode" != missing ]; then
  mapfile -t wanted < <(jq -r '.[]' <<<"$IMAGES_JSON")
  folders=()
  for f in "${all_folders[@]}"; do
    for w in "${wanted[@]}"; do
      if [ "$(basename "$f")" = "$w" ]; then folders+=("$f"); fi
    done
  done
fi

# Text from builds and scans can come from third-party images. Switch off
# workflow commands (lines like ::set-env) while it prints.
token="end-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')"
commands_off() { echo "::stop-commands::$token"; }
commands_on() { echo "::$token::"; }

rows=()
add_summary() { # add_summary <header row> <separator row>
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ "${#rows[@]}" -gt 0 ]; then
    {
      echo "### Images: $mode"
      echo
      echo "$1"
      echo "$2"
      printf '%s\n' "${rows[@]}"
      echo
    } >>"$GITHUB_STEP_SUMMARY"
  fi
}

case "$mode" in
  tags)
    for f in "${all_folders[@]}"; do
      printf '%s\t%s\n' "$(basename "$f")" "$(tag_of "$f")"
    done | jq -cRn '[inputs | split("\t") | {(.[0]): .[1]}] | add // {}'
    exit 0
    ;;

  changed)
    base="${2:?usage: $0 changed <base>}"
    tree() { git rev-parse --verify --quiet "$1:$2" || true; }
    rules_changed=false
    for p in .trivyignore .github/scripts/images.sh; do
      if [ "$(tree "$base" "$p")" != "$(tree HEAD "$p")" ]; then rules_changed=true; fi
    done
    for f in "${all_folders[@]}"; do
      if [ "$rules_changed" = true ] || [ "$(tree "$base" "$f")" != "$(tree HEAD "$f")" ]; then
        basename "$f"
      fi
    done | json_list
    exit 0
    ;;

  missing)
    for f in "${all_folders[@]}"; do
      name="$(basename "$f")"
      if ! aws ecr describe-images --region "$REGION" --repository-name "hp-$name" \
        --image-ids "imageTag=$(tag_of "$f")" >/dev/null 2>&1; then
        echo "$name"
      fi
    done | json_list
    exit 0
    ;;
esac

if [ "${#folders[@]}" -eq 0 ]; then
  echo "No images to $mode."
  exit 0
fi

failed=0

if [ "$mode" = check ]; then
  [ -f .trivyignore ] || { echo "::error::.trivyignore is missing from the repo root"; exit 1; }
  work="$(mktemp -d)"
  mkdir -p "$work/tars" "$work/cache"

  for f in "${folders[@]}"; do
    name="$(basename "$f")"
    tag="$(tag_of "$f")"
    ref="hp-$name:$tag"

    echo "::group::Build $name ($tag)"
    commands_off
    # Single-platform image without attestations: one plain manifest, which
    # the sensors pull and ECR's lifecycle rules handle simply.
    build_ok=true
    docker buildx build --platform linux/amd64 --provenance=false --sbom=false \
      --load --tag "$ref" "$f" || build_ok=false
    commands_on
    echo "::endgroup::"
    if [ "$build_ok" != true ]; then
      echo "::error::$name: the build failed. Details in the 'Build $name' log group."
      rows+=("| \`$name\` | \`$tag\` | ❌ build failed |")
      failed=1
      continue
    fi

    docker save "$ref" --output "$work/tars/$name.tar"

    echo "::group::Scan $name"
    commands_off
    scan_ok=true
    # Trivy runs as the runner's own user, not as root, so it holds no root
    # in its container and its cache files stay ours to delete afterwards.
    docker run --rm \
      --user "$(id -u):$(id -g)" --env HOME=/tmp \
      --volume "$work/tars:/scan:ro" \
      --volume "$work/cache:/cache" \
      --volume "$repo_root/.trivyignore:/trivyignore:ro" \
      "$TRIVY_IMAGE" image --input "/scan/$name.tar" --cache-dir /cache \
      --scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed \
      --ignorefile /trivyignore --exit-code 1 --no-progress --format table ||
      scan_ok=false
    commands_on
    echo "::endgroup::"

    if [ "$scan_ok" = true ]; then
      echo "$name: scan passed"
      rows+=("| \`$name\` | \`$tag\` | ✅ passed |")
    else
      echo "::error::$name: blocked by the scan. Fix the finding, or add a reasoned entry with an exp: date to .trivyignore. Details in the 'Scan $name' log group."
      rows+=("| \`$name\` | \`$tag\` | ❌ blocked: a HIGH/CRITICAL finding with a fix, or the scan failed |")
      failed=1
    fi
  done

  rm -rf "$work"
  add_summary "| Image | Tag | Build and scan |" "|---|---|---|"
  exit "$failed"
fi

# push
registry="$(aws sts get-caller-identity --query Account --output text).dkr.ecr.$REGION.amazonaws.com"
aws ecr get-login-password --region "$REGION" |
  docker login --username AWS --password-stdin "$registry" >/dev/null

for f in "${folders[@]}"; do
  name="$(basename "$f")"
  tag="$(tag_of "$f")"
  repo="hp-$name"

  if out="$(aws ecr describe-images --region "$REGION" --repository-name "$repo" \
    --image-ids "imageTag=$tag" 2>&1)"; then
    echo "$name: $tag is already in ECR, skipped"
    rows+=("| \`$name\` | \`$tag\` | already in ECR |")
    continue
  elif ! grep -q ImageNotFoundException <<<"$out"; then
    echo "::error::$name: can't read ECR repository $repo. Is it in infra/live/hub/ecr, and applied?"
    rows+=("| \`$name\` | \`$tag\` | ❌ no ECR repository \`$repo\` |")
    failed=1
    continue
  fi

  if ! docker image inspect "hp-$name:$tag" >/dev/null 2>&1; then
    echo "::error::$name: hp-$name:$tag wasn't built and scanned in this job. Run 'images.sh check' first."
    exit 1
  fi

  docker tag "hp-$name:$tag" "$registry/$repo:$tag"
  docker push --quiet "$registry/$repo:$tag" >/dev/null
  echo "$name: pushed $tag"
  rows+=("| \`$name\` | \`$tag\` | ✅ pushed |")
done

docker logout "$registry" >/dev/null
add_summary "| Image | Tag | Push |" "|---|---|---|"
exit "$failed"
