# 3. Container images: build and scan with no credentials, push with a push-only role, tag by content

- **Status:** Accepted (PR #9, 2026-11-30)
- **Date:** 2026-11-30
- **Deciders:** @Sair117, @mr-kraken2411, @ArhamKhalid1

## Context

The sensors run two images built from `sensor/` (Cowrie and Fluent Bit). The
API on k3s will add a third (Day 6). The plan says images go
**through Trivy into ECR in the hub**, the sensors in B and C pull them from
there, and "done" includes **an image with a HIGH CVE being blocked**.

Building an image runs third-party code (the base images), and so does the
scanner. The repo and its Actions logs are public.

There were four decisions:
1. Where images live, and who may pull them.
2. Who pushes, and with which credentials.
3. What the scan blocks.
4. How a Terraform stack names the image to run.

## Decision

**1. ECR in the hub (us-east-1).**
- **One repository per image:** `hp-<folder name>`, e.g. `hp-cowrie`.
- **Tags are immutable,** so a tag always means the same image.
- **Basic scan-on-push** is on, as a free second opinion.
- **Default AES-256 encryption.** Customer-managed KMS keys are on the never-use list.
- **The repository policy lets only the sensor instance roles** in B and C
  (`role/hp-sensor-*`) pull.
- **Sensors in eu-west-1 and ap-south-1 pull across regions.** At a few hundred
  MB per sensor that costs cents, so there's no replication.

**2. Build and scan with no AWS credentials; push with a push-only role.**
- **On every PR that touches an image,** CI builds it and scans it. It never logs in to AWS.
- **On `main`, it does the same,** and only then logs in and pushes, so the
  build and the scanner never run with credentials.
- **The push uses a third CI role, `gha-images`:**
  - it trusts only jobs on `main` that aren't in an environment (`…:ref:refs/heads/main`);
  - it can only push to and read the `hp-*` repositories;
  - it can't create or delete repositories or images;
  - `gha-apply`'s guardrails protect it like the other CI roles.
- **There's no approval gate for pushing.** An image changes nothing that runs
  until a reviewed Terraform change, applied after approval, points a sensor at it.

**3. Trivy blocks HIGH and CRITICAL vulnerabilities that have a fix**
(`--ignore-unfixed`).
- **Unfixed ones are listed but don't block:** all we could do is wait.
- **Exceptions** go in `.trivyignore`, each with a reason and an expiry date,
  and are reviewed in the PR.
- **Trivy runs from its official container image, pinned by digest.** No new
  third-party action needs allowing.

**4. Tags are content addresses:** `tree-<12 hex characters>`, the start of
git's hash of the image's folder.
- **Why the folder:** it is the whole build context (the Dockerfile, the
  configs, and the base image pinned by digest). The same folder always gives
  the same tag.
- **No rebuild for unchanged images:** CI skips pushing a tag that already exists.
- **No lookup needed:** plan and apply compute the tag from git.
- **How stacks get it:** CI passes `TF_VAR_image_tags`
  (`{"cowrie": "tree-…", "fluent-bit": "tree-…"}`) to every stack.

## Alternatives considered

- **Push with `gha-apply` in `prod`.** No new role, but the build and the
  scanner would run holding admin credentials, and every image push would need
  an approval click.
- **Public registry (Docker Hub, public GHCR).** A public image of our sensor
  is a fingerprint. Private ones need registry credentials on the sensors.
- **A moving `latest` tag.** What runs would change without any Terraform
  change, review or record.
- **ECR replication into the sensor regions.** More repositories and more cost,
  for no benefit at this size.

## Consequences

- **Adding an image:** a folder with a `Dockerfile` (under `sensor/`, later
  `services/`), plus its repository in `infra/live/hub/ecr`.
- **Sensor instance roles must be named `hp-sensor-<region code>`,** and need
  `ecr:GetAuthorizationToken` plus pull rights on the hub's repositories (the
  Day 3 sensor module).
- **When a merge changes both an image and the stack that runs it,** the
  images job pushes first and the apply job waits for it. If an image is
  blocked, the apply skips only the stacks that run images (those using
  `var.image_tags`), so one blocked image doesn't hold up unrelated deploys.
- **PRs scan only the images they change** (all of them if `.trivyignore` or
  the image script changes), so a new CVE in one image doesn't turn every
  other PR red. On `main`, only images missing from ECR are built.
- **Trivy downloads its vulnerability database on every run.** If that fails,
  the scan fails, and so does the job (it fails closed).
