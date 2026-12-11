# Team conventions

These rules apply to everyone working in this repo. If a rule gets in your way,
open a PR that changes this file. Don't quietly break it.

## The five golden rules

1. **Every change goes through a pull request.** Nobody pushes to `main`.
2. **If Terraform manages it, only Terraform changes it.** Don't fix things in
   the console: that creates drift, and the next `apply` will undo your fix.
3. **No secrets or private values in git.** The repo is public. See
   [Secrets and private values](#secrets-and-private-values).
4. **Attacker data is hostile.** Never run it, render it or `cat` it. See
   [Handling attacker data](#handling-attacker-data).
5. **Write down decisions that matter.** Anything hard to reverse, anything that
   costs money, or anything someone will ask "why not X?" about gets an ADR in
   `docs/adr/` ([ADR-0001](adr/0001-record-architecture-decisions.md)).

## Repository layout

```
bootstrap/            Applied ONCE, by a human admin, from a laptop
  hub/                  Account A: state bucket, hp-team role, (Day 2) OIDC + CI roles
  member-account/       Accounts B, C: hp-plan and hp-deploy roles (Day 2)
infra/                Applied by CI only, after a merge to main
  modules/              Reusable building blocks (sensor, k3s-cluster, ...)
  live/                 One folder per deployed stack (hub/..., spoke-b/..., spoke-c/...)
services/             Python code: one folder per Lambda, plus api/ (FastAPI)
sensor/               Cowrie and Fluent Bit images and config templates
deploy/               Helm charts and Kubernetes manifests for k3s
scripts/              Replay and synthetic-attack scripts
docs/                 adr/, runbooks/, data-contract.md, this file
.github/workflows/    CI/CD pipelines
```

**`bootstrap/` vs `infra/`:** `bootstrap/` holds the things CI needs before it
can run (the state bucket, and the roles CI itself logs in with). Everything else
lives in `infra/`, and only CI applies it.

## Git workflow

**Branches:** `<type>/<short-description>`, for example `feat/parser-lambda`,
`fix/fluentbit-long-lines`, `docs/data-contract`.
Types: `feat`, `fix`, `docs`, `infra`, `test`, `chore`.

**Commits:** [Conventional Commits](https://www.conventionalcommits.org/):
`<type>(<area>): <what changed>`, in the imperative mood.

```
feat(parser): write one DynamoDB item per Cowrie event
fix(sensor): drop container traffic to the metadata service
```

**Pull requests:**
- Keep each PR small: one feature or fix, ideally under 400 changed lines.
- In the description, say what changed, why, and how you tested it. For
  Terraform, paste the important part of the plan (CI posts it from Day 3).
- **Reviewer:** one approval, from someone who owns a *different* area than you.
- **Merge:** squash merge only, and only once CI is green.
- Delete the branch after merging.

**`main` is protected by a ruleset:** pull request required, 1 approval, stale
approvals dismissed when new commits arrive, all conversations resolved, linear
history, no force pushes, no deletion, and three required status checks from
`.github/workflows/checks.yml`, which runs on every PR:
- **`checkov`:** Checkov on Terraform, Dockerfiles, workflows and secrets
  (`.checkov.yaml`), then the Helm chart in `deploy/`: lint, render, its
  guards, and Checkov's Kubernetes checks on what it renders
  (`.github/scripts/helm-checks.sh`). A failed check blocks the merge.
- **`python`:** ruff, Bandit and every `tests/` folder's pytest suite
  (`.github/scripts/python-checks.sh`).
- **`terraform test`:** each module's `tests/`, with a mocked AWS provider
  (`.github/scripts/terraform-tests.sh`; runs locally too).

## Terraform

**Versions:** Terraform `>= 1.15`, AWS provider `~> 6.0`. Commit
`.terraform.lock.hcl` so everyone, and CI, uses the same provider build.

**State:** every stack keeps its state in the hub's state bucket, with native S3
locking (`use_lockfile = true`). The state **key is the stack's path in the
repo**:

| Stack folder | State key |
|---|---|
| `bootstrap/hub/` | `bootstrap/hub/terraform.tfstate` |
| `infra/live/hub/alerts/` | `infra/live/hub/alerts/terraform.tfstate` |
| `infra/live/hub/ecr/` | `infra/live/hub/ecr/terraform.tfstate` |
| `infra/live/hub/geo/` | `infra/live/hub/geo/terraform.tfstate` |
| `infra/live/hub/ingestion/` | `infra/live/hub/ingestion/terraform.tfstate` |
| `infra/live/hub/k3s/` | `infra/live/hub/k3s/terraform.tfstate` |
| `infra/live/hub/monitoring/` | `infra/live/hub/monitoring/terraform.tfstate` |
| `infra/live/hub/parser/` | `infra/live/hub/parser/terraform.tfstate` |
| `infra/live/hub/platform/` | `infra/live/hub/platform/terraform.tfstate` |
| `infra/live/hub/tables/` | `infra/live/hub/tables/terraform.tfstate` |
| `infra/live/hub/workflow/` | `infra/live/hub/workflow/terraform.tfstate` |
| `infra/live/spoke-b/platform/` | `infra/live/spoke-b/platform/terraform.tfstate` |
| `infra/live/spoke-b/sensors/` | `infra/live/spoke-b/sensors/terraform.tfstate` |
| `infra/live/spoke-c/platform/` | `infra/live/spoke-c/platform/terraform.tfstate` |
| `infra/live/spoke-c/sensors/` | `infra/live/spoke-c/sensors/terraform.tfstate` |

That way two stacks can never share a key by accident.

**One exception:** `bootstrap/member-account` keeps its state on the laptop of
the person who applied it, because it runs in a spoke account before anything
there can reach the hub's bucket. See its [README](../bootstrap/member-account/README.md).

**Files in each stack or module:**

| File | Holds |
|---|---|
| `versions.tf` | `terraform {}` block, required providers |
| `providers.tf` | `provider` blocks, `default_tags` |
| `backend.tf` | `backend "s3"` block (stacks only, not modules) |
| `variables.tf` / `outputs.tf` | Inputs and outputs, each with a `description` |
| `<topic>.tf` | Resources, grouped by topic (`state_bucket.tf`, `iam.tf`, ...) |

**Style:**
- Run `terraform fmt -recursive` before you commit. CI fails unformatted code.
- Identifiers are `snake_case`. Name the resource `this` when a module has only
  one of that type.
- Build IAM policies with `data "aws_iam_policy_document"`, not inline JSON
  strings. Terraform then checks the structure.
- Every provider sets `allowed_account_ids`, so a stack can never be applied
  to the wrong account.
- **Instance roles get no SSM management permissions:** no
  `AmazonSSMManagedInstanceCore`, no `ssm:UpdateInstanceInformation`, no
  `ssm:*`. Session Manager comes from Default Host Management instead
  (`infra/modules/ssm-default-host`). If an instance role allows that action,
  the agent uses it and the instance drops out of Session Manager.
  **Reading its own secrets is fine:** a sensor may `ssm:GetParameters` on its
  own `/hp/sensor/<code>/*` (ADR-0004, PR #16).
- Put `lifecycle { prevent_destroy = true }` on anything holding data we can't
  recreate (state, raw logs).
- **Terraform never reads secret values.** Refer to `/hp/...` parameters by
  name or ARN only (in IAM policies, or as Lambda environment variables
  holding the *name*), never through `data "aws_ssm_parameter"`. Lambdas fetch
  the value at runtime. CI's read-only roles (`gha-plan`, and `hp-plan` in
  the spokes) are denied reading them by any route
  ([ADR-0002](adr/0002-ci-identity-oidc-and-gated-deploy-role.md),
  [ADR-0004](adr/0004-sensor-secrets-github-to-parameter-store.md)).
- **Checkov:** CI runs it on every PR, and a failed check blocks the merge.
  Run it locally with `checkov --config-file .checkov.yaml` from the repo
  root. Every skip needs a written reason, on the line itself:
  `#checkov:skip=CKV_AWS_144:State is tiny and versioned; cross-region replication isn't worth the cost`

### How changes reach AWS

[`.github/workflows/terraform.yml`](../.github/workflows/terraform.yml) builds
every image (any folder with a `Dockerfile` directly under `sensor/` or
`services/`) and runs every stack under `infra/live/` (any folder with a
`backend.tf`):

| When | Job | Logs in as | What it does |
|---|---|---|---|
| A PR touches `infra/`, `sensor/` or `services/` | `images-check` | Nothing | Builds and scans (Trivy) the images the PR changes, or all of them if `.trivyignore` or the image script changed |
| | `plan` | `gha-plan` (read-only) | `fmt -check`, `init` and `plan` for every stack. Comments on the PR with which resources would change. A newer push waits for a running plan; it never cancels it |
| Merge to `main` | `images-plan`, `images-push` | `gha-images`; the build and scan run before it logs in | Lists images whose tag isn't in ECR yet, builds and scans those, then pushes them |
| | `apply` | `gha-apply` | Waits for the image jobs, then for a reviewer to approve the `prod` deployment. Then copies the sensors' and the hub's secrets to Parameter Store ([ADR-0004](adr/0004-sensor-secrets-github-to-parameter-store.md), [ADR-0005](adr/0005-hub-secrets-same-route.md); a bad value stops the job here), and plans and applies every stack, stopping at the first failure. If the images weren't pushed, it skips the stacks that run images (they use `var.image_tags`) and fails, but the other stacks still deploy |

**Images** ([ADR-0003](adr/0003-container-images-scan-before-credentials.md)):
- **The scan blocks** HIGH and CRITICAL vulnerabilities that have a fix, and
  secrets baked into an image. **Unfixed ones are listed but don't block**
  (`--ignore-unfixed`): there's nothing to upgrade to yet. If the finding really doesn't affect us, add it
  to `.trivyignore`, with a reason and an `exp:` date, in the PR.
- **Each image's tag is `tree-<hash of its folder>`.** Unchanged folder, same
  tag, nothing pushed. Its ECR repository is `hp-<folder>`, created in
  `infra/live/hub/ecr`.
- **Stacks get the tags as `var.image_tags`,** for example
  `var.image_tags["cowrie"]`. Declare it as `map(string)` if a stack runs an
  image.

- **Before you approve a deployment,** read the PR's plan comment. The apply
  plans again from `main`, so it matches the PR as long as the PR was up to
  date with `main`.
- **`Error acquiring the state lock`** (a plan or apply waited 5 minutes for
  a stack's lock). Usually another run holds it: wait for that one. If the
  log's `Created:` time is from a run that is no longer running (cancelled,
  timed out or killed), the lock was left behind, and every plan and apply of
  that stack fails until it's removed. The hub owner deletes
  `<stack path>/terraform.tfstate.tflock` in the state bucket (`hp-tfstate-…`),
  which is what `terraform force-unlock` does, and then re-runs the failed
  job. Never delete `terraform.tfstate` itself.
- **Comments and logs show resource names, never values.** The repo is
  public: account IDs and IPs are hidden, and raw Terraform output is never
  printed. For the full plan of a hub stack, run `terraform plan` locally
  through `hp-team`.
- **Order:** stacks run in alphabetical path order, so `infra/live/hub/...`
  runs before `infra/live/spoke-*/...`. If a stack reads another stack's
  outputs, the one it reads must sort first.

**What a stack needs so CI can run it:**
- A `backend.tf` whose state key is the stack's path (see the table above).
- A committed `.terraform.lock.hcl` with hashes for CI's platform. CI runs
  `init -lockfile=readonly`, so create it with:
  `terraform providers lock -platform=linux_amd64 -platform=darwin_arm64 -platform=darwin_amd64 -platform=windows_amd64`
- Account IDs come in as variables, never from files. CI sets these, and
  Terraform ignores any your stack doesn't declare:

  | Variable | Value in CI |
  |---|---|
  | `hub_account_id` | Account A |
  | `spoke_b_account_id`, `spoke_c_account_id` | Accounts B and C |
  | `spoke_role_name` | `hp-plan` in PR checks, `hp-deploy` when applying |
  | `image_tags` | `{"cowrie": "tree-…", "fluent-bit": "tree-…"}` |

- **Spoke stacks** (sensors in B or C) keep their state in the hub like every
  other stack. Their provider steps into the spoke account:

  ```hcl
  provider "aws" {
    region              = "eu-west-1"
    allowed_account_ids = [var.spoke_b_account_id]
    assume_role {
      role_arn = "arn:aws:iam::${var.spoke_b_account_id}:role/${var.spoke_role_name}"
    }
  }
  ```

  **Planning a spoke stack:** `hp-plan` and `hp-deploy` trust only CI, so
  **CI's plan comment on the PR is the plan** (decided 2026-11-30). Locally,
  spoke owners run `terraform fmt -check -recursive`,
  `terraform init -backend=false` and `terraform validate` (plus
  `terraform test` in modules).

## Names and tags

**Resource names:** `hp-<component>[-<qualifier>]`, lowercase, hyphens.

| Kind | Example |
|---|---|
| Lambda | `hp-parser`, `hp-reputation`, `hp-attack-rules`, `hp-scorer` |
| DynamoDB table | `hp-events`, `hp-sessions`, `hp-attackers` |
| S3 bucket | `bucket_prefix = "hp-raw-logs-"` (AWS adds a unique suffix) |
| EC2 `Name` tag | `hp-sensor-euw1`, `hp-k3s-server` |
| IAM role | The names in proposal §9: `hp-team`, `hp-plan`, `hp-deploy`, `gha-plan`, `gha-apply` |
| Parameter Store | `/hp/<component>/<name>`, e.g. `/hp/reputation/abuseipdb-key`, `/hp/sensor/use1/persona` |

**Region codes** are used in names, S3 prefixes and the `sensor` field of every
event:

| Region | Code | Account |
|---|---|---|
| us-east-1 | `use1` | A (hub), B (sensor) |
| eu-west-1 | `euw1` | B (sensor) |
| ap-south-1 | `aps1` | C (sensor) |

**Tags:** every provider sets these through `default_tags`, so no resource is
missing them:

| Tag | Value |
|---|---|
| `Project` | `honeypot` |
| `Stack` | The stack's folder, e.g. `bootstrap/hub` |
| `Owner` | GitHub handle of the area owner |
| `ManagedBy` | `terraform` |

`Project` and `Stack` are activated as cost allocation tags, so Cost Explorer
shows what each part of the system costs.

## Secrets and private values

**Never commit:**
- API keys (AbuseIPDB, MaxMind), tokens, passwords, private keys, kubeconfigs
- Terraform state or saved plans
- Sensor persona values (hostname, banner, users) and canary tokens. A public
  persona lets attackers fingerprint the honeypot.
- AWS account IDs. AWS doesn't treat them as secret, but in a public
  honeypot repo we don't give them away.
- Sensor public IPs. Publishing them labels them as honeypots, and attackers
  would avoid them or feed them fake data.
- Anyone's personal IP address (e.g. the team allowlist), email or phone
  number.
- Real attack data (attacker IPs, passwords, raw logs). Test fixtures and
  sample logs use the documentation IP ranges `192.0.2.0/24`,
  `198.51.100.0/24` and `203.0.113.0/24`, which are never routed on the internet.

**Where they go instead:**

| Value | Lives in |
|---|---|
| API keys used by Lambdas | `prod` environment secrets named after the service (e.g. `MAXMIND_LICENSE_KEY`). The approved deploy copies them to Parameter Store `SecureString` under `/hp/...` in the hub, and only the Lambda that uses one may read it ([ADR-0005](adr/0005-hub-secrets-same-route.md)) |
| Sensor persona, login rules, canary tokens | `prod` environment secrets `SENSOR_<CODE>_PERSONA` and `SENSOR_<CODE>_USERDB`. The approved deploy copies them to Parameter Store `/hp/sensor/<code>/...` in the sensor's account, and the sensor reads them at boot ([ADR-0004](adr/0004-sensor-secrets-github-to-parameter-store.md)) |
| Account IDs for CI | GitHub Actions **secrets** `HUB_ACCOUNT_ID`, `SPOKE_B_ACCOUNT_ID`, `SPOKE_C_ACCOUNT_ID` (secrets, not variables: GitHub hides secrets in the public logs). CI builds the role ARNs from them |
| Account IDs for local bootstrap | `*.secret.auto.tfvars` (gitignored; copy the `.example` file) |

GitHub secret scanning with push protection is on. If it blocks your push,
**don't bypass it**: remove the secret, then rotate it.

## Console vs code

| Fine in the console | Code only | Never |
|---|---|---|
| Your account's security (MFA, users), billing, budgets | Anything Terraform manages | The root user (except billing tasks that require it) |
| Looking around: logs, metrics, DynamoDB items, debugging | IAM for the system | Editing a Terraform-managed resource "just to test" |
| GitHub settings | | |
| Documented exceptions (e.g. typing API key values into Parameter Store, subscribing your own email to `hp-ops`) | | |

## Handling attacker data

Everything a sensor records was typed by an attacker. Treat it like malware.

- **Never** `cat`, replay or open TTY logs or downloaded files in your
  terminal. Escape sequences can attack your terminal itself.
- **Never** render attacker strings as HTML, Markdown links or `@mentions`.
  Grafana panels show plain text only. Wrap PR and issue text in code blocks.
- **Never** run, import or `eval` anything an attacker uploaded.
- In code: cap input sizes (4 KB for regex input), truncate fields before
  storing them, and validate types. A malformed line must never crash the
  parser.
- Bait files may use canary tokens. **Never use real AWS keys as bait.**

## Python

- Python 3.13. Lambdas run `python3.13` on `arm64`.
- One folder per Lambda under `services/`, with its tests in `tests/` inside
  it. Use `pytest` and `moto` (fake AWS), so tests never touch real AWS.
- Lint and format with `ruff`. CI's `python` check runs ruff, Bandit and
  every `tests/` folder (each in its own pytest process), with the tool
  versions locked in `.github/requirements/python.txt`. The same locally:
  `pip install --require-hashes -r .github/requirements/python.txt`, then
  `bash .github/scripts/python-checks.sh`.

## Docs

- **ADRs:** `docs/adr/NNNN-title.md` (see ADR-0001).
- **Runbooks:** `docs/runbooks/` (incident, teardown).
- **Data contract:** `docs/data-contract.md` lists the event, session and attacker
  formats, the API endpoints, and the alert and blocklist formats. Changing it
  needs a PR approved by both the producer and the consumer.
