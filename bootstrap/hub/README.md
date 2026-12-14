# bootstrap/hub

Applied **once, by @Sair117, from a laptop**, in account A (us-east-1). It creates
the two things that have to exist before anything else can work:

| Resource | Why it comes first |
|---|---|
| `hp-tfstate-…` S3 bucket | Every other stack stores its Terraform state here |
| `hp-team` IAM role | How teammates get into the hub (read-only, plus `terraform plan`). It can't read any `/hp/` secret ([ADR-0005](../../docs/adr/0005-hub-secrets-same-route.md)) |
| GitHub OIDC provider, `gha-plan`, `gha-apply`, `gha-images` | How CI logs in to AWS without stored keys |

It also holds the GitHub OIDC provider and the CI roles `gha-plan` (PR checks, read-only), `gha-apply` (deploys, `prod` environment only) and `gha-images` (pushes images to ECR, `main` only). See ADR-0002 and ADR-0003.

## First-time setup (chicken-and-egg)

This stack creates the state bucket, so its own state can't start out in
that bucket. Do it in two steps:

```sh
cd bootstrap/hub
cp accounts.secret.auto.tfvars.example accounts.secret.auto.tfvars   # fill in the real IDs
aws login                     # as the hub admin IAM user, in account A

# Step 1: build the bucket and role, with state still on the laptop
terraform init
terraform plan                # read it before you apply
terraform apply

# Step 2: move this stack's own state into the new bucket
terraform output state_bucket_name      # paste the name into backend.tf
terraform init -migrate-state           # answer "yes"
rm terraform.tfstate terraform.tfstate.backup   # the bucket now has the only copy
```

## Teammates: getting into the hub

**Console:** sign in to your own account (B or C) with MFA, then open the
link from `terraform output hp_team_switch_role_url` (@Sair117 sends it privately).

**Who can switch in** (if any of these is wrong, the console only says
"Invalid information in one or more fields"):

| You sign in as | Allowed? |
|---|---|
| An IAM user in your account, **with MFA** | ✅ After turning MFA on, sign out and back in |
| Identity Center (SSO portal, `…awsapps.com/start`) | ✅ Make sure MFA is required in Identity Center's settings |
| Your account's **root** user | ❌ Root can't switch roles. Use an IAM user |
| An IAM user who signed in **without** MFA | ❌ |

To see which one you are, click your name in the top-right corner of the
console, or run `aws sts get-caller-identity`: the `Arn` contains `:user/`,
`:assumed-role/AWSReservedSSO_…` or `:root`.

**CLI:** add this to `~/.aws/config`. @Sair117 sends the real role ARN privately.

```ini
[profile hp-hub]
role_arn       = arn:aws:iam::<hub-account-id>:role/hp-team
source_profile = default        # your own `aws login` profile
region         = us-east-1
```

Then run `aws sts get-caller-identity --profile hp-hub`. It should show
`assumed-role/hp-team/...`.

**What `hp-team` can do:** read everything in the hub (except the `/hp/`
secrets) and run `terraform plan`. Since 2026-12-13 it can also open Grafana
(`hp_team.tf`, policy `grafana-access`):
- start and stop the two k3s nodes (only instances tagged
  `Stack = infra/live/hub/k3s`);
- start a Session Manager session to them **only** with `hp-grafana-tunnel`,
  which forwards a local port to Grafana and nothing else: no shell, no
  other port;
- end or reconnect only the sessions it started.

The one command is `scripts/grafana.sh --profile hp-hub` (or
`scripts\grafana.ps1 -AwsProfile hp-hub`); see
[`scripts/README.md`](../../scripts/README.md#grafana-for-the-team).

## Adding a teammate

Add their account ID to `teammate_account_ids` in `accounts.secret.auto.tfvars`,
then run `terraform apply`. Only the role's trust policy changes.
