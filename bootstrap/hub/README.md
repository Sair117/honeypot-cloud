# bootstrap/hub

Applied **once, by @Sair117, from a laptop**, in account A (us-east-1). It creates
the two things that have to exist before anything else can work:

| Resource | Why it comes first |
|---|---|
| `hp-tfstate-…` S3 bucket | Every other stack stores its Terraform state here |
| `hp-team` IAM role | How teammates get into the hub (read-only, plus `terraform plan`) |
| GitHub OIDC provider, `gha-plan`, `gha-apply` | How CI logs in to AWS without stored keys |

It also holds the GitHub OIDC provider and the CI roles `gha-plan` (PR checks, read-only) and `gha-apply` (deploys, `prod` environment only). See ADR-0002.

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

**CLI:** add this to `~/.aws/config`. @Sair117 sends the real role ARN privately.

```ini
[profile hp-hub]
role_arn       = arn:aws:iam::<hub-account-id>:role/hp-team
source_profile = default        # your own `aws login` profile
region         = us-east-1
```

Then run `aws sts get-caller-identity --profile hp-hub`. It should show
`assumed-role/hp-team/...`.

## Adding a teammate

Add their account ID to `teammate_account_ids` in `accounts.secret.auto.tfvars`,
then run `terraform apply`. Only the role's trust policy changes.
