# bootstrap/member-account

Applied **once, by each spoke owner, in their own account** (B or C), with
their own admin user. It creates the two roles CI hops into from the hub:

| Role | Trusts only | Can do |
|---|---|---|
| `hp-plan` | the hub's `gha-plan` | Read-only, so PRs can run `terraform plan` on sensor stacks. It can never read the sensors' secrets (`/hp/...`), by any route ([ADR-0004](../../docs/adr/0004-sensor-secrets-github-to-parameter-store.md)) |
| `hp-deploy` | the hub's `gha-apply` | Deploy the sensors, fenced by guardrails (below) |

**Guardrails on `hp-deploy`:** it can't modify `hp-plan` or `hp-deploy`, it
can't create IAM users or access keys, and it can only act in this account's
sensor regions (`allowed_regions`). Why the role is broad at all:
[ADR-0002](../../docs/adr/0002-ci-identity-oidc-and-gated-deploy-role.md).

## Before you start

- The hub's `gha-plan` and `gha-apply` roles must already exist (PR #2, applied
  by @Sair117). AWS rejects a trust policy that names a role that doesn't exist.
- Your account setup is done: an admin IAM user with MFA, Terraform ≥ 1.15, and
  AWS CLI ≥ 2.32 (see open question Q4).
- @Sair117 has sent you the hub account ID privately.

## Steps

```sh
cd bootstrap/member-account
cp accounts.secret.auto.tfvars.example accounts.secret.auto.tfvars
# edit it: hub ID, YOUR account ID, your GitHub handle, your regions
#   B (@mr-kraken2411): us-east-1, eu-west-1    C (@ArhamKhalid1): ap-south-1

aws login                  # as YOUR admin user, in YOUR account
aws sts get-caller-identity   # check: the Account must be yours

terraform init
terraform plan             # expect: 6 to add, 0 to change, 0 to destroy
terraform apply
```

Then send `terraform output` to @Sair117 **privately** (it contains your
account ID). It confirms the roles exist. Your account ID becomes the
`SPOKE_B_ACCOUNT_ID` or `SPOKE_C_ACCOUNT_ID` GitHub secret, and CI builds the
role ARNs from it.

## Already applied? Re-apply once (PR #19)

PR #19 adds `hp-plan`'s read deny (policy `no-secrets`). If you applied
before it (account B), pull `main` and run it again from the same folder,
with your `terraform.tfstate`:

```sh
git switch main && git pull
cd bootstrap/member-account
aws login                     # YOUR admin user, YOUR account
terraform plan                # expect: 1 to add, 0 to change, 0 to destroy
terraform apply
```

## State is kept on your laptop (an exception)

Every other stack keeps its state in the hub's bucket. This one doesn't:
you'd need to reach the hub's bucket from your account first, and this stack
is only 6 IAM resources that rarely change.

- `terraform.tfstate` stays in this folder. It's gitignored, so **don't
  delete it**.
- If you lose it, nothing breaks in AWS. To manage the roles again, re-import
  them:

```sh
terraform import aws_iam_role.hp_plan hp-plan
terraform import aws_iam_role.hp_deploy hp-deploy
terraform plan   # then apply whatever it says is missing
```
