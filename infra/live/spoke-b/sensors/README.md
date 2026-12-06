# infra/live/spoke-b/sensors

Account B's two honeypot sensors (Member 1, @mr-kraken2411), built from
[`infra/modules/sensor`](../../../modules/sensor/README.md). Applied by CI
through `hp-deploy`, after `infra/live/hub/*` and `infra/live/spoke-b/platform`
(alphabetical order).

| Sensor | Region | Instance role | Writes to |
|---|---|---|---|
| `use1` | us-east-1 | `hp-sensor-use1` | `raw/use1/` in the hub's raw bucket |
| `euw1` | eu-west-1 | `hp-sensor-euw1` | `raw/euw1/` |

**Where the inputs come from:**
- **Raw bucket name and ARN:** `infra/live/hub/ingestion` outputs.
- **ECR repository URLs:** `infra/live/hub/ecr` outputs.
- Both are read with `terraform_remote_state` from the hub's state bucket.
- **Image tags:** CI (`TF_VAR_image_tags`). This stack runs images, so CI
  skips it when the images weren't pushed.
- **Persona and login rules:** not here. The approved deploy copies them to
  Parameter Store in B, and each sensor reads its own at boot
  ([ADR-0004](../../../../docs/adr/0004-sensor-secrets-github-to-parameter-store.md)).
  Store `SENSOR_USE1_*` and `SENSOR_EUW1_*` **before** the first deploy, or
  the sensors boot dark (Cowrie refuses to start).

**Budget kill switch** (`kill_switch.tf`, [module](../../../modules/kill-switch/README.md),
[ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)): if account B's
actual cost this month passes $40 (credits excluded), AWS Budgets stops
both sensors, `use1` (us-east-1) and `euw1` (eu-west-1). It lives here because it names the instance IDs,
which change whenever a sensor is replaced. It reports to `hp-ops`
(`infra/live/spoke-b/platform`); subscribe your email there. What to
do when it fires is in the module's README.

**Outputs:** `instance_ids` and `role_arns`. The Elastic IPs stay in the
module's state and aren't re-exported.

**Planning:** CI's plan comment on the PR is the plan (`hp-plan` trusts only
CI). Locally:

```sh
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
```

**Getting a shell on a sensor** (Account B's owner, in their own account):
EC2 → the instance → **Connect** → **Session Manager**, or
`aws ssm start-session --target <instance id> --region <region>`.
