# infra/live/spoke-c/sensors

Account C's honeypot sensor (Member 1, @mr-kraken2411), built from
[`infra/modules/sensor`](../../../modules/sensor/README.md). Applied by CI
through `hp-deploy`, after `infra/live/hub/*`, `infra/live/spoke-b/*` and
`infra/live/spoke-c/platform` (alphabetical order).

| Sensor | Region | Instance role | Writes to |
|---|---|---|---|
| `aps1` | ap-south-1 | `hp-sensor-aps1` | `raw/aps1/` in the hub's raw bucket |

**Where the inputs come from:**
- **Raw bucket name and ARN:** `infra/live/hub/ingestion` outputs. That stack
  already lets account C's `hp-sensor-aps1` write `raw/aps1/`.
- **ECR repository URLs:** `infra/live/hub/ecr` outputs. That stack already
  lets `hp-sensor-*` roles in C pull.
- Both are read with `terraform_remote_state` from the hub's state bucket.
- **Image tags:** CI (`TF_VAR_image_tags`). This stack runs images, so CI
  skips it when the images weren't pushed.
- **Persona and login rules:** not here. The approved deploy copies
  `SENSOR_APS1_*` to Parameter Store in C, and the sensor reads its own at
  boot ([ADR-0004](../../../../docs/adr/0004-sensor-secrets-github-to-parameter-store.md)).
  Store them **before** the first deploy, or the sensor boots dark (Cowrie
  refuses to start).

**Budget kill switch** (`kill_switch.tf`, [module](../../../modules/kill-switch/README.md),
[ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)): if account C's
actual cost this month passes $40 (credits excluded), AWS Budgets stops
the sensor, `aps1` (ap-south-1). It lives here because it names the instance IDs,
which change whenever a sensor is replaced. It reports to `hp-ops`
(`infra/live/spoke-c/platform`); subscribe your email there. What to
do when it fires is in the module's README.

**Outputs:** `instance_ids` and `role_arns`. The Elastic IP stays in the
module's state and isn't re-exported.

**Planning:** CI's plan comment on the PR is the plan (`hp-plan` trusts only
CI). Locally:

```sh
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
```

**Getting a shell on the sensor:** only account C's owner (Member 2,
@ArhamKhalid1) can, in their own account: EC2 → the instance → **Connect** →
**Session Manager**, or
`aws ssm start-session --target <instance id> --region ap-south-1`. Member 1
has no access to C, so the
[proof tests](../../../../sensor/README.md#proof-tests-on-a-real-sensor) on
`aps1` are run by Member 2.
