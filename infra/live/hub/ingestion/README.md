# infra/live/hub/ingestion

Where the sensors' logs land in the hub (us-east-1). Owner: Member 1
(@mr-kraken2411). Applied by CI, like every stack under `infra/live/`.

| Resource | What it does |
|---|---|
| `hp-raw-logs-<suffix>` bucket | Fluent Bit on each sensor uploads raw Cowrie lines to `raw/<sensor>/<YYYY-MM-DD>/<HHMMSS>-<uuid>.jsonl.gz` ([data contract](../../../../docs/data-contract.md) section 3) |
| Day 4 (planned) | S3 → SQS + DLQ for the parser |

**Who may write where.** One bucket-policy statement per sensor:

| Sensor role (account) | May only | Under |
|---|---|---|
| `hp-sensor-use1` (B) | `s3:PutObject` | `raw/use1/*` |
| `hp-sensor-euw1` (B) | `s3:PutObject` | `raw/euw1/*` |
| `hp-sensor-aps1` (C) | `s3:PutObject` | `raw/aps1/*` |

No sensor can read, list or delete anything. Each role must also allow the
same `PutObject` in its own account (the sensor module): cross-account access
needs a yes from both sides. The policy names the spoke **account** plus an
`aws:PrincipalArn` condition on the role, because this stack applies before
the spoke stacks create the roles, and AWS rejects a policy naming a missing
role.

**Settings** (same as the state bucket): versioning, SSE-S3 (`AES256`, no KMS
key), `BucketOwnerEnforced` (the hub owns every object, even ones B and C
wrote), Block Public Access on, HTTPS only, `prevent_destroy`.

**Retention** (a safety net; teardown on Day 10 removes the bucket): objects
are deleted 45 days after upload, older versions after 7 days, unfinished
uploads after 7 days.

**Outputs** `raw_bucket_name` and `raw_bucket_arn`, read by the spoke sensor
stacks with `terraform_remote_state`. The name has a random suffix: it stays in
state, never in git.

**Local plan** (Account A, read-only): put the 3 account IDs in a gitignored
`accounts.secret.auto.tfvars` here, then `terraform init` and `terraform plan`
through `hp-team`.
