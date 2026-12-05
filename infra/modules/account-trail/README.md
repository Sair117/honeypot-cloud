# infra/modules/account-trail

One CloudTrail trail for one account, delivering to the hub's CloudTrail
bucket ([ADR-0006](../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)).
Owner: Member 3 (@Sair117).

**What it records:** management events (read and write) in **every region**,
plus the global services (IAM, STS, console sign-in), with log file
validation on. No data events and no CloudWatch Logs copy: both cost money.

| Input | What |
|---|---|
| `bucket_name` | The hub's bucket, `infra/live/hub/platform` output `cloudtrail_bucket_name` |

**The trail is always `hp-trail`, and its home region is the stack's
provider region.** The hub bucket's policy lets exactly
`arn:aws:cloudtrail:<home region>:<account>:trail/hp-trail` write, and only
under `AWSLogs/<account>/`. To use the module in another account or region,
add that ARN to `local.trails` in `infra/live/hub/platform/cloudtrail.tf`
first, and apply it.

| Account | Stack | Home region |
|---|---|---|
| A (hub) | `infra/live/hub/platform` | us-east-1 |
| B | `infra/live/spoke-b/platform` (next PR, once the bucket exists) | us-east-1 |
| C | `infra/live/spoke-c/platform` (next PR, once the bucket exists) | ap-south-1 |

**Reading the logs:** `hp-team` can read the bucket. They're under
`AWSLogs/<account>/CloudTrail/<region>/<YYYY>/<MM>/<DD>/`. Check them with
`aws cloudtrail validate-logs --trail-arn <arn> --start-time <time>`. For a
quick look, each account's console also keeps 90 days of **Event history**
for free, trail or not.

## Checks

```sh
terraform init -backend=false
terraform validate
terraform test        # mocked AWS provider
```
