# infra/live/hub/ingestion

Where the sensors' logs land in the hub (us-east-1), and the queue that tells
the parser about them. Owner: Member 1 (@mr-kraken2411). Applied by CI, like
every stack under `infra/live/`.

| Resource | What it does |
|---|---|
| `hp-raw-logs-<suffix>` bucket | Fluent Bit on each sensor uploads raw Cowrie lines to `raw/<sensor>/<YYYY-MM-DD>/<HHMMSS>-<uuid>.jsonl.gz` ([data contract](../../../../docs/data-contract.md) section 3) |
| Bucket notification | Each new object under `raw/` ending `.jsonl.gz` sends one message to the queue. Every object event also goes to the hub's EventBridge bus, for the sensor heartbeat alarms |
| `hp-raw-events` SQS queue | Holds those messages for the parser ([`hub/parser`](../parser/README.md)) |
| `hp-raw-events-dlq` SQS queue | Messages the parser failed on 5 times |
| `hp-raw-events-dlq-depth` alarm | Fires when the dead-letter queue holds anything, and tells the hub's `hp-ops` topic (see below) |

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

## The queue

**Only raw objects notify.** The filter is prefix `raw/` and suffix
`.jsonl.gz`. `hp-decide` writes `enriched/<day>/<session_id>.json` into the
same bucket, and those must never start the parser: the pipeline would feed
itself. Don't widen the filter.

A bucket has **one** notification configuration, and
`aws_s3_bucket_notification.raw` owns it: add any new notification there.

**EventBridge too.** The same resource sends every object event in the
bucket to the hub's default EventBridge bus (`eventbridge = true`). Only the
sensor heartbeat alarms read them: one rule per sensor in
[`hub/monitoring`](../monitoring/README.md#the-heartbeat-alarms) matches
`raw/<sensor>/heartbeat`. Nothing on EventBridge starts the parser, so the
filter above still decides what it parses. Cost: about $1 per million
events, and the bucket makes about 300,000 a month (mostly heartbeats and
their expiry), so about $0.30.

| Setting | `hp-raw-events` | `hp-raw-events-dlq` |
|---|---|---|
| Encryption | SSE-SQS (no KMS key) | SSE-SQS |
| Retention | 4 days | 14 days (a moved message keeps its original send time) |
| Visibility timeout | 1080 s | default |
| Redrive | to the DLQ after 5 receives | only `hp-raw-events` may use it |
| Who may send | S3, for this bucket in the hub account; HTTPS only | moved by SQS; HTTPS only |

- **Visibility timeout:** AWS advises at least 6 times the function's timeout
  (plus any batching window). 1080 s allows a parser timeout of up to 180 s.
  Raise it first if the parser needs more. A message that fails waits this long
  before its next try, so it takes about 90 minutes (5 tries) to reach the
  dead-letter queue.
- **Who else can send:** a principal in the hub whose own IAM policy allows
  `sqs:SendMessage` (the deploy role; a replay run by an admin,
  [`scripts/`](../../../../scripts/README.md)).
- **Don't poll these queues by hand** (console "Poll for messages", or
  `receive-message`): each receive counts toward the 5, so looking can move a
  message to the dead-letter queue.
- **If the parser is off** (disabled, or not applied yet), messages wait 4 days
  and expire. The objects stay in the bucket; replay them by key.

**The alarm emails `hp-ops`** (the hub's topic, in
[`hub/alerts`](../alerts/README.md)) when it fires and again when the queue is
empty. Only people subscribed to that topic get it. The ARN is built from the
name, and `hub/alerts` sorts first, so it's applied first.

**Outputs:** `raw_bucket_name` and `raw_bucket_arn`, read by the spoke sensor
stacks and `hub/workflow`; `queue_name`, `queue_arn`, `queue_url`,
`dlq_name`, `dlq_arn` and `dlq_url`, for the parser. The bucket name has a
random suffix: it stays in state, never in git.

**The parser's role** has `sqs:ReceiveMessage`, `sqs:DeleteMessage` and
`sqs:GetQueueAttributes` on `queue_arn`, and `s3:GetObject` on
`<raw_bucket_arn>/raw/*`.

**Local plan** (Account A, read-only): put the 3 account IDs in a gitignored
`accounts.secret.auto.tfvars` here, then `terraform init` and `terraform plan`
through `hp-team`.
