# infra/live/hub/parser

`hp-parser` and its queue trigger ([`services/parser`](../../../../services/parser/README.md)).
Owner: Member 1 (@mr-kraken2411). Applied by CI, like every stack under
`infra/live/`.

| Setting | Value |
|---|---|
| Runtime | `python3.13`, `arm64`, 512 MB, 180 s timeout, layer `hp-geo` |
| Trigger | `hp-raw-events`, one message per run (`batch_size = 1`), `ReportBatchItemFailures` |
| Concurrency | At most 2 runs from the queue; 5 reserved |
| Reads | The queue; the raw bucket's `raw/*`; the GeoIP bucket's `geoip/*` |
| Writes | `hp-events` (`BatchWriteItem`, plus `Query`), `hp-sessions` (`UpdateItem` only) |
| Starts | `hp-workflow` |
| Logs | `/aws/lambda/hp-parser`, kept 7 days |

**Concurrency.** The reservation keeps 5 of the account's executions for the
parser, so other functions can't crowd it out and it can't take more than
that. The trigger's maximum of 2 is what limits it in normal running, however
long the queue is.

**Why the table and workflow ARNs are built here.** CI applies stacks in
alphabetical order, and `parser` sorts before `tables` and `workflow`, so their
outputs can't be read. `geo` and `ingestion` sort first and are read with
`terraform_remote_state`. The fixed names are `hp-events`, `hp-sessions` and
`hp-workflow`: renaming one means changing it here too.

## Stop it

If the hub's serverless spend runs away
([ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)),
disable the trigger: Lambda → `hp-parser` → Configuration → Triggers → the SQS
trigger → Disable. The logs wait in S3, and queue messages for 4 days. The next
apply turns it on again, so merge nothing until the cause is fixed.

## After the first apply

The queue's backlog is processed by itself. Check, without polling the queues
(each receive counts toward the 5), that `hp-raw-events` drains and
`hp-raw-events-dlq` stays empty.

**Local plan** (Account A, read-only): put `hub_account_id` in a gitignored
`accounts.secret.auto.tfvars` here, then `terraform init` and `terraform plan`
through `hp-team`.
