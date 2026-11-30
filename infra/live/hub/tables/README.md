# infra/live/hub/tables

The hub's five DynamoDB tables, exactly as
[the data contract, section 5](../../../../docs/data-contract.md#5-dynamodb-tables-created-by-member-2-on-demand-capacity)
describes them. Owned by Member 2 (@ArhamKhalid1). Applied by CI, like every
stack under `infra/live/`.

| Table | Key (PK / SK) | Indexes | Expiry (TTL) | Written by | Read by |
|---|---|---|---|---|---|
| `hp-events` | `session_id` / `event_key` | none | `expires_at` (30 days) | Parser (M1) | Workflow (M2), API (M3) |
| `hp-sessions` | `session_id` | `by-day`, `by-ip`, `open` (sparse) | none | Parser (M1), workflow (M2) | Workflow, sweeper, API |
| `hp-attackers` | `ip` | `by-score`, `blocked` (sparse) | none | Scorer and decide (M2), `hp-alerter` (M3) | API, `hp-alerter` |
| `hp-reputation` | `ip` | none | `expires_at` (7 days) | Reputation Lambda (M2) | Reputation Lambda |
| `hp-unmatched` | `pattern_hash` / `item` | `by-count` (sparse) | none | ATT&CK rules step (M2) | API (M3) |

## Rules for code that uses these tables

- **Never `Scan`.** Use `GetItem` or `Query` on a key or index. Need a new
  access pattern? Add an index here and to the data contract, in a PR.
- **Sparse indexes** only contain items that have the index's key attribute:
  - `open`: the parser sets `open_shard = "open"` while a session is open, and
    **removes** the attribute when it closes or is swept.
  - `blocked`: `block_status = "active"` while an IP is blocked; remove it when
    the block ends.
  - `by-count`: only summary items get `kind = "pattern"`; the `ip#<ip>`
    markers don't.
- **Indexes don't hold every attribute.** `by-ip`, `open`, `blocked` and
  `by-count` copy only the attributes listed in `tables.tf`. Read anything else
  with a `GetItem` on the table.
- **`count` is a reserved word** in DynamoDB expressions. Name it through
  `ExpressionAttributeNames` (`#count`).
- **TTL deletes are lazy:** DynamoDB removes expired items within a few days,
  not at the exact second. Code that cares (the reputation cache) must also
  check `expires_at` itself.
- **IAM:** a Lambda that queries an index needs both the table ARN and
  `<table ARN>/index/*`. The stack outputs `table_names` and `table_arns`.

## Choices worth knowing

- **On-demand capacity:** nothing to pay while idle, and no throttling limits
  to tune.
- **No point-in-time recovery, no deletion protection:** everything here can be
  rebuilt by replaying the versioned raw logs from S3, and the Day-10 teardown
  must be able to delete it all.
- **Default AWS-owned encryption:** customer-managed KMS keys are on the
  never-use list.
