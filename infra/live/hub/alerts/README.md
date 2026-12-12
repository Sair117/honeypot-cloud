# infra/live/hub/alerts

Where the hub's alerts go. Account A, us-east-1. Owner: Member 3 (@Sair117).

| What | Why |
|---|---|
| SNS topic `hp-ops` ([module](../../../modules/ops-topic/README.md)) | Platform alerts ([ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)). **The hub owner subscribes their email in the console** (steps in the module's README) |
| Lambda `hp-alerter` ([`services/alerter`](../../../../services/alerter/README.md)), in `alerter.tf` | Emails the team about a high-risk attacker ([data contract](../../../../docs/data-contract.md#7-alerts-workflow--hp-alerter--sns-email), section 7), at most once per IP per 24 hours. `hp-decide` invokes it by name |
| SNS topic `hp-attack-alerts` | Where `hp-alerter` sends those emails. Only `hp-alerter` may publish to it (topic policy). **The hub owner subscribes each member's email in the console** (below) |

**Why two topics:** `hp-ops` is for whoever runs the platform (budgets,
failures). `hp-attack-alerts` is what the honeypot found, for the whole team.
Anyone can take one without the other.

**Subscribing to attack alerts** (once per member; addresses stay out of git
and Terraform). `hp-team` is read-only, so teammates send their address to the
hub owner privately, and the hub owner:

1. Signs in to the hub, region **us-east-1**, and opens **SNS → Topics →
   `hp-attack-alerts` → Create subscription**.
2. Picks protocol **Email**, enters the address, and clicks **Create
   subscription**.

Each member then opens the email from AWS and clicks **Confirm
subscription**. Until they do, no alert reaches them.

**Testing it:** a synthetic `high_risk` session (see
[`scripts/README.md`](../../../../scripts/README.md)) emails once. Running it
again within 24 hours, with a new `--seed`, sends nothing: the logs say
`already alerted`.

**Who reports to `hp-ops` today:**

| Stack | What | When |
|---|---|---|
| `hub/k3s` | The budget kill switch (`hp-kill-switch`, $60) | At 80 %, and when it stops the k3s nodes |
| `hub/ingestion` | Alarm `hp-raw-events-dlq-depth` | When a raw log lands in the dead-letter queue, and again when the queue is empty |
| `hub/monitoring` | Alarms `hp-<function>-errors` (9, `hp-alerter` included), `hp-workflow-failed`, `hp-raw-events-stuck` ([README](../monitoring/README.md)) | When a Lambda fails, a workflow run fails, or the parser stops taking messages; again when each clears |

**Why a stack of its own:** stacks apply in alphabetical order
([conventions](../../../../docs/conventions.md#terraform), "Order"), and if one
fails, the rest are skipped. `alerts` sorts before every other hub stack, so
the topic exists before anything points at it, even in the first apply. In
`hub/platform` it would have come after `hub/ingestion` and `hub/k3s`.

Those stacks build the ARN from the name
(`arn:aws:sns:us-east-1:<hub>:hp-ops`) instead of reading this stack's state,
so their plans work before the topic exists. **Don't rename the topic.** The
same goes the other way: `hp-alerter` builds the `hp-attackers` table's ARN
from its name, since `hub/tables` applies later, and `hub/workflow` invokes
`hp-alerter` by name. **Don't rename those either.**

**Expected plan, first time:** 2 to add (the topic and its policy). Adding
`hp-alerter` to a stack that has them: 7 to add (the topic `hp-attack-alerts`
and its policy, the function, its role, role policy and log group, and its
retry settings).

**Cost:** nothing in practice. Email from SNS is free for the first 1,000 a
month, and `hp-alerter` runs once per alert.

**Teardown:** Terraform deletes the topics, their subscriptions and
`hp-alerter`. Delete this stack after the stacks that report to it.
