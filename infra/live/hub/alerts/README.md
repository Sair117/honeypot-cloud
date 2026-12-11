# infra/live/hub/alerts

Where the hub's alerts go. Account A, us-east-1. Owner: Member 3 (@Sair117).

| What | Why |
|---|---|
| SNS topic `hp-ops` ([module](../../../modules/ops-topic/README.md)) | Platform alerts ([ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)). **The hub owner subscribes their email in the console** (steps in the module's README) |

Day 7 adds the attack alerts here (`hp-alerter`).

**Who reports to `hp-ops` today:**

| Stack | What | When |
|---|---|---|
| `hub/k3s` | The budget kill switch (`hp-kill-switch`, $60) | At 80 %, and when it stops the k3s nodes |
| `hub/ingestion` | Alarm `hp-raw-events-dlq-depth` | When a raw log lands in the dead-letter queue, and again when the queue is empty |
| `hub/monitoring` | Alarms `hp-<function>-errors` (7), `hp-workflow-failed`, `hp-raw-events-stuck` ([README](../monitoring/README.md)) | When a Lambda fails, a workflow run fails, or the parser stops taking messages; again when each clears |

**Why a stack of its own:** stacks apply in alphabetical order
([conventions](../../../../docs/conventions.md#terraform), "Order"), and if one
fails, the rest are skipped. `alerts` sorts before every other hub stack, so
the topic exists before anything points at it, even in the first apply. In
`hub/platform` it would have come after `hub/ingestion` and `hub/k3s`.

Those stacks build the ARN from the name
(`arn:aws:sns:us-east-1:<hub>:hp-ops`) instead of reading this stack's state,
so their plans work before the topic exists. **Don't rename the topic.**

**Expected plan, first time:** 2 to add (the topic and its policy).

**Teardown:** Terraform deletes the topic and its subscriptions. Delete it
after the stacks that report to it.
