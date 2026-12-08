# infra/modules/kill-switch

The budget kill switch for one account
([ADR-0006](../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)).
Owner: Member 3 (@Sair117).

**What it does:** a budget, `hp-kill-switch`, counts this month's cost
**without credits** (what we'd pay if the credits ran out, the same as the
owners' console budgets). When the actual cost passes `limit_usd`, AWS Budgets
**stops** the listed instances through SSM, with no approval step. It doesn't
terminate them: disks, Elastic IPs and data stay.

| Input | What |
|---|---|
| `limit_usd` | The monthly limit: 40 in B and C, 60 in the hub (plan.md, Cost) |
| `instances` | Region => instance IDs to stop (1 to 100 per region) |
| `notify_topic_arn` | The account's `hp-ops` topic ([ops-topic](../ops-topic/README.md)) |

**Creates:** the budget (alerting `hp-ops` at 80 %), one stop action per
region, and the role `hp-kill-switch` that Budgets uses. The role has AWS's
managed `AWSBudgetsActions_RolePolicyForResourceAdministrationWithSSM`: it can
start or stop instances only through SSM's own Start/Stop documents.

**Call it from the stack that creates the instances,** not a platform
stack. An action names instance IDs, and a sensor gets a new ID whenever its
image changes, so the same apply has to update the action.

| Account | Stack | Limit | Stops |
|---|---|---|---|
| B | `infra/live/spoke-b/sensors` | $40 | `use1` (us-east-1), `euw1` (eu-west-1) |
| C | `infra/live/spoke-c/sensors` | $40 | `aps1` (ap-south-1) |
| A (hub) | `infra/live/hub/k3s` | $60 | `hp-k3s-server`, `hp-k3s-agent` (us-east-1) |

## Limits to know

- **It can take up to a day.** Budgets updates the cost up to 3 times a day,
  8 to 12 hours apart. It's a backstop for a month that's going wrong, not a
  meter.
- **Only instances.** Lambdas, Step Functions and DynamoDB keep running and
  costing; the owners' console budgets alert on those.
- **Each account's first two budgets with actions are free;** this is one.

## When it fires

`hp-ops` gets an email when cost passes 80 % and again when the action runs.
Then:

1. Find what's spending: **Billing → Cost Explorer**, this month, grouped by
   service (and by the `Stack` tag, if it's activated as a cost allocation tag
   in that account).
2. Fix the cause first (a PR, or the incident runbook if it's an attack).
3. Start the instances again (**EC2 → Instances → Start instance**). The
   sensors' containers come back by themselves: they're systemd services.
4. Re-arm it: **Billing → Budgets → `hp-kill-switch` → Actions**, select the
   action, **Reset**. AWS's docs don't say whether a new month re-arms it on
   its own, so always reset.

If the month's cost is still over the limit, a reset action fires again at
the next update. Raise `limit_usd` in a PR first if the spend is expected.

## Checks

```sh
terraform init -backend=false
terraform validate
terraform test        # mocked AWS provider
```
