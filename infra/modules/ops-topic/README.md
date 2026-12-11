# infra/modules/ops-topic

The SNS topic `hp-ops` for one account: where platform alerts go, starting
with the budget kill switch
([ADR-0006](../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)).
Owner: Member 3 (@Sair117).

**Input:** `region` (optional): where to make the topic. Default: the
provider's region. A CloudWatch alarm can only notify a topic in its own
region, so every region with alarms gets its own `hp-ops`.

| Account | Stack | Region |
|---|---|---|
| A (hub) | `infra/live/hub/alerts` | us-east-1 |
| B | `infra/live/spoke-b/platform` | us-east-1 |
| B | `infra/live/spoke-b/platform` | eu-west-1 (for the `euw1` sensor's alarms) |
| C | `infra/live/spoke-c/platform` | ap-south-1 |

**Who may publish:** AWS Budgets, for this account's budgets only, and
CloudWatch, for this account's alarms in the topic's region. People and
roles in the account publish through their IAM permissions. The topic
isn't encrypted: Budgets can't publish to
one encrypted with the AWS-managed key, and customer-managed keys are on the
never-use list. Messages hold costs and resource names only.

**Other stacks build the ARN** (`arn:aws:sns:<region>:<account>:hp-ops`)
instead of reading this stack's state, so their plan works before the topic
exists. The stack that makes it sorts before the stacks that use it, so
it's applied first.

## Getting the alerts (each person, once)

Subscriptions aren't in Terraform, so no email address is in git, CI or
state. In the account that has the topic:

1. Console → **SNS** → the region above → **Topics** → `hp-ops` →
   **Create subscription**.
2. Protocol **Email**, endpoint your own address → **Create subscription**.
3. Open the email from AWS and choose **Confirm subscription**. Until you
   do, nothing is delivered.

Whoever owns the account should subscribe, **once per topic**: account B has
two. Member 3 can be added too.

## Checks

```sh
terraform init -backend=false
terraform validate
terraform test        # mocked AWS provider
```
