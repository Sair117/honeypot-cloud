# infra/live/spoke-b/platform

Account B's account-level settings (Member 3, @Sair117). Applied by CI through
`hp-deploy`. It's the first spoke stack, and it runs before
`infra/live/spoke-b/sensors` (alphabetical order).

| What | Why |
|---|---|
| SSM Default Host Management in us-east-1 and eu-west-1 ([module](../../../modules/ssm-default-host/README.md)) | Admins reach the sensors through Session Manager. The sensors have no admin SSH port, and `hp-sensor-<code>` has no SSM management permissions (it only reads its own secrets, ADR-0004) |
| SNS topic `hp-ops` in us-east-1 ([module](../../../modules/ops-topic/README.md)) | Where the budget kill switch and the `use1` sensor's alarms report. **Account B's owner subscribes their email in the console** (steps in the module's README) |
| SNS topic `hp-ops` in eu-west-1 (same module) | Where the `euw1` sensor's alarms report: an alarm can only notify a topic in its own region. **Subscribe to this one too**, with the console switched to eu-west-1 |
| CloudTrail trail `hp-trail`, home region us-east-1 ([module](../../../modules/account-trail/README.md), `trail.tf`) | Management events from every region of this account, delivered to the hub's bucket (`hub/platform`), where nobody in this account can change or delete them (ADR-0006) |

The budget kill switch itself is in `infra/live/spoke-b/sensors`, next to the
sensors it stops. No GuardDuty, since the Free plan doesn't offer it
([ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)).

**Getting a shell on a sensor** (account B's owner, in their own account):
EC2 → the instance → **Connect** → **Session Manager**, or
`aws ssm start-session --target <instance id> --region <region>`.

**Planning:** only CI can plan this stack, in the PR check: `hp-plan` and
`hp-deploy` trust CI alone. CI's plan comment is the plan; locally, run
`fmt`, `init -backend=false` and `validate` (docs/conventions.md, Spoke
stacks).
