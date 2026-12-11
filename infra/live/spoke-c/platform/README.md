# infra/live/spoke-c/platform

Account C's account-level settings (Member 3, @Sair117). Applied by CI through
`hp-deploy`. It's the first stack in C, and it runs before
`infra/live/spoke-c/sensors` (alphabetical order).

| What | Why |
|---|---|
| SSM Default Host Management in ap-south-1 ([module](../../../modules/ssm-default-host/README.md)) | Admins reach the sensor `aps1` through Session Manager. It has no admin SSH port, and `hp-sensor-aps1` has no SSM management permissions (it only reads its own secrets, ADR-0004) |
| SNS topic `hp-ops` in ap-south-1 ([module](../../../modules/ops-topic/README.md)) | Where the budget kill switch and the `aps1` sensor's alarms report. **Account C's owner subscribes their email in the console** (steps in the module's README) |
| CloudTrail trail `hp-trail`, home region ap-south-1 ([module](../../../modules/account-trail/README.md), `trail.tf`) | Management events from every region of this account, delivered to the hub's bucket (`hub/platform`), where nobody in this account can change or delete them (ADR-0006) |

The budget kill switch itself is in `infra/live/spoke-c/sensors`, next to the
sensor it stops. No GuardDuty, since the Free plan doesn't offer it
([ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)).

**Getting a shell on a sensor** (account C's owner, in their own account):
EC2 → the instance → **Connect** → **Session Manager**, or
`aws ssm start-session --target <instance id> --region ap-south-1`.

**Planning:** only CI can plan this stack, in the PR check: `hp-plan` and
`hp-deploy` trust CI alone. CI's plan comment is the plan; locally, run
`fmt`, `init -backend=false` and `validate` (docs/conventions.md, Spoke
stacks).
