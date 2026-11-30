# infra/live/spoke-b/platform

Account B's account-level settings (Member 3, @Sair117). Applied by CI through
`hp-deploy`. It's the first spoke stack, and it runs before
`infra/live/spoke-b/sensors` (alphabetical order).

| What | Why |
|---|---|
| SSM Default Host Management in us-east-1 and eu-west-1 ([module](../../../modules/ssm-default-host/README.md)) | Admins reach the sensors through Session Manager. The sensors have no admin SSH port, and `hp-sensor-<code>` has no SSM management permissions (it only reads its own secrets, ADR-0004) |

CloudTrail, GuardDuty and the budget kill switch join this stack later on
Day 3.

**Getting a shell on a sensor** (account B's owner, in their own account):
EC2 → the instance → **Connect** → **Session Manager**, or
`aws ssm start-session --target <instance id> --region <region>`.

**Planning:** only CI can plan this stack, in the PR check: `hp-plan` and
`hp-deploy` trust CI alone. CI's plan comment is the plan; locally, run
`fmt`, `init -backend=false` and `validate` (docs/conventions.md, Spoke
stacks).
