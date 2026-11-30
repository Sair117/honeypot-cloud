# infra/live/hub/platform

The hub's account-level settings (Member 3, @Sair117). Applied by CI.

| What | Why |
|---|---|
| SSM Default Host Management in us-east-1 ([module](../../../modules/ssm-default-host/README.md)) | The k3s nodes (Day 4) get Session Manager and `kubectl` over an SSM port-forward, with no SSH port and no SSM management permissions on their own roles |

CloudTrail, GuardDuty and the budget kill switch join this stack later on
Day 3.

**Local plan** (Account A, read-only): put `hub_account_id` in a gitignored
`accounts.secret.auto.tfvars` here, then run `terraform init` and
`terraform plan -lock=false` through `hp-team`.
