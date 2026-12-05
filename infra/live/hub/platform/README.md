# infra/live/hub/platform

The hub's account-level settings (Member 3, @Sair117). Applied by CI.

| What | Why |
|---|---|
| SSM Default Host Management in us-east-1 ([module](../../../modules/ssm-default-host/README.md)) | The k3s nodes get Session Manager and `kubectl` over an SSM port-forward, with no SSH port and no SSM management permissions on their own roles |
| CloudTrail bucket `hp-cloudtrail-<suffix>` (`cloudtrail.tf`) | Every account's trail (hub, B, C) delivers here, so a spoke can't erase its own record ([ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)) |
| Trail `hp-trail` ([module](../../../modules/account-trail/README.md)) | The hub's own management events, every region |

**The bucket:** versioned, SSE-S3, ACLs off, Block Public Access, HTTPS only,
`prevent_destroy`, files deleted after 90 days. Each account's `hp-trail`
may only add files under `AWSLogs/<its account>/`. B's and C's trails
(`infra/live/spoke-*/platform`) read the name from this stack's output
`cloudtrail_bucket_name`, so this stack must be applied first; it sorts first.

No GuardDuty (the Free plan doesn't offer it) and no budget here: see ADR-0006.

**Local plan** (Account A, read-only): put `hub_account_id`,
`spoke_b_account_id` and `spoke_c_account_id` in a gitignored
`accounts.secret.auto.tfvars` here, then run `terraform init` and
`terraform plan -lock=false` through `hp-team`.
