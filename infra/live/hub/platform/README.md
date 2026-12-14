# infra/live/hub/platform

The hub's account-level settings (Member 3, @Sair117). Applied by CI.

| What | Why |
|---|---|
| SSM Default Host Management in us-east-1 ([module](../../../modules/ssm-default-host/README.md)) | The k3s nodes get Session Manager and `kubectl` over an SSM port-forward, with no SSH port and no SSM management permissions on their own roles |
| CloudTrail bucket `hp-cloudtrail-<suffix>` (`cloudtrail.tf`) | Every account's trail (hub, B, C) delivers here, so a spoke can't erase its own record ([ADR-0006](../../../../docs/adr/0006-account-guardrails-on-the-free-plan.md)) |
| Trail `hp-trail` ([module](../../../modules/account-trail/README.md)) | The hub's own management events, every region |
| Lambda `hp-trail-watcher` (`trail_watcher.tf`, [code](../../../../services/trail-watcher/README.md)) | Reads every new trail file from all three accounts and emails `hp-ops` about risky activity: it stands in for GuardDuty (ADR-0006) |

**The bucket:** versioned, SSE-S3, ACLs off, Block Public Access, HTTPS only,
`prevent_destroy`, files deleted after 90 days. Each account's `hp-trail`
may only add files under `AWSLogs/<its account>/`. B's and C's trails
(`infra/live/spoke-*/platform`) read the name from this stack's output
`cloudtrail_bucket_name`, so this stack must be applied first; it sorts first.

No GuardDuty (the Free plan doesn't offer it) and no budget here: see ADR-0006.

## The trail watcher

S3 invokes `hp-trail-watcher` for each new file under `AWSLogs/` ending
`.json.gz` (the bucket's only notification). It emails the hub's `hp-ops` once
per file that has root activity, a failed or MFA-less console sign-in, a new
IAM user or access key, a change to `hp-trail` or a budget, or a write outside
our three regions. Trail and budget changes by the approved deploy
(`gha-apply`, `hp-deploy`) are skipped. The rules, the email and the reasons:
[`services/trail-watcher`](../../../../services/trail-watcher/README.md).

- **Its role** may read files under `AWSLogs/` and publish to `hp-ops`, and
  nothing else: no list, write or delete.
- **Errors** (a file it can't read, or a failed email): S3 retries twice, then
  `hp-trail-watcher-errors` fires ([`hub/monitoring`](../monitoring/README.md)).
  Its log group `/aws/lambda/hp-trail-watcher` names the file; check that file
  by hand in the bucket (or CloudTrail > Event history).
- **Expected plan:** 7 to add (the function, its role and policy, log group,
  retry settings, S3's permission to invoke it, and the bucket notification).
- **Cost:** about 55,000 runs a month (1,800 files a day), well inside
  Lambda's free tier; the S3 reads, about $0.02.

**Test it** (after the apply, with your email subscribed to `hp-ops`): sign in
to the hub's console with a wrong password once. CloudTrail delivers the
failed `ConsoleLogin` within about 5 minutes (sometimes 15), and an email
"A console sign-in failed" follows within seconds of the file landing.

**Local plan** (Account A, read-only): put `hub_account_id`,
`spoke_b_account_id` and `spoke_c_account_id` in a gitignored
`accounts.secret.auto.tfvars` here, then run `terraform init` and
`terraform plan -lock=false` through `hp-team`.
