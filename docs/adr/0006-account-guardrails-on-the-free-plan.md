# 6. Account guardrails on the Free plan: CloudTrail, a budget kill switch, no GuardDuty

- **Status:** Accepted (PRs #37, #38 and #46). Live in all three accounts once
  #46 is applied
- **Date:** 2026-12-05
- **Deciders:** @Sair117, @mr-kraken2411, @ArhamKhalid1

## Context

The plan's Day-3 platform list includes CloudTrail in each account, budgets
with kill switches, and the GuardDuty trial (plan.md, Security controls:
Cost, Detection). Building them, we found:

- **GuardDuty isn't available on the Free plan.** All three accounts are on
  it. In the hub, `aws guardduty list-detectors` fails with
  `SubscriptionRequiredException` (checked 2026-12-05). AWS's list of services
  for Free-plan accounts puts GuardDuty under "not supported" unless the
  account upgrades. The Paid plan is on the never-use list.
- **CloudTrail and Budgets are available on the Free plan.** Each account
  already keeps 90 days of **Event history** for free, with no trail. A trail
  adds a copy that lives outside the account. It is also what any alert
  rule on API calls needs.
- **A budget action stops instances by ID, not by tag** (`RUN_SSM_DOCUMENTS`,
  `STOP_EC2_INSTANCES`, 1–100 instance IDs per region). A sensor gets a new
  ID whenever its image changes (`user_data_replace_on_change` in
  `infra/modules/sensor`).
- **Budgets update up to 3 times a day**, 8–12 hours apart. A budget action
  is a backstop, not a meter.
- **A budget action needs at least one subscriber,** an email address or an
  SNS topic in the same account. Emails are private values (AGENTS.md, rule 1).
- **The alert budgets already exist.** The hub has a console budget for
  $60/month, with credits and refunds excluded, that alerts at 50 %, 100 % and
  150 % ($30/$60/$90). Each spoke owner makes the same in their own account
  (open question Q4). The conventions allow budgets in the console.

## Decision

**1. One trail per account, all delivering to the hub.**
- Each account gets `hp-trail` (`infra/modules/account-trail`): management
  events, read and write, in every region, plus the global services, with
  log file validation.
- No data events, no CloudWatch Logs copy and no KMS key: each of those
  costs money, and a customer-managed key is on the never-use list.
- The hub's bucket `hp-cloudtrail-<suffix>` (`infra/live/hub/platform`):
  - versioned, SSE-S3, ACLs off, Block Public Access, HTTPS only,
    `prevent_destroy`;
  - files deleted after 90 days.
- **Each account's trail may only add files under its own
  `AWSLogs/<account>/`.** The bucket policy names each trail by its ARN
  (`aws:SourceArn`), so a spoke can't write into another account's folder.
  Nothing in a spoke can change or delete files already delivered.
- **Order:** the hub's bucket and trail come first. B's trail (us-east-1)
  and C's (ap-south-1) follow in a second PR (#46), once the bucket exists.
  Their plan reads the bucket's name from the hub stack's output.

**2. No GuardDuty. Alerts read from the trail instead,** built with the
Day-7 alarms:
- a small hub Lambda reads each new trail file from the bucket (all three
  accounts, every region) and emails the team through `hp-ops` for a short
  list of events:
  - any action by the root user;
  - a failed console sign-in, or one without MFA;
  - an IAM user or access key being created;
  - `hp-trail` being stopped, deleted or changed;
  - a budget or budget action being changed or deleted;
  - any write in a region we don't use.
- No suppression rules are needed: the trail holds no network traffic, so
  the sensors' expected SSH brute-force (GuardDuty's
  `UnauthorizedAccess:EC2/SSHBruteForce`) never shows up.

**3. A budget kill switch in every account that runs instances.**
- A dedicated budget, `hp-kill-switch`: actual cost, credits and refunds
  excluded, $40 in B and C and $60 in the hub (plan.md, Cost).
- At 100 %, its action automatically stops that account's instances through
  SSM: the sensors in B and C, the k3s nodes in the hub.
- **It lives in the stack that owns the instances** (`spoke-b/sensors`,
  `spoke-c/sensors` and `hub/k3s`). Terraform then updates
  the instance IDs in the same apply that replaces a sensor.
- Execution role: AWS's managed
  `AWSBudgetsActions_RolePolicyForResourceAdministrationWithSSM`. It may
  start or stop instances only through SSM's `AWS-StopEC2Instance` and
  `AWS-StartEC2Instance` documents (and their RDS equivalents). The role
  trusts only `budgets.amazonaws.com`, for this account's budgets.
- The action's subscriber is an SNS topic, `hp-ops`: in each spoke's
  platform stack, and in the hub's `infra/live/hub/alerts`. The hub's needs a
  stack of its own because stacks apply in alphabetical order, and
  `hub/ingestion` and `hub/k3s`, which report to it, sort before
  `hub/platform`. Each person subscribes their own email in the console, so
  no email is in git, CI or Terraform state.
- The alert budgets ($30/$60/$90) stay as each owner's console budget.

## Consequences

- **Cost:**
  - CloudTrail's first copy of management events is free. Storage and S3
    requests should come to about $1–3 a month for all three accounts,
    mostly requests (one file per active region about every 5 minutes).
  - The first two budgets with actions are free in each account, and we use
    one.
  - The trail watcher's Lambda and S3 reads stay inside the free tier.
- **What we lose without GuardDuty:** findings from VPC flow logs and DNS
  queries, such as a sensor talking to a mining pool or a command-and-control
  server. Partly covered elsewhere:
  - the sensor firewall already limits outbound traffic to 80/443, with rate
    caps (plan.md, Container and host);
  - the kill switch catches the cost of a mining run;
  - the heartbeat alarm catches a sensor that goes quiet.
- **Re-arming is manual.** Once the action has run, Budgets doesn't run it
  again in that month. The owner starts the instances again and chooses
  **Reset** on the action in the console (incident runbook). AWS's docs don't
  say whether a new month re-arms it on its own, so the runbook always
  resets it.
- **The reaction can take up to a day,** because Budgets updates only up to
  3 times a day. A burst that spends $40 within hours gets ahead of it.
- **The hub's serverless spend has alerts but no switch.** Lambdas, Step
  Functions and DynamoDB can't be stopped by a budget action. If they run
  away, the runbook step is to turn off the parser's SQS trigger. The raw
  logs wait in S3 and the queue.
- **Teardown** must empty and delete `hp-cloudtrail-*`, and delete each
  `hp-trail` and `hp-kill-switch` budget (teardown runbook).
