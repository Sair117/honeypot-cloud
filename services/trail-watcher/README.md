# services/trail-watcher: `hp-trail-watcher`

Emails the team about risky activity in any of our three AWS accounts
(Member 3). It stands in for GuardDuty, which the Free plan doesn't offer
([ADR-0006](../../docs/adr/0006-account-guardrails-on-the-free-plan.md),
decision 2). Deployed by
[`infra/live/hub/platform`](../../infra/live/hub/platform/README.md#the-trail-watcher),
next to the CloudTrail bucket it reads.

Every account's `hp-trail` (hub, B, C) delivers a log file to the hub's
`hp-cloudtrail-<suffix>` bucket about every 5 minutes for each region with
activity: about 1,800 files a day. S3 invokes this function for each one. It
reads the file and sends **one email per file** to the hub's `hp-ops` if any
record matches:

| Rule | Matches |
|---|---|
| Root | Any action by the root user, a sign-in included |
| Console sign-in | `ConsoleLogin` that failed, or an IAM user's or root's that succeeded without MFA |
| IAM | `CreateUser` or `CreateAccessKey`, even if refused |
| The trail | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` or `PutInsightSelectors` on `hp-trail` (a request that names no trail counts too) |
| Budgets | A budget, budget action (the kill switch) or budget notification updated, deleted or executed |
| Region | Any write (`readOnly: false`) outside us-east-1, eu-west-1 and ap-south-1, the regions our stacks use. Sign-ins don't count |

**Skipped:**
- **AWS services acting on their own** (`userIdentity.type` `AWSService`, or
  an `AwsServiceEvent` record). AWS Resource Explorer reads every region all
  day, for example.
- **Trail and budget changes by the approved deploy:** a role session of
  `gha-apply` (hub) or `hp-deploy` (B, C). They were reviewed in a PR and
  approved, and every deploy that replaces a sensor updates its kill switch.
  Only those two rules skip them: the deploy never creates IAM users or
  writes in other regions, so those still email. An IAM user *named*
  `hp-deploy` isn't skipped.

Digest files (`CloudTrail-Digest/`) are skipped. A file over 20 MB compressed
or 100 MB of JSON raises `FileTooBig`, so the error alarm fires and someone
looks.

## The email

Subject `[honeypot] Account activity to check`, fixed. The body lists up to 20
records (then "... and N more"), each with why, when, which account and
region, the event, who and from where:

```
CloudTrail recorded 1 event(s) to check (ADR-0006).

1. A console sign-in failed
   When:    2026-12-13 15:44:10 UTC
   Where:   the hub (A), us-east-1
   Event:   signin.amazonaws.com ConsoleLogin
   Who:     HIDDEN_DUE_TO_SECURITY_REASONS
   From:    203[.]0[.]113[.]9

File: AWSLogs/<account>/CloudTrail/us-east-1/2026/12/13/<name>.json.gz
...
```

Someone with stolen keys picks parts of a record (a user or session name),
and anyone on the internet can attempt a console sign-in. So every field is
one line, without control, zero-width or bidi characters, cut at 120
characters; an IP's dots become `[.]` so mail clients don't link it. Account
IDs come from Terraform (CI's secrets) as names, never from git.

Its logs hold the file's key and counts, never the records.

## Why these choices

- **Reads the files, not EventBridge.** CloudTrail events reach EventBridge
  only in their own account and region: B's and C's would need rules and
  cross-account forwarding in every region. The files are already in the hub,
  all accounts and regions in one place.
- **One email per file,** not per record: a root session makes dozens of calls,
  and they arrive together.
- **No suppression of the sensors' SSH attacks** is needed (GuardDuty's
  noisiest finding): the trail holds no network traffic.

## Tests

`tests/test_handler.py`: each rule and what it skips, the email's format and
cap, hostile record text, and the handler against moto's S3 with a fake SNS
(one email per file, none when nothing matches, digest files, other buckets,
too-big and malformed files, a failed publish). Run with the repo's Python
checks (`.github/scripts/python-checks.sh`).

Before the PR, the rules ran read-only over real trail files. 88 of account
B's files (317 records) matched nothing. The hub's event history since
2026-11-29 matched once: a root sign-in, which should email. The deploy's
kill-switch updates (`UpdateBudgetAction` by `hp-deploy`, in B and C on
2026-12-13) are skipped.
