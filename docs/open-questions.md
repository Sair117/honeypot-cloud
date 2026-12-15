# Open questions

Things we still need to decide or find out. **Anyone (or their AI agent) can
answer one:** open a PR that fills in the *Answer*, sets *Status* to
`answered`, and tags the people listed under *Owner*.

> **Private values never go in this file.** Account IDs, API keys, emails,
> phone numbers and IP addresses are sent to @Sair117 directly. Here, just
> write "sent privately on <date>".

Status values: `open` · `answered` (waiting for the owners to agree) ·
`decided` (agreed; the plan or an ADR is updated) · `dropped`.

---

## Q1. Which spoke account is whose?

- **Status:** decided
- **Owner:** @ArhamKhalid1, @mr-kraken2411
- **Context:** account B hosts **2 sensors** (us-east-1, eu-west-1); account C
  hosts **1 sensor** (ap-south-1). B's owner pays about $5 more from their credits.
  Member 1 (sensors) deploys into both through CI, so ownership only decides
  whose credits pay for what.
- **Answer:** account B (2 sensors: us-east-1, eu-west-1) is @mr-kraken2411's;
  account C (1 sensor: ap-south-1) is @ArhamKhalid1's. Agreed on 2026-11-29.

## Q2. Member 1's account ID

- **Status:** decided
- **Owner:** @mr-kraken2411
- **Context:** needed so the `hp-team` role trusts that account (a one-line
  change in `bootstrap/hub`). **Send it privately, don't write it here.**
- **Answer:** sent privately on 2026-11-29. It's added to `hp-team`'s trust
  in the next `bootstrap/hub` apply (PR #2).

## Q3. Does `hp-team` work from the CLI, not just the console?

- **Status:** answered
- **Owner:** @ArhamKhalid1 (first), then @mr-kraken2411
- **Context:** the role requires MFA (`aws:MultiFactorAuthPresent`). Console
  "Switch role" with MFA should work. We haven't verified that credentials from
  `aws login` carry the MFA flag. Test both and report the exact error, if any.
  Steps are in [`bootstrap/hub/README.md`](../bootstrap/hub/README.md#teammates-getting-into-the-hub).
- **Answer:** console: Member 1's first try failed with "Invalid information
  in one or more fields", still failing after turning MFA on. Identity Center
  (SSO) sign-ins are now accepted too (PR #3). **Still needed:** which identity
  each of you uses (`aws sts get-caller-identity` → the `Arn`, with the
  account ID removed). CLI: not tested yet.

  **Member 1, 2026-11-29:** console "Switch role" into `hp-team` works when
  signed in as an **IAM user with MFA**. The earlier failure was fixed by
  signing in as that IAM user with MFA on. CLI works too:
  `aws sts get-caller-identity --profile hp-hub` shows
  `assumed-role/hp-team/...`.

  **Still missing:** Member 2's results. Console: Member 2 still to report.
  CLI: Member 2 still to test.

## Q4. Teammate account setup done?

- **Status:** open
- **Owner:** @ArhamKhalid1, @mr-kraken2411
- **Context:** each spoke account needs:
  - an IAM admin user with MFA, and no root use;
  - budgets with **credits excluded**;
  - Terraform ≥ 1.15;
  - AWS CLI ≥ 2.32 with `aws login`;
  - GitHub invite accepted.
- **Answer:** GitHub invites: both accepted (2026-11-29). The rest still needs
  confirming from each of you.

## Q5. Data contract

- **Status:** open. A draft is in [`docs/data-contract.md`](data-contract.md);
  its section 10 lists what to decide in the meeting
- **Owner:** everyone
- **Context:** agree on `docs/data-contract.md`:
  - the event, session, attacker, blocklist and unmatched-command records;
  - API JSON;
  - the alert format;
  - S3 raw prefix. **Proposed:** `raw/<region-code>/<YYYY-MM-DD>/`, using the
    codes in [conventions](conventions.md#names-and-tags) (`use1`, `euw1`,
    `aps1`). The `sensor` field in every event must match it.
  - Is the session vs attacker score split final as in the
    [plan](plan.md#scoring)?
- **Answer:**

## Q6. API keys for enrichment

- **Status:** decided
- **Owner:** @ArhamKhalid1 (Member 2)
- **Context:** create MaxMind (GeoLite2) and AbuseIPDB accounts. Keys go
  into Parameter Store `SecureString` in the hub (`/hp/geoip/...`,
  `/hp/reputation/...`) once Day 3 sets it up. **Never commit them.**
- **Answer:** MaxMind account and GeoLite2 license key created by
  @ArhamKhalid1 on 2026-12-04, held privately. The geo stack reads them from
  `/hp/geoip/account-id` and `/hp/geoip/license-key` (see
  `infra/live/hub/geo/README.md`, "Setup"). **How they get there** is
  [ADR-0005](adr/0005-hub-secrets-same-route.md): a `prod` environment
  secret, copied to Parameter Store by the approved deploy. MaxMind is done:
  stored 2026-12-04, and `hp-geoip-update`'s first run downloaded both
  editions. **AbuseIPDB** takes the same route: the `prod` secret
  `ABUSEIPDB_API_KEY` → `/hp/reputation/abuseipdb-key`, read by
  `hp-reputation` and `hp-reputation-blacklist` (see
  `services/reputation/README.md`, "Setup"). Key received 2026-12-05.

## Q7. Instructor and university clearance

- **Status:** decided
- **Owner:** everyone
- **Context:**
  - Clear go-live of a live honeypot with the instructor and university
    before the sensors go live (Day 3).
  - Confirm the course doesn't require AWS-native CI (we use GitHub Actions).
  - Confirm the **submission date**.
- **Answer:**
  - **Go-live:** cleared by the instructor on 2026-11-30 (reported by
    @mr-kraken2411). The sensors may go live.
  - **Submission:** 17–18 December 2026.
  - **CI:** not required to be AWS-native; we use GitHub Actions with OIDC
    ([plan.md](plan.md#key-decisions-and-why)).

## Q8. Submitted copy of the proposal

- **Status:** open
- **Owner:** everyone
- **Context:** fill in the names, instructor, group number and date on the
  submitted copy. The copy itself stays out of git.
- **Answer:**

## Q9. Where does the hub's dead-letter alarm send?

- **Status:** decided
- **Owner:** @Sair117
- **Context:** `hp-raw-events-dlq-depth` (`infra/live/hub/ingestion`) has no
  action: the hub has no `hp-ops` SNS topic yet (ADR-0006). Which stack creates
  the hub's topic? The alarm then gets its `alarm_actions`. Do the parser's
  Lambda error alarms go to the same topic?
- **Answer:** to the hub's `hp-ops`, made by a new stack,
  `infra/live/hub/alerts` (#46). The first answer (on #44) said
  `hub/platform`, but stacks apply in alphabetical order, and
  `hub/ingestion` and `hub/k3s`, which report to the topic, sort before
  `platform`. `alerts` sorts before every hub stack. The alarm emails when it
  fires and when it clears. Yes, the parser's error alarms go to the same
  topic, with the ARN built from the name like the others
  (`arn:aws:sns:us-east-1:<hub>:hp-ops`). ADR-0006 and plan.md are updated.

## Q10. How do we run replay and synthetic data against AWS?

- **Status:** decided
- **Owner:** @Sair117, @mr-kraken2411
- **Context:** only the sensor roles may write to the raw bucket, and
  `hp-team` is read-only, so `scripts/replay.py --upload` and `--send` fail for
  teammates. Done-means 2 needs the replay to run. Options:
  1. @Sair117 runs them with hub admin credentials. No change.
  2. A narrow `hp-team` policy in `bootstrap/hub`: `sqs:SendMessage` on
     `hp-raw-events`, and `s3:PutObject` only on `SYN`-marked raw keys.
     `hp-team` then isn't read-only any more, for every teammate.
  3. A manual, approval-gated workflow that runs them as `gha-apply`.
     No IAM change, but a new workflow, an admin role, and public logs.

  Member 1 proposes 1 until repeated end-to-end runs make it a burden.
- **Answer:** option 1, for now. `--upload` and `--send` are run with hub
  admin credentials, once the team has agreed a run. Checked: the raw bucket
  policy has no deny that would block that, and the bucket is versioned.
  Revisit (options 2 and 3) if it becomes a burden.

## Q11. Can an unverified session still lead to a blocklist entry?

- **Status:** open
- **Owner:** @ArhamKhalid1
- **Context:** `scoring.summarize_history` counts every session of the IP from
  the last 7 days, verified or not, and `hp-decide` blocks when the *current*
  session is verified. So an unverified 60-point session can raise the score
  that a later verified session is blocked on. The plan says blocklist entries
  come only from verified sessions. Intended?
- **Answer:**

## Q12. Is the hub's Lambda concurrency limit 1,000?

- **Status:** decided
- **Owner:** @Sair117
- **Context:** `aws lambda get-account-settings` in the hub (us-east-1) read
  1,000 on 2026-12-07. The repo says 10: a comment in
  `infra/live/hub/ingestion/queue.tf`, the `CKV_AWS_115` skip reasons in
  `hub/geo` and `hub/workflow`, and the Day 4 status row. Member 1 plans 5
  reserved executions for `hp-parser`, with at most 2 concurrent runs from the
  queue ([plan](plan.md#security-controls-owner-due-day)).
- **Answer:** yes, 1,000: AWS raised it from 10 on request. `hp-parser`
  reserves its 5 (#45). The Day 4 row and the `CKV_AWS_115` skip reasons no
  longer mention 10 (#46). Reserving for the workflow's Lambdas is possible
  now, if @ArhamKhalid1 wants it.

## Q13. Which stack does the parser live in?

- **Status:** decided
- **Owner:** @Sair117, @mr-kraken2411
- **Context:** Member 1 proposes `infra/live/hub/parser`. It applies before
  `tables` and `workflow`, so it can't read their outputs: it would use the
  fixed names (`hp-events`, `hp-sessions`, `hp-workflow`) and build the ARNs.
  [Conventions](conventions.md#terraform) lists a `hub/pipeline/` state key
  with no stack behind it. Replace that row with `hub/parser`?
- **Answer:** `infra/live/hub/parser`, with the ARNs built from the fixed
  names (`hub/k3s` does the same for the tables). #45 replaced the
  `hub/pipeline` row and was merged and applied on 2026-12-08.

## Q14. When do we replay the backlog and run the first synthetic test?

- **Status:** answered
- **Owner:** @Sair117, @mr-kraken2411
- **Context:** both need hub admin credentials (Q10), after the parser is
  deployed. Objects with no message left (uploaded before #39, or expired
  after 4 days) need `replay.py --send`; Member 1 prepares the key list. For
  the end-to-end test,
  should `--upload` include the `high_risk` and `unverified` cases? They add a
  blocklist entry and ask for an alert ([scripts](../scripts/README.md)).
- **Answer:** after the parser's timeout fix (Member 1, raised on #45), with
  hub admin credentials (Q10): `replay.py --send` for Member 1's key list
  (everything uploaded before #39 went live, plus anything whose message
  expired), leaving out the Day-3 proof-test windows, whose sessions came
  from the team's own laptops. The synthetic run includes `high_risk` and
  `unverified`: they test the blocklist and the rule that an unverified
  session never blocks.

  **2026-12-10:** the timeout fix is made (parser 180 s and 512 MB, queue
  visibility 1080 s). The replay can follow once it's applied.

  **2026-12-10, list ready:** 963 keys (`use1` 341, `euw1` 299, `aps1` 323),
  up to 10 minutes after the queue notification went live (2026-12-06
  19:51:29 UTC), without 68 keys in the proof-test windows
  ([how it was made](../scripts/README.md#replaying-the-backlog-q14)).
  Waiting for @Sair117's run (Q20).

  **2026-12-11:** the same PR also sets the trigger to one message per run
  (`batch_size = 1`). Redrive the dead-letter queue, then replay, only after
  it's applied.

## Q15. Will CI lint and test `scripts/`?

- **Status:** answered
- **Owner:** @Sair117
- **Context:** raised in the review of #39. `.github/scripts/python-checks.sh`
  doesn't look at `scripts/`.
- **Answer:** yes: ruff and both scripts' `--self-test` in the `python`
  check. @Sair117's next CI PR.

## Q16. Who stores the team allowlist?

- **Status:** decided
- **Owner:** @Sair117
- **Context:** `hp-decide` reads `/hp/allowlist/team-ips`; if it isn't stored,
  nobody is exempt. It has to be there before the first real block. The values
  stay private.
- **Answer:** @Sair117, but only when it's needed. A team IP reaches the
  blocklist only if one of us connects to a sensor's port 22 from a laptop,
  and home IPs change, so a stored list would go stale. Before any such
  test, the tester sends their IP to @Sair117 privately, who stores it just
  before the test. Synthetic runs (Q14) need no allowlist. To lift a block
  on a team IP, delete `block_status` from its `hp-attackers` item.

## Q17. Is a failed command counted twice in coverage?

- **Status:** open
- **Owner:** @ArhamKhalid1
- **Context:** for an unknown command, `scripts/synthetic_attack.py` writes
  both `cowrie.command.input` and `cowrie.command.failed`, and
  `rules.analyse` counts both. If real Cowrie does the same, `total_commands`
  counts that command twice and lowers the coverage %.
- **Answer:**

## Q18. When were the proof tests on `aps1`?

- **Status:** open
- **Owner:** @ArhamKhalid1
- **Context:** the backlog replay (Q14) leaves out the sessions that came from
  our own laptops. `aps1`'s first upload was 2026-12-01 11:20 UTC, and only
  account C's owner has Session Manager there, so Member 1 can't find the test
  time. Until this is answered, all 25 `aps1` objects of 2026-12-01 stay out
  of the list. **Needed:** the UTC window of the tests, or OK to leave out all
  of 2026-12-01. If they ran on another day, say so before the replay runs.
- **Answer:**

## Q19. When was `euw1` proof-tested?

- **Status:** answered
- **Owner:** @mr-kraken2411, @Sair117
- **Context:** [plan.md](plan.md#status) (2026-12-01) says all 5 proof tests
  passed on `use1` and `euw1`, through Session Manager and from a laptop.
  Account B's CloudTrail event history shows `use1`'s sessions (2026-12-01
  09:24–10:23 UTC), but no Session Manager session in eu-west-1 at all. So
  `euw1`'s test time is unknown, and its 32 objects of 2026-12-01 stay out of
  the replay. **Needed:** when and how `euw1` was tested, or OK to leave out
  that day. If tests 1–4 weren't run on it, they need running before the
  report says they passed.
- **Answer:** Member 1, 2026-12-10: `euw1` was tested the same day as
  `use1`, 2026-12-01. The time of day isn't recorded, so all of `euw1`'s
  objects of that day stay out of the replay.

## Q20. Running the backlog replay

- **Status:** answered
- **Owner:** @Sair117
- **Context:** after the parser timeout fix is applied, with hub admin
  credentials (Q10, Q14),
  [these steps](../scripts/README.md#replaying-the-backlog-q14): send Member
  1's key list (the file is sent privately), redrive the dead-letter queue
  (17 messages on 2026-12-11, most likely the midnight re-sends that #48
  stops), then report the queue, dead-letter queue and `hp-parser` error
  counts. Do you also want to run the first synthetic upload (with
  `high_risk` and `unverified`, Q14) at the same time?
- **Answer:** @Sair117, done on 2026-12-11, after #48 and #50 were applied.
  **Redrive:** the 17 dead-letter messages at 16:59 UTC; all parsed, 0
  errors, slowest run 62 s of 180. **Replay:** the 963 keys at 17:17 UTC
  (`--send`); all parsed by 17:23, 0 errors, slowest run 20 s, both queues
  empty after. **First synthetic upload:** yes, all cases including
  `high_risk` and `unverified` (seed 1), at 18:44 UTC: 19 files, 0 parser
  errors, 17 workflow runs, all succeeded. All 23 sessions match the
  manifest (status, gate, score, techniques), `no_closed` included (swept at
  18:53, then analysed), and so do the attackers checked (every gated IP).
  `high_risk` was blocklisted about 1.5 minutes after the upload;
  `unverified` reached 70 and wasn't. Both alert requests were skipped,
  since `hp-alerter` doesn't exist yet.

## Q21. What does `closed_at` hold for a swept session?

- **Status:** open
- **Owner:** @ArhamKhalid1
- **Context:** a swept session never got a closed event, but the workflow's
  start input has `closed_at` ([data contract](data-contract.md) section 4).
  The sweeper sends the session's `last_event_ts`, and leaves `end_ts` and
  `duration_s` out of the session. No workflow step reads `closed_at` today,
  and without `end_ts` the scorer takes the start time for `last_seen`. The
  PR that adds the sweeper writes this into sections 4 and 5. OK?
- **Answer:**

## Q22. Who builds the parser's and the sweeper's error alarms?

- **Status:** answered
- **Owner:** @Sair117
- **Context:** [plan.md](plan.md#security-controls-owner-due-day) lists alarms
  for Lambda errors under Member 3 (Detection), and Q9 sends the parser's to
  `hp-ops`. None exist yet for `hp-parser` or `hp-sweeper`, and the sweeper's
  PR doesn't add one. Are they part of your alarms, or should Member 1 add
  them in `infra/live/hub/parser`?
- **Answer:** @Sair117, 2026-12-11: Member 3 builds them, with the other
  health alarms, in `infra/live/hub/monitoring` (PR #52): `hp-parser-errors`
  and `hp-sweeper-errors`, like every hub Lambda's, email the hub's `hp-ops`
  on firing and on clearing. Nothing to add in `infra/live/hub/parser`.

## Q23. Do we accept losing lines if Fluent Bit is down at midnight?

- **Status:** answered
- **Owner:** @mr-kraken2411, @Sair117
- **Context:** since the midnight re-send fix
  ([sensor](../sensor/README.md#how-a-log-line-travels)), if Fluent Bit is down
  when Cowrie renames its log, the lines written since it stopped aren't
  shipped (in the test, all 50 of them). It takes an outage that spans the
  first write after midnight UTC; systemd restarts Fluent Bit after 10 s. The
  lines stay on the sensor's disk for 3 days. Options: accept it, and copy
  them up by hand if it ever happens; or follow up (stop Cowrie renaming the
  file, or have the host ship the dated copy).
- **Answer:** accept it. If it ever happens, the account owner copies the
  missing lines up by hand
  ([runbook](../sensor/README.md#if-fluent-bit-was-down-at-midnight)). The
  heartbeat (each sensor's `raw/<sensor>/heartbeat`, checked by the hub's alarm)
  tells us when Fluent Bit is down, so we'd know to look. Proposed by
  @Sair117 in the #48 review on 2026-12-11; @mr-kraken2411 agrees.

## Q24. Do Athena and Glue matter to anyone else, and should `hp-decide` keep writing enriched records?

- **Status:** open
- **Owner:** @Sair117
- **Context:** Member 1 dropped Athena and Glue (the old Day 9 task) on
  2026-12-15: they had no functional use. Nothing reads them, and the dashboard
  and API use DynamoDB. The core pipeline is unchanged. Does the final report,
  the demo or Show steps, or any other member's part rely on Athena or Glue?
  Also: the repo has no Athena or Glue Terraform, IAM or code, but `hp-decide`
  (Member 2's workflow) still writes `enriched/<day>/<session_id>.json` into the
  raw bucket, a prefix meant for Athena ([data contract section 6](data-contract.md#6-enriched-s3-records-workflow)).
  Its comments in `infra/live/hub/workflow/decide.tf` and
  `services/decide/handler.py` still say "for Athena". Keep writing the records
  (an archive of analysed sessions, expiring with the bucket's 45 days) or stop
  it? That's a code change for Member 2, so Member 1 hasn't touched it.
- **Answer:**
