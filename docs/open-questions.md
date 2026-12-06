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

- **Status:** open
- **Owner:** @Sair117
- **Context:** `hp-raw-events-dlq-depth` (`infra/live/hub/ingestion`) has no
  action: the hub has no `hp-ops` SNS topic yet (ADR-0006). Which stack creates
  the hub's topic? The alarm then gets its `alarm_actions`.
- **Answer:**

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
