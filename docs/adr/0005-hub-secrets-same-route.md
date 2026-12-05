# 5. Hub secrets: the same route as the sensors' secrets

- **Status:** Accepted (PR #29, 2026-12-04). Live since 2026-12-04
- **Date:** 2026-12-04
- **Deciders:** @Sair117, @mr-kraken2411, @ArhamKhalid1

## Context

Lambdas in the hub need API keys at run time:
- **MaxMind** (GeoLite2): the account ID and license key, read by
  `hp-geoip-update` from `/hp/geoip/account-id` and `/hp/geoip/license-key`
  (`infra/live/hub/geo`, PR #26);
- **AbuseIPDB**, read by `hp-reputation` and `hp-reputation-blacklist` from
  `/hp/reputation/abuseipdb-key` (`infra/live/hub/workflow`, PR #31).

Open question Q6 asked how they get into the hub's Parameter Store.

**Already decided:**
- Terraform never reads secret values (`conventions.md`, Terraform), and
  Secrets Manager and customer-managed KMS keys are on the never-use list.
- After Day 3, changes reach AWS only through PR → CI (`AGENTS.md`, rule 2).
- On a personal repo, only the admin can set GitHub secrets.
- The sensors' secrets already take this route: `prod` environment secret →
  the approved deploy → Parameter Store ([ADR-0004](0004-sensor-secrets-github-to-parameter-store.md)).

**A gap found while checking.** Teammates get into the hub as `hp-team`,
which has `ReadOnlyAccess`. That includes `ssm:GetParameter*`, and the
AWS-managed `aws/ssm` key lets anyone in the account decrypt. The IAM policy
simulator (2026-12-04) shows `hp-team` allowed `GetParameter` on
`/hp/geoip/license-key` and `GetParametersByPath` on `/hp`. So once a key is
stored, every teammate, and any AI agent working through their `hp-team`
session, could read it. Nothing is stored yet, so nothing has leaked.

## Decision

**1. GitHub holds the values,** as `prod` environment secrets named after
the service:

| Secret | Parameter (hub, us-east-1) | Read by |
|---|---|---|
| `MAXMIND_ACCOUNT_ID` | `/hp/geoip/account-id` | `hp-geoip-update` |
| `MAXMIND_LICENSE_KEY` | `/hp/geoip/license-key` | `hp-geoip-update` |
| `ABUSEIPDB_API_KEY` | `/hp/reputation/abuseipdb-key` | `hp-reputation`, `hp-reputation-blacklist` |

The service's owner sends the values privately, and the repo admin stores
them with `gh secret set --env prod`. Both delete their copies.

**2. The approved deploy copies them to Parameter Store,** in a step right
after the sensors' (`.github/scripts/hub-secrets.sh sync`), before Terraform
runs. It works like ADR-0004's step:
- `gha-apply` writes `SecureString`, standard tier, `aws/ssm` key (free),
  in the hub itself, so there's no role to step into;
- values that belong together (a **group**, like the two MaxMind values) are
  written all together or not at all;
- each value is checked first: trimmed, at most 4 KB, and the right shape
  (the account ID is digits; the license key is 16 to 64 letters, digits,
  `_` and `-`, so a pasted space, quote or line break is caught, and never
  the same text twice, so a double paste is caught). Anyone can run
  the same check locally, with no AWS:
  `printf '%s' "$value" | bash .github/scripts/hub-secrets.sh check MAXMIND_LICENSE_KEY`;
- it writes only values that changed, never prints one, and masks each in the
  log;
- a bad value or a failed write stops the job before Terraform (fail closed).

**3. Terraform only names them.** A stack puts the parameter's name in its
Lambda's environment and lets that Lambda's role read exactly that ARN.

**4. `hp-team` can't read any project secret,** by any route: the same two
denies `gha-plan` has (ADR-0004, decision 5), added in `bootstrap/hub` as the
`no-secrets` policy. In the hub, a key can then be read only by the Lambda
that uses it, by `gha-apply` (to compare before writing), and by the
account's admins.

**Adding a value:** one row in `PARAMS` in `hub-secrets.sh`, one `env` line
in the workflow step, and the parameter's name in the stack that reads it.

## Consequences

- **One route for every secret,** reviewed and approval-gated, with a record
  of each change in the deploy log (names and "updated", never values).
- **Rotating a key:** update the GitHub secret, then run the deploy.
- **Teammates can't read hub keys back.** Whoever needs to check a value
  checks it with the person who sent it.
- **A malformed value blocks deploys** until it's fixed, as in ADR-0004.
  That's on purpose: it fails at deploy time, not at 06:00 on a Wednesday.
- **A well-formed but wrong value isn't caught by the deploy.** The first
  MaxMind key was 80 characters, one key's worth too many; it passed the
  first check (16 to 128) and MaxMind answered 401 on the first run. The
  check now refuses that (2026-12-05). After storing or rotating a key, run
  the Lambda that uses it once.

## Alternatives considered

- **The admin types the values into the console.** Quick, but a manual change
  outside CI, with no check and no record. Rejected by `AGENTS.md`, rule 2.
- **Let `hp-team` write `/hp/*`.** The owner could store their own key, but
  every teammate could also overwrite anyone's, and it doesn't fix the reads.
- **`aws_ssm_parameter` in Terraform, with the value as a variable.** The
  value would land in state and plans. Rejected by the conventions.
- **Secrets Manager.** On the never-use list ($0.40 a secret a month), and
  Parameter Store does the job.
