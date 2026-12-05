# services/decide: `hp-decide`

The workflow's last step (Member 2, Day 7). Deployed by
[`infra/live/hub/workflow`](../../infra/live/hub/workflow/README.md).

Input: `hp-scorer`'s output. It does three things, each safe to repeat:

| What | When | Data contract |
|---|---|---|
| **Save** the enriched record: the `hp-sessions` item (with `analysis`) plus `attacker_score`, to `s3://<raw bucket>/enriched/<day>/<session_id>.json` | Every analysed session | Section 6 |
| **Block** the IP: `block_status = "active"`, `block_reason`, `block_added_at`, `block_expires_at` (+7 days) on `hp-attackers` | Attacker score ≥ 70, the session is `verified`, and the IP isn't on the team allowlist | Section 8 |
| **Alert:** invoke `hp-alerter` asynchronously with structured data (no formatted text) | Attacker score ≥ 70 and the IP isn't on the team allowlist | Section 7 |

Returns `{"enriched_key": "...", "blocked": true|false, "alerted": true|false}`,
plus `"allowlisted": true` when the team allowlist stopped it. That shows in
the execution history.

## Details

- **Repeat offenders:** an active block keeps its `block_added_at`, and its
  expiry moves to now + 7 days. An expired block starts over. Expired
  entries are never deleted; the API filters them out.
- **Block reason:** `attacker_score 85 >= 70: T1105, T1098.004; AbuseIPDB 100`
  (or `AbuseIPDB unknown`). At most 10 technique IDs.
- **Alert payload:** `type`, `ip`, `attacker_score`, `score_breakdown`,
  `session_id`, `sensor`, `country`, `techniques` (IDs) and up to 5
  `sample_commands` (the techniques' evidence, 200 characters each). Member
  3's `hp-alerter` deduplicates (at most 1 per IP per 24 h), defangs and
  emails. **Until `hp-alerter` exists**, this logs a warning and carries on.
- **Team allowlist:** Parameter Store `/hp/allowlist/team-ips`,
  comma-separated IPs or CIDRs, read at run time. If it isn't stored,
  nobody is exempt. Invalid entries are skipped and never logged.
- It never touches `version` (the scorer's lock) or `alerted_at`
  (`hp-alerter`'s).

## Tests

From the repo root, in a virtual environment with `pytest`,
`moto[dynamodb,s3,ssm]` and `boto3`:

```sh
python -m pytest services/decide
```
