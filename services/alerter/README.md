# services/alerter: `hp-alerter`

Emails the team about a high-risk attacker (Member 3, Day 7). Deployed by
[`infra/live/hub/alerts`](../../infra/live/hub/alerts/README.md), which also
holds its topic, `hp-attack-alerts`.

`hp-decide` invokes it asynchronously when an attacker's score reaches 70 and
the IP isn't on the team allowlist, with structured data, never text
([data contract](../../docs/data-contract.md#7-alerts-workflow--hp-alerter--sns-email),
section 7). For each request:

| Step | What | If it fails |
|---|---|---|
| **Check** | `type` is `high_risk_attacker`, `schema_version` is 1, `ip` is a valid IP, `attacker_score` is an integer from 0 to 100. Optional fields that don't match their format (session ID, sensor, 2-letter country, `T1234.001`) are left out of the email, never copied in | Raises `BadRequest`: `hp-decide` has a bug. `hp-alerter-errors` fires |
| **Claim** | One conditional `UpdateItem` sets `hp-attackers.alerted_at`, only if the attacker exists and `alerted_at` is missing or older than 24 hours. It reads the attacker's block in the same call | Condition fails on an existing attacker: already alerted, so it returns `{"sent": false, "reason": "already_alerted"}`. No attacker at all: raises (the scorer writes it first, so that's a bug) |
| **Build** | The fixed subject `[honeypot] High-risk attacker` and the contract's plain-text body. Attacker text is cleaned and defanged (below) | - |
| **Send** | `sns:Publish` to `hp-attack-alerts` | Puts `alerted_at` back as it was, then raises, so Lambda's retry (2 more tries) can send it |

It writes only `alerted_at`: never `version` (the scorer's lock) or the block
fields (`hp-decide`'s). Its logs hold the session ID and the outcome, never the
IP or attacker text.

## Attacker text

Only `sample_commands` is free text. Each sample:

1. becomes one line: control characters (newlines too), zero-width characters
   and the bidi overrides that reorder text on screen
   ([CVE-2021-42574](https://nvd.nist.gov/vuln/detail/CVE-2021-42574)) turn
   into spaces;
2. is cut at 200 characters, ending ` [truncated]`;
3. is defanged: `http`/`https`/`ftp` become `hxxp`/`hxxps`/`fxp`, and `.`
   becomes `[.]` in URL hosts, IPv4 addresses and bare host names
   (`evil[.]example[.]com`). File names such as `x.sh` or `a.tar.gz`, and
   paths, keep their dots, so the command still reads as typed.

At most 5 samples. The IP is defanged too. Mail clients then can't turn any
of it into a link.

## Why these choices

- **Claim before send, undo on failure.** Two requests for the same IP (two
  sessions finishing together) can't both send: DynamoDB lets one condition
  win. Sending first and then marking would let both through. If SNS fails
  after the claim, the undo is conditional on the value it set, so it never
  wipes a newer alert's time.
- **No dead-letter queue.** A failed request holds attacker text, and the
  error alarm already reports it. The analysis, blocklist entry and Grafana
  view don't depend on the email.
- **Reserved concurrency 1.** Alerts are rare. One at a time means a burst of
  sessions can't become a burst of emails, and it keeps the claim simple.

## Tests

```sh
pytest services/alerter
```

moto for DynamoDB and a fake SNS client: the contract's example gives the
contract's email; a second request within 24 hours sends nothing, one after
24 hours sends; a failed publish undoes the claim and the retry sends; bad
requests change nothing; newlines, bidi and control characters never reach
the body; defanging of URLs, IPs, host names and file names.
