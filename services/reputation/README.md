# services/reputation: `hp-reputation`

The workflow's IP-reputation step (Member 2, Day 5). Deployed by
[`infra/live/hub/workflow`](../../infra/live/hub/workflow/README.md) as two
functions from the same code:

| Function | Handler | Runs |
|---|---|---|
| `hp-reputation` | `handler.handler` | In the workflow, once per analysed session |
| `hp-reputation-blacklist` | `handler.refresh_blacklist` | Daily at 01:00 UTC |

| File | What |
|---|---|
| `abuseipdb.py` | A small AbuseIPDB v2 client (standard library only): `check`, `blacklist`, retries |
| `handler.py` | The cache logic and both entry points |
| `tests/` | The client against a fake AbuseIPDB, the handler against moto |

## How one IP is answered

1. **Cache:** `hp-reputation` has an unexpired item for the IP, either from
   the daily blacklist or an earlier check. It's used as is (`source`:
   `cache:blacklist` or `cache:check`). Items last **7 days**.
2. **Check:** otherwise, AbuseIPDB `/check` (1,000 a day on the free plan).
   The answer is stored for 7 days.
3. **Unknown:** no key stored yet, the daily quota used up (HTTP 429), or
   AbuseIPDB down. The scorer counts "unknown" as 0 points, and Grafana
   flags it. Quota and API failures are stored for **1 hour**, so a busy IP
   doesn't spend more calls; "no key" isn't stored, so lookups work as soon
   as the key is.

The **daily blacklist** (AbuseIPDB's 10,000 most-reported IPs, 1 of the 5
free calls a day) is written into the same table, so most active attackers
never need a check.

Output, which the scorer reads as `reputation`:

```json
{"status": "ok", "abuse_confidence": 100, "source": "cache:blacklist", "checked_at": "2026-12-05T01:00:03.512331Z"}
{"status": "unknown", "source": "quota", "checked_at": "2026-12-05T18:22:40.000000Z"}
```

## Safety

- **It never fails the workflow:** any error becomes "unknown" and is logged.
  The blacklist refresh does fail on errors, so the scheduled run shows them.
- **The key** is read from Parameter Store (`/hp/reputation/abuseipdb-key`)
  at run time, kept in memory for 15 minutes, and sent only in a request
  header. Error messages carry only HTTP status codes.
- **A rotated key works at once:** if AbuseIPDB refuses the key (401 or
  403), the cached copy is dropped and Parameter Store is read again; if
  the stored key is different, the call is retried once with it. If even
  that is refused, the answer is "unknown" with source `bad key`, and it
  isn't cached (the IP isn't the problem). The daily blacklist run does
  the same, and fails if the key is still refused.
- **Retries:** a 5xx or network error is retried twice (1 s, then 2 s). A 429
  isn't: the quota resets at midnight UTC. Each try waits at most 5 s, so
  even a hung AbuseIPDB gives up after about 18 s, inside the 30 s Lambda
  timeout, and the answer is still "unknown" rather than a failed step.
- **Redirects never carry the key:** it's sent as an unredirected header.
- **Only public IPs** are looked up; private, reserved or invalid ones are
  "unknown" without a call.
- Responses are capped at 8 MB and every value is clamped (confidence 0-100).

## Setup

The key takes the same route as the MaxMind key
([ADR-0005](../../docs/adr/0005-hub-secrets-same-route.md)): the `prod`
secret `ABUSEIPDB_API_KEY`, copied by `.github/scripts/hub-secrets.sh` in the
approved deploy to Parameter Store as `/hp/reputation/abuseipdb-key`. Until
it's there, every lookup is "unknown" and the refresh does nothing. Once it
is, lookups use it at once ("no key" is never cached), and the blacklist
fills at the next 01:00 UTC run.

**Rotating the key:** generate a new one on AbuseIPDB (the old one stops
working at once), update the `prod` secret, then run the deploy. The
functions pick it up within 15 minutes.

## Tests

From the repo root, in a virtual environment with `pytest`,
`moto[dynamodb,ssm]` and `boto3`:

```sh
python -m pytest services/reputation
```
