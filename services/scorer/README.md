# services/scorer: `hp-scorer`

The workflow's score-and-save step (Member 2, Day 6). Deployed by
[`infra/live/hub/workflow`](../../infra/live/hub/workflow/README.md).

| File | What |
|---|---|
| `scoring.py` | The formulas. Pure Python, no AWS |
| `handler.py` | The Lambda: reads hp-sessions, scores, writes `analysis` and hp-attackers |
| `tests/` | The formulas (including the proposal's worked example) and the handler against moto |

## The scores (plan.md, "Scoring")

**Session score, 0-60:** how bad one visit was.

| Part | Points | When |
|---|---|---|
| `login` | 15 | `login_success` is `true` (the parser's summary) |
| `techniques` | 0-25 | `technique_points` from hp-attack-rules (low 2, medium 5, high 10, capped) |
| `malware` | 20 | `downloads_count` or `uploads_count` > 0, or a T1105 command such as `wget` |

**Attacker score, 0-100:** how dangerous one IP is. Only this score triggers
alerts and the blocklist.

| Part | Points | When |
|---|---|---|
| `worst_session` | 0-60 | The highest session score from this IP among sessions that started in the last 7 days, this one included |
| `reputation` | 0-30 | AbuseIPDB confidence × 0.3, rounded. `unknown` (quota ran out, or no lookup) counts 0 |
| `multi_sensor` | 0-10 | 5 for each of our sensors beyond the first that this IP hit in the last 7 days |

Worked example (plan.md): guessed `root`/`admin`, ran `uname -a`,
downloaded and ran a script, added an SSH key. Session: 15 + 20 + 20 = **55**.
Attacker: 55 + 30 (reputation 100) + 0 = **85**, which is at or above 70, so
it gets alerted and blocklisted. The tests check exactly this.

## Input and output

Input, from the workflow after the parallel enrichment step:

```json
{"session_id": "euw1-3f9a1c2b7d4e", "src_ip": "203.0.113.45", "sensor": "euw1",
 "rules": {"techniques": [...], "technique_points": 20, ...},
 "reputation": {"abuse_confidence": 100, "status": "ok", "source": "blacklist", "checked_at": "..."}}
```

It writes:

- **hp-sessions:** `analysis` = `analysed_at`, `session_score`,
  `score_breakdown`, `techniques`, `reputation_status` (data contract
  section 5). Only if the session exists.
- **hp-attackers:** `kind`, `attacker_score`, `score_breakdown`,
  `worst_session_id`, `worst_session_score`, `worst_session_start_ts`,
  `sensors_seen`, `sessions_count`, `first_seen` (kept once set),
  `last_seen`, `country`, `reputation`, `scored_at`, `version` (the lock,
  below) and `schema_version`. The `block_*` and `alerted_at` fields belong to the
  decide step and `hp-alerter`, and it never touches them.

and returns, for the decide step: `session_score`, `attacker_score`, both
breakdowns, `verified`, `technique_ids`, `abuse_confidence`,
`reputation_status`, `worst_session_id` and `sensors_seen`.

## Safety and retries

- Every value is recomputed from the tables each time, so running it twice
  writes the same content (only `version` moves on).
- Techniques from the previous step are re-checked: at most 40, each field a
  string, cut to its limit (evidence 256 characters).
- If the parser hasn't written the session yet, it raises `SessionNotFound`,
  and the workflow retries.
- It reads at most 1,000 of an IP's sessions, the **newest** ones, through
  the `by-ip` index (Query only). Past the cap, `sessions_count` means "at
  least", and a sensor hit only before those 1,000 is missed (the score can
  only come out lower).
- **Sessions from one IP scored at the same moment can't overwrite each
  other** (review of #28). Bots open several connections at once, and
  neither run may see the other's `analysis`: it's written milliseconds
  before the attacker item, and the `by-ip` index is eventually consistent.
  So the attacker item is written under an optimistic lock:
  1. read the item with `ConsistentRead`, and the IP's 7-day history;
  2. merge them (`scoring.fold_stored`): the item's worst session counts if
     it started within 7 days (its start time is stored, so this is exact),
     and its `last_seen`. Its sensors and session count are never merged:
     the parser writes every session's item when it closes, 60–90 s before
     scoring, so the history already has them. The stored list has no
     per-sensor times, so merging it would keep a sensor past 7 days for an
     IP that keeps coming back;
  3. write only if `version` is still the one read, setting `version + 1`;
  4. if another run wrote first, start again with its data (up to 5 tries,
     then `ConcurrentUpdate`, and Step Functions retries the step).

  The decide step and `hp-alerter` only set their own fields and don't bump
  `version`, so they never block a score.

## Tests

From the repo root, in a virtual environment with `pytest`,
`moto[dynamodb]` and `boto3`:

```sh
python -m pytest services/scorer
```
