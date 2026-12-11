# services/parser: `hp-parser` and `hp-sweeper`

Turns raw Cowrie logs into events and sessions, and starts the analysis for
the sessions worth analysing (Member 1, Day 6). Deployed by
[`infra/live/hub/parser`](../../infra/live/hub/parser/README.md).

| File | What |
|---|---|
| `handler.py` | The Lambda: queue messages, S3 objects, failures |
| `sweeper.py` | The other Lambda: ends sessions that never got a closed event |
| `lines.py` | Keys, lines and limits. Pure Python, no AWS |
| `sessions.py` | The session summary, the gate, the workflow start |
| `tests/` | Against moto, plus every synthetic case from `scripts/` |

## What it does with one message

1. Takes the keys from the S3 event (data contract section 3). It reads only
   from its own raw bucket, whatever bucket the message names.
2. Parses each line on its own and writes one `hp-events` item per event.
3. For each session in the object, reads all its events back, recomputes the
   summary and updates `hp-sessions`.
4. If the session is closed and had a successful login or a command, starts
   `hp-workflow`, named after the session ID (section 4).

**Arriving twice or out of order changes nothing.** An event's key comes only
from the event, the summary is recomputed rather than counted up, and a second
start of the same session is ignored. A summary is written only if it saw at
least as many events as the stored one (`events_count`), so two runs can't
leave a partial one behind.

**Only the parser's fields are written** (`UpdateItem`), so the workflow's
`analysis` is never lost.

## The summary

| Field | Value |
|---|---|
| `src_ip`, `start_ts`, `day` | From the earliest event |
| `status` | `closed` once `cowrie.session.closed` is there; else `open` (and `open_shard`), or `swept` once the sweeper ended it |
| `end_ts`, `duration_s` | From the closed event (`duration_ms` / 1000); absent otherwise |
| `login_attempts` | Failed plus successful logins |
| `commands_count` | `cowrie.command.input` only; `command.failed` repeats a command |
| `downloads_count`, `uploads_count` | `file_download` and `file_upload`, not `.failed` |
| `verified` | Every event's `sensor` matched the key's folder |
| `geo` | `hp_geo.lookup`; an empty answer never erases an earlier one |
| `gated` | Not open, and `login_success` or `commands_count >= 1` |

## Limits

| What | Limit | Past it |
|---|---|---|
| Object, compressed | 10 MiB | Not read |
| Object, unpacked | 20 MiB | The rest is skipped |
| Lines per object | 50,000 | The rest is skipped |
| One line | 512 KiB | That line is skipped |
| Attacker string | 2,048 characters | Cut, `truncated: true` |
| Fields of an unknown event | 32 | The rest are dropped |
| Events read per session | 20,000, plus the newest 100 | Counts mean "at least" |

Fluent Bit uploads at most 5M a file and skips lines over 64 KB
(`sensor/fluent-bit/fluent-bit.yaml`), so real objects stay well inside.

A line is skipped, and counted, if it isn't JSON in the `{"log": ...}`
wrapper, or lacks a valid `eventid`, `session`, `src_ip` or `timestamp`.

## Failures

| What | Then |
|---|---|
| Not an S3 object event (also the `s3:TestEvent`), or a key of the wrong shape | Dropped |
| A corrupt or oversized object | What could be read is kept; the message is dropped; logged as an error |
| An AWS error, a missing object, a bug | Only that message is retried; after 5 tries it is in `hp-raw-events-dlq` |

The objects stay in S3 either way and can be replayed
([`scripts/`](../../scripts/README.md)). Logs hold keys, counts and error
codes, never anything from inside a log.

**A very large burst:** sessions are updated 8 at a time, about 55–75 ms a
session at 256 MB (measured December 2026), so an object near Fluent Bit's 5M
limit, with about 2,000 sessions, needed about two minutes. The parser has
512 MB and a 180 s timeout. An object that needs longer would end in the
dead-letter queue.

## The sweeper

Some sessions never get a closed event (a sensor restart, a lost line). Every
10 minutes `hp-sweeper` ends the open sessions with no new event for 30 minutes
(section 4):

1. Queries the sparse `open` index, oldest first, never a scan. At most 500 a
   run; it logs how many are left for the next one.
2. Sets `status: "swept"` and `gated`, and removes `open_shard`. It sets no
   `end_ts` or `duration_s`.
3. If the session passes the gate, starts `hp-workflow` with `closed_at` = the
   session's `last_event_ts`.

**It only writes what is still true.** The index lags the table, so the update
requires the session to be open with the same `last_event_ts`,
`login_success` and `commands_count`. If the parser changed it, the sweeper
skips it.

**A failed start is retried:** a session that passes the gate stays in the
index until its workflow has started.

**A late file doesn't reopen a swept session.** The parser updates its counts
and keeps it `swept`, and starts the workflow if it now passes the gate. Only
a `cowrie.session.closed` turns it into `closed`. A session already analysed
isn't analysed again: its workflow's name is taken.

## Tests

From the repo root, in a virtual environment with
`.github/requirements/python.txt`:

```sh
python -m pytest services/parser
```
