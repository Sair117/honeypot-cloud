# services/api: `hp-api`

The read-only API that Grafana reads (data contract, section 9). FastAPI,
in its own image (`hp-api` in ECR), run on k3s in the hub. **Never public:**
reachable only inside the cluster, or through an SSM port-forward.

| File | What |
|---|---|
| `app/main.py` | The endpoints, input checks, the cursor, error handling |
| `app/data.py` | DynamoDB reads: `GetItem` and `Query` on keys and indexes only |
| `app/stats.py` | The `/stats` aggregates (pure functions) |
| `app/cache.py` | 60-second response cache |
| `Dockerfile` | Python 3.13 slim by digest, hash-locked packages, non-root |
| `tests/` | Every endpoint against moto (fake DynamoDB) |

## Endpoints

| Endpoint | Reads |
|---|---|
| `GET /health` | Nothing (for Kubernetes' probes) |
| `GET /sessions?day=&sensor=&gated=&limit=&cursor=` | `hp-sessions`, index `by-day`, newest first. `limit` 1-200 (default 50). Pass `next_cursor` back as `cursor` for the next page. With `sensor` or `gated` it reads on until `limit` match, the day ends, or 20,000 sessions have been read (DynamoDB filters after each page, and well under 1 session in 100 passes the gate); a short page with a `next_cursor` means it hit that cap |
| `GET /sessions/{id}` | `hp-sessions` item + its `hp-events` (oldest first, at most 2,000; `events_truncated` says if cut) |
| `GET /stats?days=7` | `by-day` for each day of the window (1-30 days, today included; at most 100,000 sessions, `truncated` says if cut) + `hp-attackers` `by-score` for the 10 top attackers seen in the window |
| `GET /blocklist` | `hp-attackers` index `blocked`: `active` and not yet expired. `?format=txt`: one IP per line |
| `GET /unmatched?limit=` | `hp-unmatched`: the `_coverage` item + index `by-count`, highest first |
| `GET /docs` | The interactive API docs (Swagger UI) |

**Never a `Scan`.** Every read is a key lookup or an index query, so its cost
follows what it returns, not the table's size, and every page loop has a cap.

**Cache:** every response is kept for 60 s (in memory, at most 512), so a
dashboard refreshing every few seconds still costs one read a minute.
Requests that arrive together for the same key share one read: the
Overview's six panels all ask for `/stats` at once, and used to start six
copies of it. `/stats` also keeps each day before yesterday for 15 minutes
(`SETTLED_DAY_SECONDS`), so a refresh reads only today and yesterday again.

`sensor_health` in `/stats` comes from each sensor's newest session, and lists
every sensor in `SENSORS` even with no sessions, so a silent one shows up.

## Safety

- **Read-only:** the code only calls `GetItem` and `Query`; the node role
  allows only those, on the project's tables (`infra/live/hub/k3s`).
- **Inputs are checked** before they reach DynamoDB: days are real dates,
  session IDs and sensors match their formats, limits are bounded, and a
  cursor must decode to exactly the index's page key for the same day.
- **Errors** become a plain 503; only the AWS error code is logged.
- **Attacker text** (commands, patterns, evidence) comes back as JSON
  strings. Grafana shows it in table panels only, as plain text.
- **Telemetry off:** FastAPI's built-in OpenTelemetry is disabled in code,
  so no environment variable can make it export.
- **The image:** pinned base, hash-locked packages, pip removed, non-root;
  Kubernetes adds a read-only root filesystem and drops all capabilities.

## Settings (environment)

| Variable | Default |
|---|---|
| `SESSIONS_TABLE`, `EVENTS_TABLE`, `ATTACKERS_TABLE`, `UNMATCHED_TABLE` | `hp-sessions`, `hp-events`, `hp-attackers`, `hp-unmatched` |
| `SENSORS` | `use1,euw1,aps1` |
| `AWS_DEFAULT_REGION` | (set it: `us-east-1`) |

## Tests and running it locally

From the repo root, with `.github/requirements/python.txt` installed (see
`docs/conventions.md`, Python):

```sh
python -m pytest services/api
```

To run it against fake data instead, build the image and run it with
`--read-only`; `GET /health` answers without AWS.
