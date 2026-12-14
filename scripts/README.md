# scripts

Test input for the pipeline (owner: Member 1, @mr-kraken2411), and the
Grafana launcher (Member 3, @Sair117).

| Script | What it does |
|---|---|
| `grafana.sh`, `grafana.ps1` | Opens Grafana from your laptop: starts the k3s nodes if they're stopped, opens the Session Manager tunnel, opens the browser ([below](#grafana-for-the-team)) |
| `synthetic_attack.py` | Writes made-up attack sessions as raw log objects, with the S3 messages and the expected results |
| `replay.py` | Points the parser at raw log objects again, by sending the S3 event message for each key |
| `rawlog.py` | The shared format: keys, `{"log": ...}` lines, the S3 message ([data contract](../docs/data-contract.md) section 3) |

Python 3.13, standard library only. `replay.py` needs `boto3` only for
`--list`, `--send` and `--upload`. Neither script downloads or opens a real
log object, or prints log content.

CI doesn't lint or test this folder. Run the self-tests after any change (no
AWS needed):

```powershell
python -I scripts/synthetic_attack.py --self-test
python -I scripts/replay.py --self-test
```

The first one also checks the expected scores below against the real
`services/attack-rules/rules.py` and `services/scorer/scoring.py`.

## Synthetic attacks (offline)

```powershell
python -I scripts/synthetic_attack.py
python -I scripts/synthetic_attack.py --seed 2 --start 2026-12-06T10:00:00Z --cases shell,download
```

Output, in `scripts/out/synthetic/` (gitignored):

```
raw/<sensor>/<YYYY-MM-DD>/<HHMMSS>-SYNxxxxx.jsonl.gz   the objects
messages/000001.json ...                               one S3 event message per object, in send order
manifest.json                                          files, sessions and attackers with expected results
```

- The same `--seed` and `--start` give the same files. A new value of either
  gives new session IDs.
- `--start` defaults to 2 hours ago, so sessions are inside the scorer's 7-day
  window and already old enough for the 30-minute sweeper.

**Expected results** (also in `manifest.json`):

| Case | Sensors | Gated | Session score | Attacker score | Blocked | Alert | What it checks |
|---|---|---|---|---|---|---|---|
| `scan` | each | no | – | – | no | no | Connect and close only |
| `bruteforce_failed` | each | no | – | – | no | no | 6 failed logins don't pass the gate |
| `shell` | each | yes | 19 | 19 | no | no | Commands, an unmatched one, `command.failed`, `direct-tcpip`, an unlisted event |
| `bruteforce_success` | use1 | yes | 17 | 17 | no | no | 5 failures then success (T1110.001) |
| `download` | euw1 | yes | 50 | 50 | no | no | `file_download`, `.failed`, `file_upload` |
| `high_risk` | all 3, one IP | yes | 17, 17, 60 | **70** | **yes** | **yes** | Multi-sensor points and the threshold |
| `unverified` | all 3, one IP | yes | 17, 17, 60 | **70** | **no** | yes | Every event names another sensor |
| `malformed` | aps1 | yes | 17 | 17 | no | no | 2 bad lines are skipped, the rest is kept |
| `oversized` | use1 | yes | 17 | 17 | no | no | 8,000-character command, 4,000-character username |
| `duplicate` | euw1 | yes | 17 | 17 | no | no | Two objects with the same lines: nothing doubles |
| `out_of_order` | aps1 | yes | 17 | 17 | no | no | `closed` arrives first, alone; the gate must still pass once the rest arrives |
| `midnight` | use1 | yes | 17 | 17 | no | no | The key has the first line's day |
| `no_closed` | euw1 | yes | 17 | 17 | no | no | The sweeper closes it (`status: "swept"`) |

Attacker scores are the final ones, once all of an IP's sessions are scored.
Reputation counts 0, because `hp-reputation` treats documentation IPs as "not
a public IP". So 70 is the most a synthetic IP can reach: a 60-point session
plus all 3 sensors.

## Replay

Without `--send` or `--upload`, nothing leaves your machine.

```powershell
# The synthetic files
python -I scripts/replay.py --from-folder scripts/out/synthetic --show-keys

# Objects the sensors already uploaded. Both aws commands: Account A (hp-team, read-only)
$env:HP_RAW_BUCKET = aws s3api list-buckets --query "Buckets[?starts_with(Name, 'hp-raw-logs-')].Name" --output text
mkdir -Force scripts/out | Out-Null
aws s3 ls "s3://$env:HP_RAW_BUCKET/raw/use1/2026-12-05/" --recursive > scripts/out/keys.txt
python -I scripts/replay.py --keys-file scripts/out/keys.txt

# The messages as files, for tests
python -I scripts/replay.py --keys-file scripts/out/keys.txt --out scripts/out/replay-messages
```

`--sensor` and `--day` filter any source. `--list --day 2026-12-05` asks S3
for the keys itself (needs `boto3`).

The bucket name has a random suffix: keep it in the environment variable,
never in a file, issue or PR.

## Writing to AWS

**You can't with `hp-team`: it is read-only.** The raw bucket's policy lets
only the three sensor roles `PutObject`, and `hp-team` has neither
`s3:PutObject` there nor `sqs:SendMessage`. `--upload` and `--send` then stop
with "Permission missing" (exit code 3). Today the hub's owner (@Sair117) can
run them with hub admin credentials, once the team has agreed a run
([Q10](../docs/open-questions.md), decided).

Both commands act on **Account A** and need `boto3` (in a virtual environment,
because `python -I` ignores per-user packages) and `HP_RAW_BUCKET`. If you
signed in with `aws login`, install `boto3[crt]` instead: plain `boto3` can't
read those credentials and stops with `MissingDependencyException`. With `uv`,
`uv run --python 3.13 --with 'boto3[crt]' python -I scripts/replay.py ...`
does both.

```powershell
# New synthetic objects: upload only. S3 queues each one by itself.
python -I scripts/replay.py --from-folder scripts/out/synthetic --upload

# Objects already in the bucket: queue them again.
python -I scripts/replay.py --keys-file scripts/out/keys.txt --send
```

- `--upload` accepts only `SYN`-marked files, so it can't overwrite a sensor's
  object.
- `--send` is for objects that are already there. For a key that isn't, the
  parser fails 5 times and the message lands in the dead-letter queue.
- Replaying is safe to repeat: the parser's writes are idempotent, and Step
  Functions ignores a second execution with the same session ID. To see a new
  analysis run, make new synthetic sessions (new `--seed`).

## Replaying the backlog (Q14)

Objects uploaded before the queue notification existed never got a message.
Their keys are listed in `scripts/out/backlog-keys.txt`, which stays out of
git: Member 1 sends it to @Sair117 privately.

**How the list was made** (2026-12-10, read-only, from key names and upload
times; no object was opened):

- **Cut-off:** 2026-12-06 19:51:29 UTC, when the notification was set
  (CloudTrail event `PutBucketNotification`).
- **In:** every raw log key uploaded before the cut-off plus 10 minutes. The
  overlap covers clock edges, and replaying an object twice is harmless. Times
  come from `s3api list-objects-v2`, which gives UTC (`aws s3 ls` prints local
  time).
- **Out,** by the key's own time, because the proof tests' sessions came from
  our laptops:

| Sensor | Left out (UTC) | Keys | Why |
|---|---|---|---|
| `use1` | 2026-12-01 08:54–10:52 | 11 | The tests ran 09:24–10:23 (Session Manager history), plus 30 minutes each side for the laptop's part |
| `euw1` | all of 2026-12-01 | 32 | Tested that day, time of day unknown ([Q19](../docs/open-questions.md)) |
| `aps1` | all of 2026-12-01 | 25 | Test time unknown ([Q18](../docs/open-questions.md)) |

That leaves 963 keys (`use1` 341, `euw1` 299, `aps1` 323), from 2026-11-30 to
2026-12-06.

**To run it** (Account A, hub admin credentials), **after the parser timeout
fix is applied**, with the file in `scripts/out/`:

```powershell
$env:HP_RAW_BUCKET = aws s3api list-buckets --query "Buckets[?starts_with(Name, 'hp-raw-logs-')].Name" --output text

# Dry run first: it should say "Total: 963 objects"
python -I scripts/replay.py --keys-file scripts/out/backlog-keys.txt

python -I scripts/replay.py --keys-file scripts/out/backlog-keys.txt --send
```

Sending them all at once is fine: the trigger runs at most 2 parsers at a
time, and the rest wait in the queue.

**Also redrive the dead-letter queue.** It held 17 objects on 2026-12-11 that
timed out at the old 60 s, most likely the sensors' midnight re-sends; they
aren't in the list. SQS console → `hp-raw-events-dlq` → **Start DLQ redrive** →
to the source queue.

**Afterwards,** both queues should reach 0, and `hp-parser` should show no new
errors (Lambda console → Monitor). Read the counts like this, never by polling
(a poll counts as a receive):

```powershell
foreach ($name in 'hp-raw-events', 'hp-raw-events-dlq') {
  $url = aws sqs get-queue-url --queue-name $name --query QueueUrl --output text
  aws sqs get-queue-attributes --queue-url $url --attribute-names ApproximateNumberOfMessages ApproximateNumberOfMessagesNotVisible --query Attributes
}
```

## Before you upload synthetic data

Synthetic objects go into the real `raw/<sensor>/` prefixes and mix with real
data. The parser takes the sensor from the key, so they count as that sensor's.

- **How to tell them apart:** the source IP is in `192.0.2.0/24`,
  `198.51.100.0/24` or `203.0.113.0/24`, which no real attacker can have. The
  `SYN` at the start of the key's uuid helps to find the objects, but a real
  random uuid can start with it too. `manifest.json` lists the exact keys.
- **What they trigger:** `high_risk` puts a documentation IP on the blocklist
  for 7 days, and `high_risk` and `unverified` each send an alert email to
  `hp-attack-alerts` (at most once per IP per 24 hours, so a re-run within a
  day sends none). Leave them out with `--cases` if that isn't wanted.
- **What they skew:** session counts, region comparisons, technique totals and
  the unmatched-command coverage. Exclude the documentation ranges in the
  report's analysis.
- **Who cleans up:** raw and enriched objects expire after 45 days (the
  bucket's lifecycle; sensors can't delete). `hp-events` items expire after 30
  days. Items in `hp-sessions`, `hp-attackers` and `hp-unmatched` stay until
  someone with write access deletes them, or until teardown.

## Grafana for the team

One command opens the honeypot's Grafana in your browser, read-only, with no
login. It works for admins and for teammates through `hp-team`.

**Once, on your laptop:**
1. AWS CLI v2 and the
   [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html)
   (`session-manager-plugin` must run from a terminal).
2. The `hp-hub` profile from
   [`bootstrap/hub/README.md`](../bootstrap/hub/README.md#teammates-getting-into-the-hub),
   and `aws sts get-caller-identity --profile hp-hub` showing
   `assumed-role/hp-team/...`.

**Each time** (sign in with `aws login` first if your session expired):

```powershell
scripts\grafana.ps1 -AwsProfile hp-hub          # Windows PowerShell
```

```sh
scripts/grafana.sh --profile hp-hub              # Linux, macOS, Git Bash
```

What it does:
1. Finds `hp-k3s-server` and `hp-k3s-agent` and starts any that are stopped.
   Grafana is usually up about 4 minutes after a start.
2. Waits until Session Manager reaches the server.
3. Opens the tunnel `hp-grafana-tunnel`: http://localhost:3000 on your
   laptop reaches Grafana's NodePort on the server, and nothing else.
4. Opens the browser once Grafana answers. **Ctrl+C** closes the tunnel.

Options: `--port 3001` / `-Port 3001` if 3000 is taken, and
`--stop` / `-Stop` to stop both nodes. The nodes stop themselves 6 hours after
they boot anyway, but stop them when the team is done: they cost about $0.05
an hour together.

**If it fails:** `AccessDenied` on `StartSession` means your profile isn't
`hp-team` (or the bootstrap change isn't applied yet). "Grafana didn't
answer" after a fresh start: wait a minute and run it again; then see
[`infra/live/hub/k3s/README.md`](../infra/live/hub/k3s/README.md).

Not tested by CI. Both scripts were run against a stand-in `aws` command
(every call and the fallback checked), shellcheck is clean, and the
PowerShell one parses and ran in PowerShell 7.
