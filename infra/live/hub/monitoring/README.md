# infra/live/hub/monitoring

The hub's health alarms. Account A, us-east-1. Owner: Member 3 (@Sair117).

Each alarm emails the hub's `hp-ops` topic ([`hub/alerts`](../alerts/README.md))
when it fires, and again when it clears, so nobody has to check whether a
problem went away.

| Alarm | Fires when | Why it matters |
|---|---|---|
| `hp-<function>-errors`, one for each of the 11 Lambdas | The function raised or timed out at least once in 5 minutes | `hp-parser`: a raw log failed (it's retried, then goes to the dead-letter queue). A workflow step: that session's analysis may be lost. `hp-sweeper`: sessions that never closed wait for its next run. `hp-reputation-blacklist`, `hp-geoip-update`: a scheduled download failed. `hp-alerter`: an attack alert email wasn't sent. `hp-summarize`: a session's AI summary is missing. `hp-trail-watcher`: a CloudTrail file wasn't checked |
| `hp-workflow-failed` | An `hp-workflow` run failed or timed out | The workflow only retries AWS service errors. A bug in a step fails the run, so its session gets no analysis |
| `hp-raw-events-stuck` | A message has waited in `hp-raw-events` for over 2 hours | The parser isn't taking messages at all (trigger off, or throttled). That raises no error, and nothing reaches the dead-letter queue |
| `hp-sensor-<code>-heartbeat`, one for each sensor (`use1`, `euw1`, `aps1`) | The sensor hasn't written `raw/<code>/heartbeat` for 10 minutes | Fluent Bit stopped or can't reach S3, or the instance is down. Its logs alone can't show that: a sensor often goes over 15 minutes without an attack |

The 11 Lambdas: `hp-parser`, `hp-sweeper`, `hp-attack-rules`, `hp-scorer`,
`hp-reputation`, `hp-decide`, `hp-reputation-blacklist`, `hp-geoip-update`,
`hp-alerter`, `hp-summarize`, `hp-trail-watcher`. **A new Lambda needs its name added to `functions` in
`alarms.tf`.**

The dead-letter queue's alarm (`hp-raw-events-dlq-depth`) stays next to its
queue, in [`hub/ingestion`](../ingestion/README.md).

**Why 2 hours for "stuck":** after PR #48, a message the parser keeps failing
reaches the dead-letter queue within about 90 minutes (5 tries × 1080 s). Past
2 hours, the parser isn't retrying; it isn't running.

The break-out alarms on the sensors' traffic live with the sensors
(`infra/modules/sensor`, #53).

## The heartbeat alarms

Every minute, attacks or not, each sensor's Fluent Bit overwrites
`raw/<code>/heartbeat` in the raw bucket ([sensor README](../../../../sensor/README.md),
#55). The raw bucket sends its object events to EventBridge
([`hub/ingestion`](../ingestion/README.md)). In `heartbeat.tf`, one rule per
sensor, `hp-heartbeat-<code>`, matches its key, and
`hp-sensor-<code>-heartbeat` fires when that rule has matched nothing in each
of the last 10 minutes.

- **The rules have no target.** EventBridge still counts each rule's matches
  (`AWS/Events`, `MatchedEvents`, by `RuleName`), and the alarm watches that
  count. A minute with no match publishes nothing, so missing data counts as
  a missed heartbeat.
- **10 minutes, not 15:** CloudWatch gets the count a minute or two late, and
  Done means 7 wants the alarm within 15 minutes of Fluent Bit stopping.
- **A deploy that replaces a sensor fires it,** for that sensor: the new
  instance's first heartbeat comes 10 to 15 minutes after the old one stops.
  The OK email follows the first heartbeat.
- **The first apply may fire all three once,** before their rules have counted
  anything, and clear a minute or two later.
- **When it fires:** the sensor's account owner opens a Session Manager shell
  on the sensor and runs `systemctl status hp-fluent-bit`. If Fluent Bit was
  down across 00:00 UTC, some lines need copying up by hand
  ([runbook](../../../../sensor/README.md#if-fluent-bit-was-down-at-midnight)).

## Order

Alarms watch metrics by name, so this stack doesn't need the functions, the
workflow or the queue to exist: it can apply before the stacks that make them.
It only needs `hp-ops`, and `alerts` sorts first. The heartbeat rules also
need the raw bucket's EventBridge setting, from `ingestion`, which sorts first
too.

## Test it

After the first apply, with your email subscribed to `hp-ops`:

1. **Lambda** > `hp-attack-rules` > **Test**. Make a test event with `{}` as its
   body and run it. It fails straight away with `Invalid session_id`, before
   it reads or writes anything.
2. Within about 5 minutes, **CloudWatch** > **Alarms** shows
   `hp-attack-rules-errors` in **In alarm**, and an email arrives.
3. About 5 minutes later it's back to **OK**, and a second email says so.

That checks the whole route: metric, alarm, topic policy, subscription.

**The heartbeat (Done means 7),** with the sensor's account owner:

1. In a Session Manager shell on the sensor: `sudo systemctl stop hp-fluent-bit`.
   Note the time.
2. Within 15 minutes, `hp-sensor-<code>-heartbeat` is **In alarm** and an email
   arrives.
3. `sudo systemctl start hp-fluent-bit`. About 2 minutes later the first
   heartbeat clears it, and a second email says so. Lines Cowrie wrote in the
   meantime are shipped then, so nothing is lost (unless the stop spanned
   00:00 UTC).

**Expected plan, first time:** 12 to add (10 error alarms, `hp-workflow-failed`,
`hp-raw-events-stuck`). Once those exist, adding a Lambda is 1 to add.

**Cost:** 14 alarm metrics (`hp-workflow-failed` watches 2). The free tier
covers 10 per account, and the dead-letter alarm is already 1, so about $0.50
a month.
The heartbeat PR: `hub/monitoring` 6 to add (3 rules, 3 alarms), and
`hub/ingestion` 1 to change (the bucket notification).

**Cost:** 16 alarm metrics (`hp-workflow-failed` watches 2). The free tier
covers 10 per account, and the dead-letter alarm is already 1, so about $0.70
a month. The heartbeats' S3 events on EventBridge add about $0.30 (about
300,000 a month at $1 per million); the rules cost nothing.

**Teardown:** Terraform deletes the alarms and rules. Nothing here holds data.
