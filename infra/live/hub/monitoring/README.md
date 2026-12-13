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

The 11 Lambdas: `hp-parser`, `hp-sweeper`, `hp-attack-rules`, `hp-scorer`,
`hp-reputation`, `hp-decide`, `hp-reputation-blacklist`, `hp-geoip-update`,
`hp-alerter`, `hp-summarize`, `hp-trail-watcher`. **A new Lambda needs its name added to `functions` in
`alarms.tf`.**

The dead-letter queue's alarm (`hp-raw-events-dlq-depth`) stays next to its
queue, in [`hub/ingestion`](../ingestion/README.md).

**Why 2 hours for "stuck":** after PR #48, a message the parser keeps failing
reaches the dead-letter queue within about 90 minutes (5 tries × 1080 s). Past
2 hours, the parser isn't retrying; it isn't running.

**Not here yet:** the sensor heartbeat (plan.md step 11). The break-out alarms
on the sensors' traffic live with the sensors (`infra/modules/sensor`, #53).

## Order

Alarms watch metrics by name, so this stack doesn't need the functions, the
workflow or the queue to exist: it can apply before the stacks that make them.
It only needs `hp-ops`, and `alerts` sorts first.

## Test it

After the first apply, with your email subscribed to `hp-ops`:

1. **Lambda** > `hp-attack-rules` > **Test**. Make a test event with `{}` as its
   body and run it. It fails straight away with `Invalid session_id`, before
   it reads or writes anything.
2. Within about 5 minutes, **CloudWatch** > **Alarms** shows
   `hp-attack-rules-errors` in **In alarm**, and an email arrives.
3. About 5 minutes later it's back to **OK**, and a second email says so.

That checks the whole route: metric, alarm, topic policy, subscription.

**Expected plan, first time:** 12 to add (10 error alarms, `hp-workflow-failed`,
`hp-raw-events-stuck`). Once those exist, adding a Lambda is 1 to add.

**Cost:** 14 alarm metrics (`hp-workflow-failed` watches 2). The free tier
covers 10 per account, and the dead-letter alarm is already 1, so about $0.50
a month.

**Teardown:** Terraform deletes the alarms. Nothing here holds data.
