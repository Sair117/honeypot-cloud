# infra/live/hub/workflow

The analysis workflow and its Lambdas, owned by Member 2 (@ArhamKhalid1). Applied
by CI, like every stack under `infra/live/`. It grows with the schedule:

| Day | Adds |
|---|---|
| 5 | `hp-attack-rules`: ATT&CK tagging and unmatched-command counts ([`services/attack-rules`](../../../../services/attack-rules/README.md)) |
| 5 | `hp-reputation` and `hp-reputation-blacklist`: AbuseIPDB reputation with a 7-day cache and a daily blacklist ([`services/reputation`](../../../../services/reputation/README.md)) |
| 6 | `hp-scorer`: session and attacker scores, saved to `analysis` and hp-attackers ([`services/scorer`](../../../../services/scorer/README.md)) |
| 7 | `hp-decide` (save, blocklist, alert; [`services/decide`](../../../../services/decide/README.md)) and the Step Functions workflow `hp-workflow` that calls all four |

## hp-attack-rules

| Setting | Value |
|---|---|
| Runtime | `python3.13`, `arm64`, 256 MB, 60 s timeout |
| Reads | `hp-events` (`dynamodb:Query` only) |
| Writes | `hp-unmatched` (`PutItem` and `UpdateItem`, in transactions) |
| Logs | `/aws/lambda/hp-attack-rules`, kept 7 days |
| Invoked by | The workflow (Day 7). Nothing else triggers it |

Table names and ARNs come from the tables stack through
`terraform_remote_state`. CI applies stacks in alphabetical order, so
`workflow` always runs after `tables`, as the conventions require for a stack
that reads another's outputs.

**Run it by hand** (after merge, with a real session ID):

```sh
aws lambda invoke --function-name hp-attack-rules \
  --cli-binary-format raw-in-base64-out \
  --payload '{"session_id": "<id>", "src_ip": "<ip>"}' out.json
```

Don't print `out.json` raw in a terminal: the evidence is attacker text
(conventions.md, "Handling attacker data"). Open it in an editor.

## hp-scorer

| Setting | Value |
|---|---|
| Runtime | `python3.13`, `arm64`, 256 MB, 60 s timeout |
| Reads | `hp-sessions` (`GetItem`; `Query` on the `by-ip` index only) |
| Writes | `hp-sessions` (`UpdateItem` of `analysis`), `hp-attackers` (`GetItem` and `UpdateItem`, under a version lock) |
| Logs | `/aws/lambda/hp-scorer`, kept 7 days |
| Invoked by | The workflow (Day 7). Nothing else triggers it |

## hp-reputation and hp-reputation-blacklist

| Setting | Value |
|---|---|
| Runtime | `python3.13`, `arm64`, 256 MB; 30 s (lookup) and 300 s (blacklist) timeouts |
| Reads | Parameter Store `/hp/reputation/abuseipdb-key` (`GetParameter`, that one name only) |
| Reads and writes | `hp-reputation` (`GetItem`, `PutItem`, `BatchWriteItem`) |
| Calls out | `api.abuseipdb.com` over HTTPS |
| Logs | `/aws/lambda/hp-reputation` and `/aws/lambda/hp-reputation-blacklist`, kept 7 days |
| Invoked by | The workflow (`hp-reputation`); the daily 01:00 UTC schedule (`hp-reputation-blacklist`) |

## hp-decide

| Setting | Value |
|---|---|
| Runtime | `python3.13`, `arm64`, 256 MB, 30 s timeout |
| Reads | `hp-sessions` (`GetItem`); Parameter Store `/hp/allowlist/team-ips` (`GetParameter`) |
| Writes | `hp-attackers` (`UpdateItem`, the `block_*` fields); the raw bucket's `enriched/` prefix (`PutObject`) |
| Invokes | `hp-alerter` (by name; skipped until Member 3 creates it) |
| Logs | `/aws/lambda/hp-decide`, kept 7 days |

## hp-workflow (Step Functions, Standard)

```
WaitForLateLogs (75 s)
  -> Enrich (parallel): Reputation || AttackRules
  -> Score
  -> Decide
```

- **Definition:** [`statemachine/workflow.asl.json`](statemachine/workflow.asl.json),
  filled in by `templatefile` with the four functions' ARNs. AWS's
  `ValidateStateMachineDefinition` accepts it.
- **Retries:** every task retries Lambda's own transient errors (6 tries,
  from 2 s, doubling). `Score` also retries `SessionNotFound` and
  `ConcurrentUpdate`; `Decide` retries `SessionNotFound`. Anything else
  fails the execution, and the failure is visible in the console.
- **Time limit:** 15 minutes per execution.
- **Role `hp-workflow`:** `lambda:InvokeFunction` on the four functions only.
- **No CloudWatch execution logs or X-Ray**, to save cost: a Standard
  workflow keeps every execution's full history for 90 days.

### Starting it (Member 1's parser)

Per data contract section 4: when `cowrie.session.closed` arrives and the
session passes the gate, start one execution **named after the session ID**,
with the start input:

```python
sfn.start_execution(
    stateMachineArn=STATE_MACHINE_ARN,   # this stack's state_machine_arn output
    name=session_id,                     # "euw1-3f9a1c2b7d4e"
    input=json.dumps({"session_id": ..., "sensor": ..., "src_ip": ...,
                      "closed_at": ..., "schema_version": 1}),
)
```

Catch `ExecutionAlreadyExists`: it means the session was already started,
so there's nothing to do. The parser's role needs `states:StartExecution`
on `state_machine_arn`. The sweeper starts swept sessions the same way.

### Test

`tests/test_workflow.py` runs the definition itself with a small
interpreter (Wait, Parallel, Task; Parameters, ResultSelector, ResultPath,
OutputPath) and the **real** handlers of all four functions, against moto.
So each step's output is checked against what the next step reads:

```sh
python -m pytest infra/live/hub/workflow/tests
```
