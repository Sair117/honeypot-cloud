# infra/live/hub/workflow

The analysis workflow and its Lambdas, owned by Member 2 (@ArhamKhalid1). Applied
by CI, like every stack under `infra/live/`. It grows with the schedule:

| Day | Adds |
|---|---|
| 5 | `hp-attack-rules`: ATT&CK tagging and unmatched-command counts ([`services/attack-rules`](../../../../services/attack-rules/README.md)) |
| 5 | `hp-reputation` and `hp-reputation-blacklist`: AbuseIPDB reputation with a 7-day cache and a daily blacklist ([`services/reputation`](../../../../services/reputation/README.md)) |
| 6 | `hp-scorer`: session and attacker scores, saved to `analysis` and hp-attackers ([`services/scorer`](../../../../services/scorer/README.md)) |
| 7 | The Step Functions workflow that calls them (to come) |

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
