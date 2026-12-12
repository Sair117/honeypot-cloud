# services/summarize: `hp-summarize`

A short AI summary of each analysed session, for display only (Member 3).
Deployed by [`infra/live/hub/summarize`](../../infra/live/hub/summarize/README.md).

When an `hp-workflow` run succeeds, EventBridge invokes it with the run's
status-change event. The run's name is the session ID
([data contract](../../docs/data-contract.md#4-workflow-start-parser--step-functions),
section 4), and the scorer has already written the session's `analysis`.

| Step | What | If it fails |
|---|---|---|
| **Read** | `GetItem` on `hp-sessions` (consistent read) | No item, no `analysis`, or already a summary of this analysis from this prompt version: it stops, without calling the model |
| **Build** | The model's input: the analysis (score, breakdown, reputation, techniques with their evidence) and the session's counts, region, country and network. **Never** the source IP, raw logs or events | - |
| **Ask** | One Bedrock `Converse` call to Amazon Nova 2 Lite (`us.amazon.nova-2-lite-v1:0`), at most 200 output tokens, temperature 0.2 | Bedrock errors raise after 3 tries (adaptive retry), then Lambda retries twice. `hp-summarize-errors` fires |
| **Tidy** | One paragraph; no markup or invisible characters; links, IPs and host names defanged; at most 600 characters | A filtered or empty answer saves nothing |
| **Save** | `ai_summary` on the session, only if `analysis.analysed_at` is still the one it summarised | A changed analysis: nothing saved |

It writes only `ai_summary` (data contract, section 5):

```json
"ai_summary": {
  "text": "The attacker logged in after 4 attempts, downloaded a script and added an SSH key (T1105, T1098.004). This likely aims at keeping access.",
  "model": "us.amazon.nova-2-lite-v1:0",
  "prompt_version": 1,
  "analysed_at": "2026-12-01T08:18:12.100000Z",
  "generated_at": "2026-12-01T08:18:20.512000Z"
}
```

Its logs hold the session ID, the outcome and the token counts, never
attacker text or the model's answer.

## Attacker text and the model

The session's evidence commands and SSH client string were written by the
attacker, and some attackers write text aimed at AI. So:

- **Less to work with.** Before the model sees them, attacker strings are
  made one line, cut at 200 characters (80 for the client string), and every
  IP address, URL host and host name becomes `<IP>` or `<HOST>`. The model
  can't repeat an address it never saw.
- **Data, not instructions.** The session is JSON between `<session>` tags,
  and the system prompt says those strings are untrusted, never to be
  followed or copied.
- **The answer is checked anyway.** It's tidied like attacker text (above)
  before it's saved.
- **Display-only.** Nothing reads `ai_summary` to decide anything: not the
  score, the blocklist or the alerts. Grafana shows it in a table cell (plain
  text) titled "AI-generated, may be wrong", above the techniques and events
  it came from.

The worst a successful injection can do is a wrong or odd summary in one
Grafana row.

## Cost

Each summary is one call: about 1,000 input and 100 output tokens, so about
$0.0006 at Nova 2 Lite's on-demand price ($0.30 per million input tokens,
$2.50 per million output). 1,000 analysed sessions cost about $0.60. The hub
has had 2 to 28 analysed sessions a day.

## Redoing summaries

- **One session** (a demo, or a backfill of sessions analysed before
  `hp-summarize` existed): invoke the function with
  `{"session_id": "<id>"}`, for example from the Lambda console's **Test**
  tab.
- **After a prompt change:** raise `PROMPT_VERSION`. Old summaries stay until
  each session is summarised again.

## Tests

```sh
pytest services/summarize
```

moto for DynamoDB and a fake Bedrock client: the event gives a saved summary
with only `ai_summary` written; the call caps tokens; repeats, unanalysed and
missing sessions make no call; a changed analysis isn't overwritten; the
model never sees the source IP or any address; hostile strings are cut and
flattened; the answer is tidied and cut at a word.
