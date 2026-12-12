# infra/live/hub/summarize

AI session summaries. Account A, us-east-1. Owner: Member 3 (@Sair117).

| What | Why |
|---|---|
| Lambda `hp-summarize` ([`services/summarize`](../../../../services/summarize/README.md)) | Asks Amazon Nova 2 Lite for a short summary of each analysed session and saves it as `hp-sessions.ai_summary`, for Grafana only |
| EventBridge rule `hp-workflow-succeeded` | Invokes it when an `hp-workflow` run succeeds. Standard workflows send their status changes to the default bus, so `hp-workflow` itself doesn't change |
| Role `hp-summarize` | Its logs; `GetItem` and `UpdateItem` on `hp-sessions`; `bedrock:InvokeModel` on the US Nova 2 Lite inference profile, and on the model in that profile's three Regions only through it |

**Why its own stack:** it isn't part of the analysis (Member 2's
`hub/workflow`), and nothing in the analysis waits for it. It sorts before
`hub/tables` and `hub/workflow`, so it builds their ARNs from names instead
of reading their state. **Don't rename `hp-sessions` or `hp-workflow`.**

**Bedrock access:** Amazon's own models need no Marketplace subscription,
and the hub's Nova 2 Lite access shows as authorized. Nothing to switch on.
The US inference profile can serve a request from us-east-1, us-east-2 or
us-west-2, so a session's analysis (never its IP or raw logs) may be
processed in any of the three.

**Reserved concurrency 1:** a burst of finished sessions waits in Lambda's
queue (up to 6 hours) instead of hitting Bedrock all at once.

**Expected plan, first time:** 8 to add (log group, role, role policy,
function, retry settings, rule, target, invoke permission; the zip is a data
source). `hub/monitoring` adds `hp-summarize-errors`.

**After the deploy:**

1. Check it on a new session: the Grafana row **AI summary** fills in a few
   seconds after the session's analysis.
2. Backfill older analysed sessions if wanted: invoke `hp-summarize` with
   `{"session_id": "<id>"}` (Lambda console, **Test** tab).

**Cost:** about $0.0006 a summary (see the service README); Lambda and
EventBridge stay in the free tier.

**Teardown:** Terraform deletes everything. Summaries already saved stay on
the sessions until `hp-sessions` goes.
