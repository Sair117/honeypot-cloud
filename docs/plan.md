# Project plan

The public summary of our final proposal (v2). The full proposal, including the
sensor persona details and the account IDs, is shared privately within the
team. **This file must never contain those private values**
(see [conventions](conventions.md#secrets-and-private-values)).

**Day 1 was 2026-11-29.** The timeline is 10 working days.

## What we're building

A multi-region SSH honeypot on AWS that turns raw attack logs into scored,
explainable threat intelligence, at low cost.

**Research question:** can such a platform score attackers in a way we can
explain, and do attack patterns differ between geographic regions?

**Objectives:**
1. Identical, hardened sensors in 3 regions, from one reusable Terraform module.
2. No lost logs: a queue buffer, a dead-letter queue and a sensor heartbeat check.
3. Each session automatically gets a location, IP reputation and MITRE ATT&CK
   labels, plus the evidence for each label.
4. Rule-based 0–100 scores for each session and each attacker.
5. A Grafana dashboard, and an email alert when a high-risk attacker appears.
6. A blocklist feed of high-risk IPs, with a reason and an expiry for each.
7. Approval-gated CI/CD: build, test, security scan, deploy.
8. A comparison of attack behaviour across regions, with the rules' coverage %.

## Architecture

### Accounts (hub and spoke)

| Account | Owner | Hosts | Region |
|---|---|---|---|
| A: hub | Member 3 (@Sair117) | Terraform state, OIDC roles, raw/enriched S3, SQS, Lambdas, Step Functions, DynamoDB, SNS, ECR, k3s (FastAPI + Grafana), CloudTrail | us-east-1 |
| B: spoke | Member 1 (@mr-kraken2411) | 2 sensors | us-east-1, eu-west-1 |
| C: spoke | Member 2 (@ArhamKhalid1) | 1 sensor | ap-south-1 |

- **Data flows one way only:** logs go from the sensors into the hub. The hub
  never connects to a sensor.
- **The hub runs nothing attackers can reach.** If a sensor is taken over, the
  attacker can only write log files into that sensor's own S3 folder.

### Access roles

| Role | Lives in | Used by | Can do |
|---|---|---|---|
| `hp-team` | A | Teammates' IAM users in B and C (with MFA) | Read everything, run `terraform plan`; start and stop the k3s nodes and open the Grafana-only tunnel |
| `gha-plan` | A | GitHub Actions, for PRs from this repo | Read-only, plus reading state |
| `gha-apply` | A | GitHub Actions, from `main` after `prod` approval | Deploy to the hub |
| `gha-images` | A | GitHub Actions, jobs on `main` | Push images to the project's ECR repositories, nothing else ([ADR-0003](adr/0003-container-images-scan-before-credentials.md)) |
| `hp-plan` | B, C | `gha-plan` only | Read-only, for `terraform plan` |
| `hp-deploy` | B, C | `gha-apply` only | Deploy the sensors |
| Sensor instance role | B, C | The sensor | Put logs in its own S3 folder and pull images from ECR, only from its own Elastic IP |
| k3s node role | A | Cluster nodes | Read the project's DynamoDB tables |

### How one attack session moves through the system (about 2 minutes)

1. **Trap:** Cowrie accepts SSH on port 22 and writes each event as one JSON line.
2. **Ship:** Fluent Bit uploads new lines about every minute to the hub's raw
   bucket, under `raw/<region>/<date>/`. It skips lines too long to handle
   instead of stopping.
3. **Queue:** each new S3 object sends a message to SQS. After 5 failed
   receives it moves to the DLQ, which raises an alarm. (5, not 3: a throttled
   Lambda still counts as a receive.)
4. **Parse:** the parser Lambda handles each line separately and truncates
   oversized fields. It writes one DynamoDB item per event (session ID +
   timestamp), so arrival order doesn't matter and a repeated write does no
   harm. It adds the GeoLite2 country for every session.
5. **Gate:** when `cowrie.session.closed` arrives, the parser writes a session
   summary. **Only sessions with a successful login or at least one command go on
   to analysis.** All others are just counted.
6. **Wait:** a Step Functions Standard workflow, named after the session ID so a
   duplicate start is ignored, waits 60–90 s for late log files.
7. **Enrich (in parallel):** AbuseIPDB reputation (cached for 7 days; the free
   top-10k blacklist is checked first; "unknown" when the quota runs out) and
   ATT&CK rule matching.
8. **Score:** the session score, then the attacker score for that IP.
9. **Save:** to DynamoDB for the API, and to the enriched S3 prefix. That
   prefix was meant for Athena, which was dropped on 2026-12-15 (see the key
   decisions): nothing reads it today.
10. **Decide:** if the attacker score is ≥ 70, the IP goes on the blocklist with
    a reason and a 7-day expiry, and the team gets at most one email per IP per
    24 h.
11. **Show:** FastAPI serves precomputed results to Grafana. A heartbeat alarm
    fires if a sensor sends no heartbeat for 10 minutes (Fluent Bit writes one
    every minute, attacks or not). A sweeper closes sessions
    that never got a "closed" event.

### Scoring

**Session score (max 60):**

| Factor | Points |
|---|---|
| Successful login | 15 |
| ATT&CK techniques, weighted by severity | 25 |
| Malware download (wget/curl or upload) | 20 |

**Attacker score (max 100):**

| Factor | Points |
|---|---|
| Worst session score from this IP in the last 7 days | 60 |
| AbuseIPDB confidence × 0.3 ("unknown" = 0, and flagged) | 30 |
| 5 per extra sensor the same IP attacked | 10 |

Only the attacker score triggers alerts and the blocklist. The team's own IPs
are always allowed. Blocklist entries come only from verified sessions: the
event's sensor must match the S3 folder it was uploaded to.

**ATT&CK tagging** uses a plain list of rules (a pattern plus a technique ID),
not AI, because the attacker controls the input. Only the first 4 KB of each
command is checked, and CI rejects ReDoS-prone patterns. Commands that no rule
matches are normalized (IPs, URLs and file names become placeholders) and
counted in an `UnmatchedCommands` table. That gives us the coverage %:
matched commands ÷ all commands.

## Team and ownership

Each member owns one layer from start to finish, including its Terraform. Each
PR is reviewed by someone from a different area.

| Member | GitHub | Area |
|---|---|---|
| Member 1 | @mr-kraken2411 | Sensors and Ingestion (sensors in B and C, raw bucket, parser) |
| Member 2 | @ArhamKhalid1 | Threat Intelligence (tables, enrichment, ATT&CK rules, scoring, workflow) |
| Member 3 | @Sair117 | Platform and Response (repo, state, IAM, CI/CD, k3s, API, alerts, Grafana) |

## Schedule

| Milestone | Day | Means |
|---|---|---|
| **M1** | 1 | Foundations: repo, conventions, remote state, `hp-team`, data contract |
| **M2** | 3 | CI available to the team; 3 sensors live and the Day-3 proof tests passed |
| **M3** | 7 | The full flow works end to end (replay script → Grafana) |
| **M4** | 10 | Report, demo, teardown |

The sensors go live by Day 3, so real data piles up while the pipeline is built.
**Nothing optional starts before M3.**

### Member 1: Sensors and Ingestion

| Day | Task |
|---|---|
| 2 | Cowrie and Fluent Bit images: pinned versions, hardened config, persona *templates* |
| 3 | Sensor Terraform module: VPC, SG, Elastic IP, IMDS hop limit 1, standard credit mode, Docker hardening, firewall rules, host keys generated at boot |
| 3 | Raw S3 bucket in the hub (cross-account policy, versioning, lifecycle), **before** the sensors go live, so their first uploads land instead of failing and being quarantined |
| 3 | Deploy the 3 sensors and pass the Day-3 proof tests |
| 4 | S3 → SQS + DLQ |
| 4 | Log-replay script and synthetic-attack script (unblocks Member 2) |
| 6 | Parser Lambda: lines handled separately, one item per event, safe to run twice, geo, the gate, the stale-session sweeper |
| 9 | **Dropped on 2026-12-15 (Member 1):** Glue table with partition projection, saved Athena queries. No functional use: nothing reads them, and the dashboard and API use DynamoDB |

### Member 2: Threat Intelligence

| Day | Task |
|---|---|
| 2 | DynamoDB tables: events, sessions, attackers, reputation cache, unmatched commands |
| 4 | GeoLite2 module and Lambda layer (used by the parser) |
| 5 | Reputation Lambda: blacklist first, 7-day cache, backoff, "unknown" when the quota runs out |
| 5 | ATT&CK rules Lambda: saved evidence, 4 KB cap, unmatched counting, coverage % |
| 6 | Scorer Lambda: session score and attacker score |
| 7 | Step Functions workflow (wait → enrich → score → save → decide), blocklist from verified IPs only |
| 8 | pytest unit tests on sample data, ReDoS check for every rule |

### Member 3: Platform and Response

| Day | Task |
|---|---|
| 1 | Repo and conventions, Terraform remote state, `hp-team` role |
| 2 | OIDC roles (`gha-plan`, `gha-apply`), spoke roles (`hp-plan`, `hp-deploy`), PR checks |
| 3 | Deploy pipeline (plan comment, approval-gated apply, images → Trivy → ECR), Parameter Store, CloudTrail, budgets and kill switches, push protection, GuardDuty |
| 4 | k3s: 2× t3.small, run only when needed, DHMC, NetworkPolicy, kubectl over SSM ([ADR-0007](adr/0007-k3s-cluster-on-two-t3-small-nodes.md)) |
| 6 | FastAPI (`/sessions`, `/sessions/{id}`, `/stats`, `/blocklist`, `/unmatched`): no table scans, 60 s cache, Helm chart |
| 7 | SNS email alerts (fixed subject, defanged, ≤ 1 per IP per day), CloudWatch alarms, heartbeat check |
| 9 | Grafana dashboards: world map, region comparison, top techniques, session detail, sensor health, unmatched commands |

### Everyone

- **Day 1:** agree the data contract (`docs/data-contract.md`).
- **Day 7:** end-to-end test.
- **Day 10:** report, demo, teardown.
- **Documents:** the incident runbook and the risk-acceptance ADR.

### After M3 (optional)

- **Team:** Bedrock (Nova) session summaries (display only; built by Member 3
  as `hp-summarize`, see the status table), malware hash lookup (files never
  run), browser session replay.
- **Member 3:** Argo CD, cosign + SBOM, a zero-downtime rollout test, nightly
  drift detection, a DR drill, CloudFront + WAF from the blocklist, and
  AI-suggested detection rules as PRs (with Member 2).

## Key decisions (and why)

| Decision | Why |
|---|---|
| GitHub Actions + OIDC, not CodePipeline | Free for public repos, and no long-lived AWS keys stored in GitHub |
| k3s on 2× t3.small, not EKS, running only when needed | EKS costs about $73/month for the control plane alone; the Free plan can't launch t3.medium; our images are x86_64 only, so not t4g. Each node stops itself 6 hours after boot ([ADR-0007](adr/0007-k3s-cluster-on-two-t3-small-nodes.md)) |
| Grafana (Infinity → FastAPI), no custom front end | Grafana covers the dashboards; a custom UI must justify itself |
| Three accounts | Spreads the cost across everyone's credits and keeps attacker-facing machines out of the hub |
| Custom Cowrie `userdb.txt` | The default accepts almost any password, so "successful login" would mean nothing |
| Egress limited to 80/443, no VPC endpoints | Interface endpoints cost about $7.30/month each; the real relay risk is Cowrie's wget/curl/nc, which are rate-capped |
| Analysis only for sessions with a login or command | Saves money and AbuseIPDB quota (1,000 lookups/day) |
| Step Functions Standard, named after the session ID | Duplicate starts are ignored, and Wait states are free. Switch to Express if more than about 2,000 analysed sessions a day |
| Email alerts only | SMS costs money and needs verified numbers on new accounts |
| AI session summaries: Nova 2 Lite on Bedrock, after the workflow, display-only | Amazon's models need no Marketplace subscription (Claude does, and the Free plan can't), and Nova 2 Lite costs about $0.0006 a summary. A separate Lambda on the workflow's success event leaves the analysis untouched and can't slow or fail it. Only analysed sessions, from the analysis and counts, never the source IP or raw logs. Nothing scores, blocks or alerts on the output, so a prompt injection can only make one summary wrong |
| ~~Glue table with partition projection~~ **Dropped on 2026-12-15**: no Glue or Athena | It was only an extra: nothing reads it, because the dashboard and API use DynamoDB (through `hp-api`), so it had no functional use. The core pipeline is unchanged |
| No GuardDuty; alerts read from CloudTrail | The Free plan doesn't offer GuardDuty, and the Paid plan is on the never-use list ([ADR-0006](adr/0006-account-guardrails-on-the-free-plan.md)) |

## Security controls (owner, due day)

- **Cowrie** (M1, Day 3): version ≥ 3.1.5 pinned by digest. Downloads capped at
  10 MB; `ttylog_min_free` about 1 GB; nc can't connect; wget/curl at 3 per
  60 s; `forward_redirect` and `forward_tunnel` off; Telnet off; SFTP/SCP
  under the same caps.
- **Container and host** (M1, Day 3): `--cap-drop ALL`, `no-new-privileges`,
  `--read-only`, memory and pids limits. The Docker socket is never mounted.
  Log rotation, a swap file, `dnf upgrade` at boot. `DOCKER-USER` firewall
  blocks IMDS and private ranges, with per-destination and overall caps on
  80/443. IMDS hop limit 1. Fluent Bit ≥ 4.2 with `skip_long_lines` and a
  read-only log mount.
- **Network** (M1 + M3, Days 3–4): sensor SG allows inbound 22 and outbound
  80/443 only. k3s takes no inbound traffic from the internet; kubectl runs in
  a Session Manager shell on the server, and Grafana over an SSM port-forward.
- **Credentials** (M3, Days 2–3): SSM through DHMC, not
  `AmazonSSMManagedInstanceCore`, so instance roles can't read Parameter Store,
  except each sensor's own `/hp/sensor/<code>/` values. Read-only CI roles
  and `hp-team` can't read any `/hp/` value ([ADR-0004](adr/0004-sensor-secrets-github-to-parameter-store.md),
  [ADR-0005](adr/0005-hub-secrets-same-route.md)).
  Sensor credentials only work from the sensor's own Elastic IP. Separate plan
  and deploy roles. OIDC `sub` pinned to this repo. Every action SHA-pinned; no
  `pull_request_target`.
- **Data path** (all, Day 7): lines parsed separately, writes safe to repeat,
  the 4 KB regex cap, a ReDoS check in CI. Grafana shows attacker text in table
  panels only. Alerts have a fixed subject, a truncated body and defanged
  links, with control and bidi characters removed; only `hp-alerter` may
  publish to their topic. AI output is display-only: the model sees no IPs,
  raw logs or events, attacker strings reach it cut short with addresses
  replaced, its answer is tidied and defanged, and Grafana labels it
  "AI-generated, may be wrong".
- **Cost** (all, Day 3): the analysis gate, at most 2 concurrent parser runs,
  with 5 reserved. Budgets at $30/$60/$90 with credits excluded. A Budgets
  action stops the instances at $40 (spokes) or $60 (hub)
  ([ADR-0006](adr/0006-account-guardrails-on-the-free-plan.md)). 7-day log
  retention.
- **Cluster** (M3, Days 6–9): a NetworkPolicy lets only the API's pods reach
  IMDS. Current Grafana and Infinity versions, Infinity allowed to call the
  API only. Visitors are read-only Viewers without a login; the gate is the
  Grafana-only Session Manager tunnel, which only admins and `hp-team` can
  open (no shell, no other port). Editing needs the `admin` login.
- **Detection** (M3, Days 3–7): CloudTrail in each account, delivering to the
  hub. No GuardDuty: the Free plan doesn't offer it, so a hub Lambda reads the
  trail files and alerts on a short list of events instead
  ([ADR-0006](adr/0006-account-guardrails-on-the-free-plan.md)). Alarms for
  DLQ depth, Lambda errors, failed workflows and the sensor heartbeat. VPC
  flow logs on each sensor, with alarms for outbound connections the security
  group refused and for unusual outbound volume: signs of a break-out from
  Cowrie onto the host.
- **People** (all, Day 1): MFA for everyone, no root, no long-lived keys.
  Never replay sessions or `cat` attacker files in a terminal.

**Day-3 proof tests** (must all pass before go-live):
1. From inside the Cowrie container: IMDS, private IPs and outbound port 22
   are all unreachable.
2. The sensor's credentials, used from a laptop, are denied.
3. A 100 KB log line doesn't stop Fluent Bit.
4. A 50 MB download is refused.
5. `ssh -V` matches the SSH banner.

**Persona:** each sensor poses as an ordinary Debian server on AWS. The repo
holds **templates only**. The real values and canary tokens are GitHub
Environment secrets. The approved deploy copies them to Parameter Store in the
sensor's account, and the sensor reads them at boot
([ADR-0004](adr/0004-sensor-secrets-github-to-parameter-store.md)). Never plant real AWS keys as bait.

## Cost guardrails

The target is about $35–40 in total (hub ≈ $20–25, B ≈ $9–10, C ≈ $5), out of
roughly $357 in team credits.

**Never use:** NAT Gateway, EKS, ALB, interface VPC endpoints, Secrets Manager,
customer-managed KMS keys, SMS, or the AWS Paid plan. Free-plan accounts can
only launch free-tier-eligible instance types.

## Done means

1. The Day-3 proof tests pass.
2. The replay script and a real SSH attack (from a phone hotspot) both reach
   Grafana within 2 minutes.
3. A PR with a deliberate Checkov failure, and an image with a HIGH CVE, are
   both blocked.
4. A merge waits for approval, then applies.
5. A test alert arrives, and only once per IP per 24 h.
6. `/blocklist` returns a reason and an expiry for each IP, and never a team IP.
7. Stopping Fluent Bit on a sensor raises the heartbeat alarm within 15 minutes.
8. After teardown, nothing billable is left in any account.

## Status

| Date | Done |
|---|---|
| 2026-11-29 (Day 1) | Repo public, teammates invited. `docs/conventions.md` written. `bootstrap/hub` applied: state bucket live (versioned, encrypted, TLS-only, native locking) with its own state migrated in. `hp-team` role created; it trusts Member 2's account so far, and Member 1's account will be added once the ID is sent. GitHub: `protect-main` ruleset (PR + 1 approval, squash only, linear history), secret scanning with push protection, Dependabot alerts. Data contract drafted for the Day 1 meeting. Q1 decided (B: Member 1, C: Member 2), and Member 1's data contract points are settled. |
| Day 2 (M1; done early, on 2026-11-29) | Cowrie sensor image: `cowrie/cowrie:3.1.8` pinned by digest, hardened `cowrie.cfg` (10 MB download/SFTP/SCP cap, `ttylog_min_free`, nc blocked, wget/curl 3 per 60 s per host, AES-CTR/SHA-2 only, Telnet and forward relays off), persona and `userdb.txt` templates with fake values only. Tested locally: login, event types, proof test 5 (banner matches `ssh -V`). Fluent Bit image: `fluent/fluent-bit:5.2.1` pinned by digest, non-root, YAML config, tail → S3 `raw/<sensor>/<YYYY-MM-DD>/<HHMMSS>-<uuid>.jsonl.gz` as raw `{"log": ...}` lines, offsets DB and filesystem buffer, read-only log mount. Tested locally: records wrapped as `{"log": ...}`, proof test 3 (100 KB line skipped, next line delivered), restart neither loses nor repeats lines. |
| Day 2 (M3, on 2026-11-29) | Data contract draft merged (PR #1; section 10 still to agree). GitHub OIDC provider, `gha-plan` and `gha-apply` applied in the hub (PR #2); guardrails checked with the IAM policy simulator. `hp-team` trusts both spoke accounts and also accepts Identity Center sign-ins (PR #3). `bootstrap/member-account` (`hp-plan`, `hp-deploy`) ready for the spoke owners to apply (B: us-east-1, eu-west-1; C: ap-south-1). |
| Day 3 (M1, 2026-11-30) | Raw log bucket stack `infra/live/hub/ingestion` (merged as #12): versioned, SSE-S3, BucketOwnerEnforced, Block Public Access, HTTPS only, `prevent_destroy`, 45-day retention; each sensor role may only `PutObject` under `raw/<its code>/`. Q7: go-live cleared by the instructor. |
| Day 3 (M1, 2026-11-30, Cowrie bump) | Cowrie 3.1.8 → **3.1.10** (pinned by digest, same uid 999, paths and env-var overrides; all our `cowrie.cfg` settings still exist), to clear base-image findings from the first CI scan (#11). Re-tested locally: login, event IDs, proof test 5 (banner = `ssh -V`), Fluent Bit records still `{"log": ...}`.. Scan: the bump fixed all 14 Kerberos CVEs; `CVE-2026-106435` (pymongo, cowrie) and `CVE-2026-124851` (zstd, fluent-bit) are in `.trivyignore` until **2026-12-14** and must be looked at again by then (#13). |
| Day 3 (M1, 2026-11-30, sensor module B1) | `infra/modules/sensor` part 1 (merged as #15, builds nothing on its own): VPC/subnet/IGW, SG (in 22, out 80/443, no admin SSH), EIP on the network card before boot, role `hp-sensor-<code>` (own S3 prefix + ECR pull, only from its EIP, no SSM managed policy), t3.micro standard credits, IMDSv2 hop 1, encrypted root. `validate` and `terraform test` pass. Boot script next (B2). |
| Day 3 (M3, 2026-11-30, SSM Default Host Management) | `infra/modules/ssm-default-host` and the first spoke stack (merged as #17): role `hp-ssm-default-host` with `AmazonSSMManagedEC2InstanceDefaultPolicy`, turned on in the hub (us-east-1, for k3s) and in B (us-east-1, eu-west-1), so admins reach the sensors through Session Manager with no SSH port and no SSM management permissions on `hp-sensor-<code>` (it may still read its own secrets, ADR-0004). Account C's stack follows once C is bootstrapped. |
| Day 3 (M1, 2026-11-30, sensor module B2) | Sensor boot script (merged as #18): `dnf upgrade`, swap, Docker log rotation, sshd off, ECR pull by `tree-` tag, `DOCKER-USER` firewall (no IMDS/private ranges, only Amazon DNS, 80/443 capped 3/min per host and 20/min overall), hardened Cowrie and Fluent Bit systemd units (same flags as `compose.yaml`), 3-day log prune. Per ADR-0004 the role may read only `/hp/sensor/<code>/*`, and `hp-secrets` fetches the persona and login rules into `/run/hp/` at every start and keeps Cowrie down if they're missing or unsafe. After review (#18): containers can't reach the host itself (`HP-INPUT`), subnet in a zone with t3.micro, `dnf upgrade` retried, faster internet wait. `terraform test` 6/6, shellcheck clean, fail-closed cases and firewall re-runs tested. |
| Day 3 (M3, 2026-11-30, sensor secrets) | ADR-0004 built (PR #19, open): `sensor-secrets.sh` (`sync` in the approved apply job before Terraform: checks each sensor's persona and login rules, then writes `/hp/sensor/<code>/...` only when changed; `check` for owners locally), and the read denies: hub `gha-plan` now also blocks `GetParameterHistory`, path queries on `/` and `/hp`, and decrypting through SSM; spoke `hp-plan` gets the same. Tested with the IAM policy simulator, and the script with a fake AWS CLI (no value in any command line or log). |
| Day 3 (M1, 2026-11-30, Account B sensors) | `infra/live/spoke-b/sensors` (merged as #20): sensors `use1` (us-east-1) and `euw1` (eu-west-1) from the sensor module, one provider alias per region through `hp-plan`/`hp-deploy`, hub outputs via `terraform_remote_state`. Account C (`aps1`) waits for its bootstrap. Spoke planning settled: CI's plan comment is the plan. |
| Day 3 (M3, 2026-11-30, account C) | Account C bootstrapped by Member 2 (`hp-plan` with the `no-secrets` deny from the first apply). `infra/live/spoke-c/platform` (merged as #23): SSM Default Host Management in ap-south-1, the first CI stack in C, ready for sensor `aps1`. Sensors `use1` and `euw1` are live (#20, #21); their first logs reached `raw/use1/` and `raw/euw1/` 16 and 19 minutes after port 22 opened. |
| Day 2 (M2, 2026-11-30, DynamoDB tables) | `infra/live/hub/tables` (merged as #22): the five tables from data contract section 5 (`hp-events`, `hp-sessions`, `hp-attackers`, `hp-reputation`, `hp-unmatched`), on-demand, with their indexes and TTLs (events 30 days, reputation 7 days, as proposed in section 10). Index projections hold only what each reader needs; see the stack's README. |
| Day 3 (M1, 2026-12-01, proof tests B) | All 5 Day-3 proof tests **pass on both live sensors** in Account B, `use1` and `euw1` (10/10), run through Session Manager and from a laptop; commands in [`sensor/README.md`](../sensor/README.md#proof-tests-on-a-real-sensor). **1** From Cowrie's network namespace, IMDS, VPC private IPs, outbound 22, the host's own IP on 22 and the `docker0` gateway on 22 all time out; HTTPS out still works. **2** The sensor role's credentials are valid from a laptop but `PutObject` to `raw/<code>/` is `AccessDenied` (EIP-only); Fluent Bit's uploads keep arriving. **3** A 100 KB line is skipped with a warning, Fluent Bit stays up, and the next line reaches S3. **4** A 100 MB `wget` in the honeypot is refused: no `cowrie.session.file_download` event of any kind and no file over 10 MB. In Cowrie 3.1.10 that is the size-limit path (it logs "exceeds file size limit" with no event ID; a network failure would log `.failed`). **5** The SSH banner matches `ssh -V`. `aps1` (Account C) is tested by Member 2 once it's live. |
| Day 3 (M1, 2026-12-01, Account C sensor) | `infra/live/spoke-c/sensors` (merged as #25): sensor `aps1` (ap-south-1) from the sensor module, through `hp-plan`/`hp-deploy` in C, hub outputs via `terraform_remote_state`, applied after `spoke-c/platform`. `SENSOR_APS1_*` stored in `prod` before the merge, so it doesn't boot dark. Member 2 runs its proof tests (only C's owner has Session Manager there). Brings the count to 3 sensors (milestone M2). |
| Day 5 (M2, 2026-12-04, ATT&CK rules) | `services/attack-rules` + `infra/live/hub/workflow` (merged as #27): Lambda `hp-attack-rules`. 22 command rules + 2 event rules (brute force at 5+ failed logins, valid accounts), one per technique, each with evidence (first matching command, 256 chars). Only the first 4 KB of a command is matched; every pattern has no nested unbounded repeats, checked statically and by timing on hostile input. Unmatched commands are normalized and counted per session and per distinct IP in `hp-unmatched`, plus coverage totals; every count is retry-safe (marker + update in one transaction). Severity points proposed: low 2, medium 5, high 10, capped at 25. 124 pytest tests; ruff and Bandit clean; plan through `hp-team`: 4 to add. |
| Day 6 (M2, 2026-12-04, scorer) | `services/scorer` + `infra/live/hub/workflow` (merged as #28, on top of the ATT&CK PR): Lambda `hp-scorer`. Session score (login 15, techniques ≤ 25, malware 20) and attacker score (worst session from this IP in 7 days ≤ 60, AbuseIPDB × 0.3 ≤ 30 with "unknown" = 0, 5 per extra sensor ≤ 10), exactly as in the plan; the plan's worked example (55 → 85) is a test. Writes the session's `analysis` and the IP's hp-attackers item (never the `block_*` fields), recomputed from the tables each time so retries are harmless. 37 pytest tests; ruff and Bandit clean; plan through `hp-team`: 8 to add (with `hp-attack-rules`). |
| Day 6 (M2, 2026-12-04, review fixes) | From @Sair117's reviews. **#26:** a failed GeoLite2 load is retried after 5 minutes instead of being cached for a day. **#27:** the T1070.003 `.bash_history` pattern was quadratic (26 ms on 4 KB of `>`; enough hostile commands could time out every retry); now bounded. A new test times every pattern on 1 KB and 4 KB of hostile input and fails above 8× growth. T1078 is still tagged but adds 0 points (the login already scores 15). **#28:** the attacker item is written under an optimistic lock (`version`), merging the stored worst session, sensors and count, so two sessions from one IP scored together can't overwrite each other; the history keeps the newest 1,000 sessions. |
| Day 6 (M2, 2026-12-05, #28 follow-up) | From @Sair117's re-reviews: the scorer no longer merges the attacker item's stored sensors and session count, only its worst session (by its stored start time) and `last_seen`. The stored list has no per-sensor times, so an IP that kept coming back kept sensors from more than 7 days ago: all 3 sensors on day 0, only `use1` on days 6 and 12, gave 10 multi-sensor points and 4 sessions on day 12 instead of 0 and 2. Merging only from an item scored in the last 10 minutes still failed for an IP scored that often. Nothing is lost by dropping it: the parser writes every session's item 60–90 s before scoring, so the history already holds its sensor. Both cases are tests; 53 pytest tests. |
| Day 4 (M2, 2026-12-04, GeoLite2) | `infra/live/hub/geo` (merged as #26): layer `hp-geo` (`hp_geo.lookup(ip)` returns the contract's `geo` dict and never raises; pure-Python `maxminddb` 3.3.0 vendored), a private GeoIP bucket, and `hp-geoip-update`, which weekly downloads GeoLite2 City + ASN with the key from Parameter Store (`/hp/geoip/...`), checks the SHA-256 and database type, and uploads them. No database or key in git, CI or the layer. 29 pytest tests (moto, no network); ruff and Bandit clean; plan through `hp-team`: 14 to add. The parser attaches the layer and reads the bucket; see the stack's README. |
| Day 4 (M3, 2026-12-04, hub secrets) | ADR-0005 (merged as #29), answering Q6's "how": the hub's API keys take the sensors' route. `prod` secrets `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` → `hub-secrets.sh sync` in the approved deploy (after the sensors' step, before Terraform; groups all-or-none, format checks, writes only changes, never printed) → `SecureString` `/hp/geoip/account-id` and `/hp/geoip/license-key` in the hub. Gap closed: `hp-team` (`ReadOnlyAccess`) could read any hub `SecureString`; the simulator showed `GetParameter` and `GetParametersByPath /hp` allowed. `bootstrap/hub` adds its `no-secrets` deny (plan: 1 to add; simulator: every route `explicitDeny`, plans still work). |
| Day 5 (M2, 2026-12-05, reputation) | `services/reputation` + `infra/live/hub/workflow` (merged as #31): `hp-reputation` answers from the `hp-reputation` cache (7 days), else calls AbuseIPDB `/check`, else returns "unknown" (no key yet, quota used up, or API down; quota and API failures cached for 1 h). `hp-reputation-blacklist` copies AbuseIPDB's free top-10,000 blacklist into the same table daily at 01:00 UTC, so most attackers need no check. Never fails the workflow; key read at run time from `/hp/reputation/abuseipdb-key` and never logged. Needs one row in `hub-secrets.sh` for the key (@Sair117). 30 pytest tests; ruff and Bandit clean; local plan: 9 to add. |
| Day 4 (M3, 2026-12-05, hub secrets live) | ADR-0005 accepted and live: `bootstrap/hub` applied (`hp-team` can't read `/hp/*`; the simulator shows every read route `explicitDeny`), the MaxMind secrets stored, and the deploy wrote `/hp/geoip/*`. `hp-geoip-update`'s first run downloaded both editions. The first license key was 80 characters (one key's worth too many) and MaxMind answered 401, so `hub-secrets.sh` now refuses a value that is the same text twice, and MaxMind keys longer than 64 (merged as #30). Geo README setup points to ADR-0005; Q6 waits only on AbuseIPDB. |
| Day 7 (M2, 2026-12-05, workflow) | `services/decide` + `infra/live/hub/workflow` (merged as #33): Step Functions Standard `hp-workflow`: wait 75 s → reputation ∥ ATT&CK rules → scorer → decide, with retries on every task (and on `SessionNotFound`/`ConcurrentUpdate`). `hp-decide` writes the enriched record to `enriched/<day>/<session_id>.json` in the raw bucket, blocklists at attacker score ≥ 70 when verified and not on the team allowlist (`/hp/allowlist/team-ips`; repeat offenders' expiry moves forward), and invokes `hp-alerter` asynchronously (skipped until it exists). AWS validates the definition; a test runs it end to end with the real handlers of all four Lambdas against moto. 18 + 4 new tests; ruff and Bandit clean; local plan: 16 to add (with reputation). Needs: the parser to start it (Member 1), `hp-alerter` (Member 3), and `/hp/allowlist/team-ips` stored. |
| Day 5 (M3, 2026-12-05, AbuseIPDB key) | The reputation key takes ADR-0005's route: `hub-secrets.sh` gets a `reputation` group (`prod` secret `ABUSEIPDB_API_KEY` → `/hp/reputation/abuseipdb-key`; check: one key of 32 to 100 letters and digits, since AbuseIPDB publishes no format) and the workflow step its `env` line (merged as #32). Q6 decided. `hp-reputation` and `hp-reputation-blacklist` (PR #31) read it at run time; until it's written, lookups are "unknown". |
| Day 7 (M3, 2026-12-05, ECR for the cluster) | `infra/live/hub/ecr` (merged as #36): repositories `hp-api` and `hp-grafana` for the images k3s will run (`services/api`, `services/grafana`; same settings: immutable tags, scan on push, lifecycle). No spoke pull policy: only the hub's own k3s nodes pull them. They go first, in their own PR, because the merge that adds an image's folder pushes it before Terraform runs. |
| Day 7 (M3, 2026-12-05, PR checks) | `.github/workflows/checks.yml` (merged as #35): three checks on every PR, no AWS. **`checkov`** (Terraform, Dockerfiles, workflows, secrets; `.checkov.yaml`) fails the PR on any finding. Today's 3 findings got reasons: port 22 open to the world is the honeypot (CKV_AWS_24), an added zone would show as a subnet replacement in the plan (CKV_AWS_394), and no HEALTHCHECK in the sensor images, which systemd restarts (CKV_DOCKER_2, repo-wide, since editing a Dockerfile redeploys the sensors). **`python`** runs ruff, Bandit and every `tests/` folder's pytest suite on Python 3.13. **`terraform test`** runs each module's tests (sensor 6, ssm-default-host 3) with a mocked AWS provider, in a throwaway copy. Python tools install from hash-locked files (`.github/requirements/`, `--require-hashes`). All three become required status checks on `main` after the merge (done-means 3). |
| Day 6 (M3, 2026-12-05, FastAPI) | `services/api` (merged as #41): `hp-api`, the 5 endpoints of data contract section 9 + `/health` and `/docs`. Only `GetItem` and `Query` on keys and indexes (`by-day`, `blocked`, `by-score`, `by-count`), never `Scan`, every page loop capped; 60 s response cache; inputs checked (real dates, ID formats, bounded limits, a cursor must be the same day's page key); AWS errors become a plain 503. FastAPI's built-in OpenTelemetry is off in code. Image: Python 3.13 slim by digest + Debian security updates, hash-locked packages, pip removed, uid 10001; it passes the CI scan (the base alone failed it on an OpenSSL fix) and runs with a read-only root filesystem. 31 pytest tests (moto). The contract's `/stats` example window was 8 days for `days=7`; fixed. |
| Day 6 (M3, 2026-12-05, Helm chart) | `deploy/honeypot` (merged as #40): one chart for the k3s cluster, `hp-api` (2 replicas, one per node; PodDisruptionBudget; a new pod is ready before an old one stops, with a 5 s `preStop` pause) and `hp-grafana` (NodePort 30300 for the SSM tunnel; admin password generated once and kept, mounted as a file). Every container non-root, read-only root, no capabilities, `RuntimeDefault` seccomp, no service account token; namespace `honeypot` enforces Pod Security restricted. Default-deny network policies: only Grafana reaches the API, only the API reaches the metadata service (node role) and AWS on 443, Grafana has no internet. Images only from ECR by `tree-` tag; registry and tags set at install time. **Tested on a local 2-node k3s v1.36.7:** admission, the allow/deny matrix, the tunnel path from either node, one pod per node, and 0 failed requests in 4 rollouts (1 in 222 before the `preStop` pause). `.github/scripts/helm-checks.sh` (lint, render, guards, Checkov: 181 passed, 0 failed) runs in the `checkov` job of `checks.yml`, with Helm v4.3.2 pinned by SHA-256. |
| Day 4 (M3, 2026-12-06, k3s cluster) | [ADR-0007](adr/0007-k3s-cluster-on-two-t3-small-nodes.md) (proposed) + `infra/modules/k3s-cluster` + `infra/live/hub/k3s` (merged as #43): `hp-k3s-server` and `hp-k3s-agent` on t3.small (not t4g: our images are x86_64 only), own VPC, no inbound from outside the nodes' security group, HTTPS out only, Session Manager for shells and the Grafana tunnel. k3s v1.36.7, ECR credential provider and Helm pinned by SHA-256. Each node stops itself 6 hours after boot. Roles: pull the two images, `GetItem`/`Query` on the API's 4 tables; the join token goes server → `/hp/k3s/join-token` → agent, never through Terraform. **Deploys are pulled:** the approved apply writes `release.zip` (namespace, chart, registry and tags) to a bucket only `gha-apply` may write, and the server installs a new one within 5 minutes with rollback on failure; the terraform workflow now also runs for `deploy/`. Tested: module `terraform test` (7, each break caught), the node script's setup and token steps with stubs (21), `hp-k3s deploy` against a local 2-node k3s v1.36.7 with the real API image (14: install, upgrade, a refused release rolled back and not retried, a release changing mid-download, two runs at once), setup on Amazon Linux 2023 with the real downloads and checksums. Next: the hub's $60 kill switch for the nodes (after PR #38). |
| Day 3 (M3, 2026-12-05, CloudTrail) | [ADR-0006](adr/0006-account-guardrails-on-the-free-plan.md) (proposed): one trail per account into the hub, a budget kill switch with the instances it stops, and no GuardDuty (the hub's API answers `SubscriptionRequiredException`: the Free plan doesn't offer it). Its first part (merged as #37): module `infra/modules/account-trail` (`hp-trail`: management events in every region, global services, log file validation; no data events, no CloudWatch Logs, no KMS key) and, in `infra/live/hub/platform`, the bucket `hp-cloudtrail-<suffix>` (versioned, SSE-S3, ACLs off, HTTPS only, `prevent_destroy`, 90 days) whose policy lets each account's trail add files only under its own `AWSLogs/<account>/`, plus the hub's trail. `terraform test` 2/2; Checkov clean; local plan: 8 to add. B's and C's trails follow once the bucket exists; the alert budgets ($30/$60/$90) are already in the hub's console. |
| Day 3 (M3, 2026-12-05, kill switch) | ADR-0006's budget kill switch (merged as #38). Module `infra/modules/kill-switch`: budget `hp-kill-switch` (monthly, actual cost without credits or refunds, the same filter as the console budgets; `hp-ops` warned at 80 %) and one AWS Budgets action per region that **stops** the listed instances through SSM, automatically, at 100 %. Its role `hp-kill-switch` has AWS's managed `AWSBudgetsActions_RolePolicyForResourceAdministrationWithSSM` and trusts only Budgets for this account. Called from `spoke-b/sensors` ($40: `use1`, `euw1`) and `spoke-c/sensors` ($40: `aps1`), because an action names instance IDs and a sensor gets a new one whenever its image changes; the hub's ($60, k3s nodes) comes with the k3s stack. Module `infra/modules/ops-topic`: SNS `hp-ops` in `spoke-b/platform` (us-east-1) and `spoke-c/platform` (ap-south-1), publishable by Budgets; each owner subscribes their own email in the console. `terraform test` 7/7 + 1/1; Checkov clean; the four stacks validate. |
| Day 4 (M1, 2026-12-06, S3 → SQS + replay/synthetic scripts) | `infra/live/hub/ingestion` (merged as #39 and applied): new raw objects (`raw/…*.jsonl.gz` only, never `enriched/`) notify the queue `hp-raw-events`; after 5 failed receives (not 3: a throttled Lambda still counts as a receive) a message moves to `hp-raw-events-dlq`. Both SSE-SQS and HTTPS only; the queue policy admits only S3, for this bucket and account; 360 s visibility, 4-day and 14-day retention. Alarm on DLQ depth, **without an action** until the hub has an SNS topic (Q9). `scripts/`: `synthetic_attack.py` (deterministic, 23 sessions in 19 `SYN`-marked objects, documentation IPs, expected scores checked against the real rules and scorer) and `replay.py` (S3-event messages for keys, without opening objects; opt-in `--upload`/`--send`, which `hp-team` can't use: run with hub admin credentials once a run is agreed, Q10). Self-tests, ruff and Checkov pass; the queue settings were checked with a throwaway mocked `terraform test`, and `replay.py`'s AWS calls against moto. The plan is CI's comment. Checked read-only on 2026-12-07: queue, redrive, notification filter and alarm as described, dead-letter queue empty. The hub's Lambda concurrency limit is 1,000: AWS raised it from 10 on request (Q12). |
| Day 6 (M1, 2026-12-07, parser) | `services/parser` + `infra/live/hub/parser` (merged as #45): Lambda `hp-parser` on `hp-raw-events` (batches of 5, partial failures, at most 2 runs, 5 reserved). One `hp-events` item per event; each session's summary and geo recomputed from its stored events, so repeats and late files change nothing; only the parser's fields are updated, so `analysis` survives; closed sessions with a login or a command start `hp-workflow`. Sensor from the key only; every line parsed on its own, within size limits; logs never hold attacker text. 48 pytest tests (moto), including every synthetic case checked against the real rules and scorer; ruff, Bandit, `validate` and a temporary mocked `terraform test` pass. The sweeper follows. |
| Day 3 + 4 (M3, 2026-12-09, guardrails done) | Completes [ADR-0006](adr/0006-account-guardrails-on-the-free-plan.md) (now accepted), PR open. New stack `infra/live/hub/alerts`: the hub's `hp-ops` topic. It's not in `hub/platform` because stacks apply alphabetically, and `hub/ingestion` and `hub/k3s`, which report to it, sort before `platform`; `alerts` sorts first. The dead-letter queue alarm (`hub/ingestion`) now emails `hp-ops` when it fires and when it clears (Q9). The hub's $60 kill switch for the two k3s nodes (`hub/k3s/kill_switch.tf`). Accounts B and C get their trails (`hp-trail`, home regions us-east-1 and ap-south-1), delivering to the hub's bucket. Expected plan: `hub/alerts` 2 to add, `hub/ingestion` 1 to change, `hub/k3s` 4 to add and 1 to change (`release.zip`, rewritten because `deploy/` changed; same chart), `spoke-b/platform` and `spoke-c/platform` 1 to add each. Also: the k3s cluster passed every check on AWS on 2026-12-06 (nodes Ready, ECR pulls, the API reads DynamoDB through IMDS, a non-API pod is refused IMDS, API serving ~3.5 min after boot); the parser cleared its first backlog on 2026-12-08 (352 files, 11,807 events, 0 errors; slowest run 50 s of its 60 s timeout, raised with M1); the `CKV_AWS_115` skip reasons in `hub/geo` and `hub/workflow` no longer cite the old 10-execution limit; the doubled comment in `deploy/honeypot/values.yaml` is gone. After the apply, the hub owner subscribes to `hp-ops` in the console. |
| Day 9 (M3, 2026-12-09, Grafana) | `services/grafana` (merged as #47): image `hp-grafana`. Grafana OSS 13.4.0 distroless-slim by digest; the Infinity plugin 4.1.9, downloaded at build time and checked against its pinned SHA-256; the `hp-api` datasource, allowed to call `$HP_API_URL` only; 3 dashboards (overview: totals, sensor health, world map, sessions by sensor and by day, top techniques; sessions: one day's sessions and one session's summary, techniques and events; response: blocklist, top attackers, rule coverage, unmatched commands). Login required (no anonymous, password from the chart's Secret), no plugin installs, update checks, snapshots or public dashboards. Tested locally as the chart runs it (UID 10472, read-only, no capabilities) on a network with no internet against a stand-in API: every panel's query, the refused hosts, attacker HTML shown as text. No Terraform change: CI builds, scans and pushes the image, and the next release turns Grafana on. |
| Day 9 (M3, 2026-12-11, Grafana live; filtered sessions fix) | First look at the dashboards on the cluster (release with Grafana applied 2026-12-11; nodes started for it). The **Analysed sessions** table failed with "unable to merge fields due to different fields": Infinity can't join a page with no rows to one with rows, and on 2026-12-11 only 2 of 516 sessions passed the gate, so most pages were empty. Fix (PR open): `hp-api`'s `/sessions` with `sensor` or `gated` now reads on until `limit` sessions match, the day ends, or 20,000 sessions have been read, and the cursor carries on after the last session returned; the dashboard makes one request and no panel pages (the `grafana.ini` page limit is gone). 3 new API tests, each checked to fail on a version without the fix; the dashboard tests check no query pages. |
| Day 6 (M1, 2026-12-10, parser timeout) | `hp-parser` goes from 60 s and 256 MB to **180 s and 512 MB**, and `hp-raw-events`'s visibility timeout from 360 s to **1080 s** (6 × the function's timeout, as AWS advises) (PR open). The slowest run on the first backlog took 50 s of 60; then on 2026-12-10 one `aps1` object near Fluent Bit's 5M limit timed out 5 times and went to the dead-letter queue (the other 1,798 objects since the queue went live parsed). At about 55–75 ms a session it needs roughly two minutes at 256 MB, and should need about half that at 512 MB. A message that keeps failing now reaches the dead-letter queue after about 90 minutes instead of 30. `hub/ingestion` is applied before `hub/parser`, so the queue is raised first. Local plan: `hub/ingestion` 2 to change (the queue, and its policy, re-computed), `hub/parser` 1 to change. **2026-12-11, from review:** the trigger now sends **one message per run** (`batch_size = 1`, was 5, see the Day 6 row). With 5, one slow object timed out the whole run and cost all 5 messages a try, and messages skipped for lack of time used up a try too, so objects behind a slow one could reach the dead-letter queue without failing (it held 17 messages on 2026-12-11). Each object now gets the full 180 s. At most 2 runs at once and 5 reserved are unchanged; at 2026-12-10's peak (about 1,300 objects) that is under 50,000 runs a month, inside the Lambda free tier. The visibility timeout needs no change (6 × 180 s, no batching window). Redrive the dead-letter queue only after this is applied. Plan: `hub/parser` 2 to change (the function and its trigger). |
| Day 6 (M1, 2026-12-10, backlog replay list) | `scripts/README.md` (PR open): the key list for the backlog replay (Q14), made read-only from key names and upload times: 963 raw objects uploaded up to 10 minutes after the queue notification went live (2026-12-06 19:51:29 UTC), without 68 from the proof-test windows. `euw1`'s and `aps1`'s test times are unknown, so all their objects of 2026-12-01 stay out for now (Q18, Q19). The list stays out of git. @Sair117 runs it once the parser timeout fix is applied (Q20). |
| Day 6 (M1, 2026-12-10, sweeper) | `hp-sweeper` in `services/parser` + `infra/live/hub/parser` (PR open): every 10 minutes it ends open sessions with no event for 30 minutes (`status: "swept"`), found through the sparse `open` index, at most 500 a run, and runs the same gate (`closed_at` = the last event's time, Q21). It writes only if the session hasn't changed since the index was read; a session due for analysis leaves the index only once its workflow has started; a late file keeps it swept unless the closed event arrives. Its role may only query that index, update sessions and start the workflow. 59 parser tests pass (11 new, including the synthetic `no_closed` case); ruff, Bandit, Checkov and `validate` pass; local plan: 7 to add, 1 to change. |
| Day 3 (M1, 2026-12-11, Fluent Bit midnight re-send) | `sensor/fluent-bit`, in the same PR as the parser timeout (#48): every night each sensor re-sent its whole previous day. Cowrie renames `cowrie.json` to `cowrie.json.YYYY-MM-DD` after midnight UTC; tail followed it for `rotate_wait`, deleted its saved offset, found it again through `cowrie.json*` and read it from line 1 (in `use1`'s Fluent Bit log: dropped and added again 12 ms later). On 2026-12-11 `aps1` re-sent 3.5 MB in 16 objects, and all 41 `hp-parser` errors since 12-09 fell between 00:00 and 01:00 UTC. Fix: `exclude_path` for the dated copies. Tested in Docker across a forced rotation: normal rotation, a restart during it, a plain restart, a whole-sensor restart and proof test 3 all deliver every line exactly once; with Fluent Bit down across the rename, the lines written since it stopped aren't shipped (Q23). Tailing only `cowrie.json` has the same gap and breaks proof test 3; a long `rotate_wait` re-sends after any restart. Applying it replaces all 3 sensors (the image tag is in their user data). `.trivyignore`: three new base-image findings would have blocked the new image, and there's no newer base image: glibc CVE-2026-136270 (needs a setuid program; neither sensor image has one) and OpenSSL CVE-2026-107494 and CVE-2026-124709 (QUIC servers only). They're excepted with reasons, and all five entries now expire 2026-12-20; all four images pass the scan locally. Found by @Sair117 in the #48 review. |
| Day 10 (M3, 2026-12-11, sensor flow logs) | `infra/modules/sensor/flow_logs.tf` (PR open): VPC flow logs on each sensor (all traffic, 1-minute windows, CloudWatch Logs, 7 days, written by role `hp-flow-logs-<code>`, which can write only there), and 2 alarms. `hp-sensor-<code>-outbound-blocked`: the host started a TCP or UDP connection the security group refused. Cowrie can't (the host firewall drops its traffic first) and the host's own services use only 443, so normally zero; a sign of a break-out. `hp-sensor-<code>-outbound-volume`: over 100 MiB out in 15 minutes on connections the host started. Both filter patterns were checked with CloudWatch's TestMetricFilter on sample records, and the module's tests pin them. Alarms can only notify a topic in their own region, so account B gets a second `hp-ops` in eu-west-1 (`ops-topic` takes an optional `region`). The Checkov skip for VPC flow logs (CKV2_AWS_11) is gone. Under $1 a month per sensor. No instance changes. |
| Day 10 (M3, 2026-12-11, stuck state lock) | `.github/workflows/terraform.yml` (PR open): a newer push no longer cancels a PR's running `plan`; it waits. On 2026-12-11 two pushes 7 seconds apart cancelled a plan while it held `hub/geo`'s state lock. Terraform was killed before releasing it, and every later plan and apply of `hub/geo` failed (3 PR plans and #51's deploy; nothing was half-applied, as the apply stops at the first failure). The hub owner deleted the lock file; #53's deploy then applied #51's and #53's changes. `docs/conventions.md` says how to tell a left-behind lock from a busy one and how to remove it. |
| Day 7 (M3, 2026-12-11, health alarms) | New stack `infra/live/hub/monitoring` (PR open): alarm `hp-<function>-errors` on each of the hub's 8 Lambdas (`hp-sweeper` included, Q22), `hp-workflow-failed` (a run failed or timed out: the workflow retries only AWS service errors, so a bug in a step fails the run), and `hp-raw-events-stuck` (a message waited over 2 hours: the parser isn't taking messages, which raises no error and fills no dead-letter queue). All email the hub's `hp-ops`, on firing and on clearing. Alarms watch metrics by name, so the stack needs nothing but `hp-ops`. About $0.20 a month (11 alarm metrics, plus the dead-letter alarm: 2 over the free tier). Test: run `hp-attack-rules` from the console with `{}`. **The heartbeat isn't in it:** the raw logs show each sensor going quiet for 15 minutes or more about 15–30 times a day (up to 6 hours on `euw1`), so "no logs for 15 minutes" can't tell a stopped sensor from a quiet one. It needs a signal Fluent Bit sends on its own; see the PR. |
| Day 7 (M3, 2026-12-11, attack alerts) | `services/alerter` + `infra/live/hub/alerts/alerter.tf` (PR open): Lambda `hp-alerter`, which `hp-decide` already invokes by name (data contract section 7). It checks the request (a bad one raises, for the error alarm), claims the alert with one conditional update on `hp-attackers.alerted_at` (only if the attacker exists and wasn't alerted in 24 h; no other field, not `version`), and emails the contract's fixed subject and plain-text body to a new topic, **`hp-attack-alerts`**, separate from `hp-ops` so the whole team can take attack alerts without budget and health mail. Only `hp-alerter` may publish to it (topic policy). Attacker text is cleaned (one line, no control, zero-width or bidi characters, 200 characters) and defanged (`hxxp`, `[.]` in URL hosts, IPs and bare host names; file names keep their dots). If SNS fails, it puts `alerted_at` back and raises, so Lambda's retry (2) sends it. Reserved concurrency 1. In `hub/alerts`, not `hub/workflow`: it applies before `hub/tables`, so the table ARN is built from its name. `hub/monitoring` gets `hp-alerter-errors`. 37 tests. **After the deploy:** the hub owner subscribes each member's email to `hp-attack-alerts` in the console ([README](../infra/live/hub/alerts/README.md)); then a synthetic `high_risk` run should email once, and a second run within 24 h (new `--seed`) should not |
| Day 10 (everyone, 2026-12-11, **M3: end to end**) | The full flow works from the replay script to Grafana. The dead-letter queue was redriven and the backlog replayed (Q20), then the first synthetic upload (all cases, `high_risk` and `unverified` included) went raw bucket → `hp-raw-events` → `hp-parser` → `hp-workflow` → `hp-sessions`/`hp-attackers` → `hp-api` → Grafana. All 23 sessions matched the script's manifest, the sweeper closed `no_closed`, and `high_risk` reached the blocklist about 1.5 minutes after the upload (inside Done-means #2's 2 minutes; the real SSH attack is still to do). Checked in Grafana: the sessions dashboard lists the synthetic sessions, and the response dashboard the blocklist entry with its reason and expiry (Done-means #6). Not yet: alert emails (`hp-alerter`, Member 3, next) and the heartbeat alarm (#55, then the hub alarm). `scripts/README.md`: `aws login` credentials need `boto3[crt]`. |
| Day 10 (M3, 2026-12-12, AI session summaries) | `services/summarize` + new stack `infra/live/hub/summarize` (PR open): Lambda `hp-summarize` on EventBridge rule `hp-workflow-succeeded` (Standard workflows send their status changes to the default bus, so `hp-workflow` is unchanged). It reads the session (consistent), builds the model's input from the analysis and counts only (no source IP, raw logs or events; evidence and the SSH client cut short, with IPs and hosts replaced by `<IP>`/`<HOST>`), makes one Converse call to Nova 2 Lite (`us.` inference profile, 200 output tokens, temperature 0.2), tidies and defangs the answer (600 characters), and sets `hp-sessions.ai_summary` only if `analysis.analysed_at` still matches. Skips unanalysed sessions and ones already summarised with this prompt version; `{"session_id": ...}` runs it by hand for a backfill. IAM: the profile, plus the model in its 3 Regions only through it. Reserved concurrency 1, 2 retries, events kept 6 h. `hub/monitoring` gets `hp-summarize-errors`; the sessions dashboard gets an **AI summary (AI-generated, may be wrong)** table row above the session's summary (plain text, wrapped). The API already returns the whole item, so hp-api doesn't change. 39 tests. About $0.0006 a summary; the hub has had 2 to 28 analysed sessions a day |
| Day 7 (M3, 2026-12-12, attack alerts deploy fix) | The first deploy of #57 stopped at `hp-attack-alerts`'s topic policy: SNS rejected the TLS statement's `SNS:*` ("Policy statement action out of service scope"; a topic policy takes only topic actions). It now denies `SNS:Publish` without TLS, AWS's own pattern (PR open). Everything else in `hub/alerts` was created (`hp-alerter`, its role, log group and retry settings, the topic). Because the apply stops at the first failed stack, `hub/monitoring`'s `hp-alerter-errors` wasn't applied either: this deploy does both |
| Day 10 (M1, 2026-12-11, sensor heartbeat) | `sensor/fluent-bit` (PR open): each sensor now overwrites `raw/<sensor>/heartbeat` every minute, attacks or not (a `dummy` input and a second `s3` output with its own buffer folder), for the hub's 15-minute heartbeat alarm (Done means 7; the alarm is @Sair117's, in the hub). Why not "no logs for 15 minutes": by the bucket's own upload times, each sensor went over 15 minutes without an upload 24 to 35 times a day on 12-07 to 12-09 (longest 3.5 h). The key has no `.jsonl.gz`, so the S3 trigger and the parser ignore it: no IAM, bucket, queue or parser change. A bug found in testing: Fluent Bit 5.2.1 crashes at the second beat if the `dummy` input has `flush_on_startup`, so it's left out (the first beat comes about 2 minutes after start). Tested in Docker against a local S3 stand-in (`sensor/README.md`, "Heartbeat test"). Cost about $0.65 a month (about 130,000 PUTs; the bucket keeps overwritten versions 7 days, about 30,000 tiny ones). Q23 answered: accept the midnight gap and copy the lines up by hand (runbook in `sensor/README.md`, tested). Applying it replaces all 3 sensors. |
| Day 10 (M3, 2026-12-13, Grafana for the team) | Teammates can open Grafana with one command (PR open), as decided on 12-11 for the demo. `scripts/grafana.sh` and `grafana.ps1` start the k3s nodes if they're stopped, wait for Session Manager, open the tunnel and the browser; `--stop` stops the nodes. New Session Manager document `hp-grafana-tunnel` (`infra/live/hub/k3s/tunnel.tf`) forwards a local port to Grafana's NodePort 30300 and to no other port. `hp-team` gets a `grafana-access` policy (`bootstrap/hub/hp_team.tf`): start and stop instances tagged `Stack = infra/live/hub/k3s`, start sessions to them only with that document (no shell), and use or end only its own sessions. Grafana now lets visitors in as read-only anonymous **Viewers** (`grafana.ini`; editing still needs `admin`), so the Security controls' Cluster line changed: the tunnel is the gate. To finish: merge, approve the deploy (k3s: the document; the new Grafana image), then @Sair117 applies `bootstrap/hub` from a laptop. Then each teammate runs the script once. Also on 12-13: AI summaries backfilled for the 54 analysed sessions (`hp-summarize` invoked by hand per session; 0 errors). |
| Day 7 (M3, 2026-12-13, trail watcher) | ADR-0006's stand-in for GuardDuty (PR open). `services/trail-watcher` + `infra/live/hub/platform/trail_watcher.tf`: S3 invokes Lambda `hp-trail-watcher` for each new CloudTrail file from all three accounts (about 1,800 a day), and it emails `hp-ops` once per file with any of ADR-0006's events: root activity, a failed or MFA-less console sign-in, a new IAM user or access key, `hp-trail` stopped or changed, a budget or kill switch changed, a write outside us-east-1, eu-west-1 and ap-south-1. Skipped: AWS services acting on their own, and trail and budget changes by the approved deploy (`gha-apply`, `hp-deploy`; every sensor replacement updates its kill switch). Record text is one cleaned line per field, cut at 120 characters. `hub/monitoring` gets `hp-trail-watcher-errors`. Checked read-only against real files first: 88 of B's (317 records) matched nothing; the hub's history since 2026-11-29 matched one root sign-in. 38 pytest tests; local plan: `hub/platform` 7 to add. |
| Day 7 (M3, 2026-12-13, heartbeat alarm) | Done means 7's alarm (PR open). `hub/ingestion`'s bucket notification now also sends every raw-bucket object event to the hub's EventBridge bus (`eventbridge = true`; @mr-kraken2411 agreed). In `hub/monitoring/heartbeat.tf`, rule `hp-heartbeat-<sensor>` matches `raw/<sensor>/heartbeat` (no target), and alarm `hp-sensor-<sensor>-heartbeat` fires when the rule has matched nothing in each of the last 10 minutes (EventBridge's `MatchedEvents`; missing data counts as missed), emailing `hp-ops` on firing and clearing. 10, not 15, because the count reaches CloudWatch a minute or two late and Done means 7 wants the alarm within 15 minutes; plan step 11, the data contract and the sensor README now say 10. A deploy that replaces a sensor fires it until the new one's first heartbeat (10 to 15 minutes). Cost about $0.60 a month (3 alarms, about 300,000 S3 events on EventBridge). Also: #55, #58 and #59 deployed on 2026-12-13 (15:42 to 15:48 UTC, in #59's run); all 3 sensors have written their heartbeat every minute since about 16:00. |
| Day 9 (M1, 2026-12-15, Athena and Glue dropped) | Member 1 dropped Athena and Glue (the old Day 9 task: a Glue table with partition projection and saved Athena queries over the raw bucket). They had no functional use: nothing reads them, and the dashboard and API read DynamoDB through `hp-api`. The core pipeline is unchanged (sensors, heartbeat, queue and DLQ, parser, sweeper, alarms). Docs only: this plan, the data contract (sections 1, 3 and 6) and Q24. `hp-decide` still writes `enriched/<day>/<session_id>.json`; it just has no reader, and whether to keep writing it is Q24. |
| Day 10 (M3, 2026-12-26, teardown) | Teardown (PR open), after the data export of 2026-12-23. `.github/workflows/terraform.yml` gets a `destroy` job: Run workflow on `main` with action `destroy` and confirm `destroy everything`, then the same `prod` approval as a deploy. `terraform-stacks.sh destroy` runs `plan -destroy` and applies it for every stack in `DESTROY_ORDER` (readers of another stack's state first, `hub/alerts` last; the script fails if a stack is missing from the list), then `teardown-leftovers.sh` deletes the `/hp/` parameters Terraform never managed and counts what's left in each account and region. The raw log, CloudTrail and state buckets lose `prevent_destroy` and get `force_destroy`. The prod check moves to `.github/scripts/prod-guard.sh`, shared by both jobs. Steps after the run (bootstrap stacks from laptops, GitHub secrets, API keys): [docs/runbooks/teardown.md](runbooks/teardown.md). |
