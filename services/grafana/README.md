# services/grafana: `hp-grafana`

Grafana with everything built in: the Infinity plugin, the `hp-api`
datasource and the dashboards (data contract, section 9). It runs on the
hub's k3s cluster from the Helm chart (`deploy/honeypot`), and reads only
`hp-api`. Owner: Member 3 (@Sair117).

| File | What |
|---|---|
| `Dockerfile` | Grafana OSS 13.4.0, distroless and slim, by digest, plus the Infinity plugin |
| `fetch_plugin.py` | Build step: downloads the plugin, checks its pinned SHA-256, unpacks it |
| `grafana.ini` | Settings: login required, nothing leaves the cluster, plugins only from the image |
| `provisioning/datasources/hp-api.yaml` | The only datasource, `hp-api`, allowed to call `$HP_API_URL` and nothing else |
| `provisioning/dashboards/honeypot.yaml` | Loads `dashboards/` into the folder **Honeypot** |
| `dashboards/*.json` | The 3 dashboards (below) |
| `tests/` | Checks on these files (no Grafana needed) and on the plugin fetcher |

## Dashboards

Each one refreshes every minute; the API caches for 60 s. The time picker is
hidden: the **Last N days** (or **Day**) selector sets the window.

| Dashboard | Panels | Endpoints |
|---|---|---|
| **Honeypot: overview** (the home page) | Totals; sensor health (red after 15 minutes without an event); world map by country; sessions by sensor; sessions per day, stacked by sensor; top ATT&CK techniques | `/stats` |
| **Honeypot: sessions** | One day's analysed sessions and its newest 200 sessions; one session's AI summary (labelled "AI-generated, may be wrong"), summary, techniques with their evidence, and events. Click a session ID to open it | `/stats` (the list of days), `/sessions`, `/sessions/{id}` |
| **Honeypot: response** | The active blocklist (reason, added, expires); top attackers; rule coverage; the commands no rule matched | `/blocklist`, `/stats`, `/unmatched` |

## Security

- **Read-only without a login; changes need `admin`.** Visitors see the
  dashboards as anonymous **Viewers**: no editing, no Explore, no admin
  pages, and no sign-up. The only way in is a Session Manager tunnel that
  only the hub's admins and `hp-team` can open (`hp-grafana-tunnel`,
  [`infra/live/hub/k3s`](../../infra/live/hub/k3s/README.md#using-it)), so a
  visitor is always one of the team. The only user is `admin`; its password
  is the chart's Secret `hp-grafana-admin`, which Grafana reads from a file
  (`$__file{...}` in `grafana.ini`). Until 2026-12-13 every visitor logged
  in; that changed so teammates can open it with one command
  (`scripts/grafana.sh`).
- **It reaches `hp-api` only.** The datasource's `allowedHosts` is
  `$HP_API_URL`, and the dashboards call relative paths under it. Infinity
  refuses anything else, including tricks like `@other-host/`, and the
  network policy blocks the rest. Tested on a network with no internet.
- **Attacker text is plain text.** Commands, usernames, SSH client strings
  and the AI summaries (written from attacker text) show in table cells,
  which escape HTML; no panel renders HTML or markdown,
  and the only links open our own session view by session ID. The tests
  check both.
- **Nothing is fetched at run time.** No plugin installs (from the UI or at
  start), no update checks, news or usage reports, no snapshots or public
  dashboards. The plugin is checked against a pinned SHA-256 at build time,
  and Grafana checks its signature with its built-in key.
- **Read-only, non-root.** UID 10472, read-only root filesystem, no
  capabilities (the chart). Grafana writes only its SQLite database, in an
  `emptyDir`: a restart loses logins and nothing else, since the datasource
  and dashboards come from the image.

The world map's tiles come from CARTO (`*.cartocdn.com`), fetched by your
browser, not by Grafana.

## Changing a dashboard

The dashboards are read-only in Grafana: change the JSON in git, and the
next deploy brings it. To work on one in the UI: open it → **Edit** →
**Make editable**, change it, then **Export** → **Export as JSON** and
replace the file. Keep `"editable": false`, the datasource `hp-api` and
relative URLs; the tests check them.

Infinity's backend parser sorts columns by name, so each panel's first
transformation (**Organize fields**) puts them back in the query's order.

**No panel pages.** Infinity can't join a page with no rows to one with
rows ("unable to merge fields due to different fields"), and most pages of a
day hold no analysed session. So each list is one request, and the API reads
on until it has `limit` matches, up to 20,000 of the day's sessions
(`services/api/README.md`). The tests check no query pages.

## Updating

Both pins are in the `Dockerfile`, each with its lookup:

- **Grafana:** `docker buildx imagetools inspect grafana/grafana:<version>-distroless-slim`,
  then the index digest. Read the release notes for breaking changes.
- **Infinity:** the version and its `linux-amd64` SHA-256 from grafana.com:
  `curl -s https://grafana.com/api/plugins/yesoreyeram-infinity-datasource/versions/<version> | jq -r '.packages["linux-amd64"].sha256'`.
  Check its `grafanaDependency` covers the Grafana version.

The image scan (Trivy) runs on every change, as for every image.

## Checks

`tests/` runs in CI's `python` check. Before this image's first release it was
also tested by hand, as the chart runs it (UID 10472, read-only, no
capabilities, password from a file) on a network with no internet, against a
stand-in API serving the data contract's examples: the login (and that
`admin`/`admin` fails), the plugin's signature, every panel's query, the
refused hosts, and screenshots of all three dashboards, including attacker
text with HTML in it.

**After a deploy** (the cluster running), through the tunnel: sign in, and
the overview shows today's numbers. `kubectl -n honeypot logs deploy/hp-grafana`
should show no errors except two expected ones: the slim image has no
Prometheus or Canvas plugins, so Grafana logs that their migration services
stopped and that `canvas` is missing.
