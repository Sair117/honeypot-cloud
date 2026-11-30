# sensor/

The container images and configs that run on each honeypot sensor
(Member 1, @mr-kraken2411). The Terraform module that starts them on EC2 is
Day 3; until then, test everything here on your laptop.

> ⚠️ **Everything a sensor records was typed by an attacker. Treat it like
> malware** ([conventions](../docs/conventions.md#handling-attacker-data)).
> **Never** `cat`, replay or open TTY logs or downloaded files in a
> terminal: escape sequences can attack the terminal itself. Never run
> anything from `downloads/`. To look at `cowrie.json`, print single fields
> (for example only `eventid`), never whole lines.

## Files

| File | What it is |
|---|---|
| `cowrie/Dockerfile` | `cowrie/cowrie:3.1.10`, pinned by digest, plus our `cowrie.cfg`. Runs as uid 999, not root |
| `cowrie/cowrie.cfg` | Only the settings we change, each with the reason and the plan.md control it implements. No persona values |
| `cowrie/userdb.txt.example` | The login-rules format, with fake pairs. The real `userdb.txt` is a secret (gitignored) |
| `persona/persona.env.example` | The persona env var **names**, with obvious placeholder values. The real `persona.env` is a secret (gitignored) |
| `fluent-bit/Dockerfile` | `fluent/fluent-bit:5.2.1`, pinned by digest, plus our configs. Runs as uid 65534, not root |
| `fluent-bit/fluent-bit.yaml` | Production: tail `cowrie.json*` → S3 `raw/<sensor>/<YYYY-MM-DD>/<HHMMSS>-<uuid>.jsonl.gz`, gzip, about every minute. Bucket and sensor code come from env vars |
| `fluent-bit/fluent-bit.local.yaml` | Laptop: the same tail input, printed to stdout. No AWS |
| `compose.yaml` | **Local test only.** Same hardening flags as production, port bound to `127.0.0.1`, Fluent Bit with no network |

### How a log line travels

Cowrie writes one JSON event per line to `cowrie.json`. Fluent Bit tails it
**without parsing** and wraps each line as `{"log": "<the raw line>"}`
([data contract](../docs/data-contract.md) section 3), so the sensor never
parses attacker-controlled JSON. Lines over 64 KB are skipped, not fatal.
An offsets DB and a filesystem buffer on the `fluent-bit-state` volume mean
a restart neither loses nor re-sends lines. Fluent Bit mounts Cowrie's log
volume **read-only**.

On Day 3, Fluent Bit runs with **host networking** and uses the instance
role through IMDS. IMDS hop limit 1 blocks containers on the Docker bridge,
which is what keeps Cowrie away from the instance credentials.

### Image scan in CI

CI builds both images and scans them with Trivy before anything is pushed to
ECR ([ADR-0003](../docs/adr/0003-container-images-scan-before-credentials.md)).
It blocks HIGH and CRITICAL vulnerabilities **that have a fix**; unfixed ones
are listed but don't block. Findings in the upstream base images that don't
affect us go in [`.trivyignore`](../.trivyignore), each with a reason and an
`exp:` date, so they're looked at again. To fix a finding, bump the base image
first (new digest); ignore only what's left.

### Where the private values come from

| Value | Locally | On a sensor (Day 3) |
|---|---|---|
| Persona (hostname, banner, `ssh -V`, kernel strings) | `persona/persona.env`, copied from the example | `prod` secret `SENSOR_<CODE>_PERSONA`, copied by the deploy to Parameter Store `/hp/sensor/<code>/persona`, read at boot ([ADR-0004](../docs/adr/0004-sensor-secrets-github-to-parameter-store.md)) |
| Login rules | `cowrie/userdb.txt`, copied from the example | `prod` secret `SENSOR_<CODE>_USERDB`, copied to `/hp/sensor/<code>/userdb` the same way |
| Region code (`use1`, `euw1`, `aps1`) | `SENSOR_CODE` env var, default `use1` | Set by the Terraform module |

**Before you send your real files to be stored,** check them. It runs the
same checks as the deploy, locally, with no AWS: all 7 persona variables set,
the banner matching `ssh -V`, no accept-everything login rule, and no template
placeholders.

```sh
bash .github/scripts/sensor-secrets.sh check persona.env userdb.txt
```

Cowrie reads `COWRIE_<SECTION>_<OPTION>` env vars (uppercased) before its
config files, so the persona never has to be written into a file in the
image.

**Fail closed.** On its own, Cowrie fails open: without `userdb.txt` it
accepts almost any login, and a missing persona variable falls back to a
public honeypot default. So both are mandatory:
- **Locally:** `compose.yaml` refuses to start without `cowrie/userdb.txt`.
- **On a sensor:** `hp-secrets` (in the [sensor module](../infra/modules/sensor/README.md))
  fetches both from Parameter Store at every start and refuses to start
  Cowrie if either is missing, empty or incomplete, or if the login rules
  accept any password for any user. It logs why.

### On a sensor (production run flags)

The sensor module runs the same images with the same hardening as
`compose.yaml`, as systemd units:

| Container | Flags |
|---|---|
| `hp-cowrie` | `--cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 384m --pids-limit 128 --publish 22:2222 --env-file /run/hp/persona.env --env COWRIE_HONEYPOT_SENSOR_NAME=<code>`, volumes `hp-cowrie-log` and `hp-cowrie-lib` (its `var/` paths), `/run/hp/userdb.txt` read-only |
| `hp-fluent-bit` | `--network host`, the same hardening, `--memory 128m --pids-limit 64`, `HP_RAW_BUCKET` and `HP_SENSOR` set, `hp-cowrie-log` mounted **read-only**, state on `hp-fluent-bit-state` |

The Docker socket is never mounted. Rotated `cowrie.json.YYYY-MM-DD` files
are deleted by a daily timer once they're 3 days old (shipped long before).

## Test locally (PowerShell, from `sensor/`)

Needs Docker Desktop running. Nothing here touches AWS.

```powershell
Copy-Item persona\persona.env.example persona\persona.env
Copy-Item cowrie\userdb.txt.example cowrie\userdb.txt
docker compose up -d --build
docker compose logs cowrie --tail 5      # "Ready to accept SSH connections"
```

Log in with a fake pair from the example (`root` / `example-password-1`):

```powershell
ssh -p 2222 -o UserKnownHostsFile=NUL root@127.0.0.1
# inside the honeypot: uname -a ; ssh -V ; exit
```

**Proof test 5** (the banner matches `ssh -V`):

```powershell
ssh -v -p 2222 -o UserKnownHostsFile=NUL root@127.0.0.1 exit 2>&1 | Select-String "remote software version"
```

The version after "remote software version" must equal the start of what
`ssh -V` printed inside the honeypot.

**Event IDs only** (`jq` if you have it; Python works too):

```powershell
docker compose cp cowrie:/cowrie/cowrie-git/var/log/cowrie/cowrie.json $env:TEMP\cowrie.json
jq -r .eventid $env:TEMP\cowrie.json
# or: python -I -c "import json,sys;[print(json.loads(l)['eventid']) for l in open(sys.argv[1],encoding='utf-8')]" $env:TEMP\cowrie.json
```

**Fluent Bit output** (each Cowrie line arrives wrapped as `{"log": ...}`).
Print the structure, not the lines:

```powershell
docker compose logs fluent-bit --no-log-prefix | Select-String '^\{' | ForEach-Object { ($_.Line | ConvertFrom-Json).PSObject.Properties.Name -join ',' }
# every line prints: log
```

**Proof test 3** (a 100 KB line doesn't stop Fluent Bit). Made-up text
only, in the gitignored `.local-test/` folder:

```powershell
New-Item -ItemType Directory -Force .local-test | Out-Null
python -c "f=open('.local-test/proof3.log','a',newline='\n'); f.write('X'*102400+'\n'); f.write('PROOF3-AFTER normal line\n')"
Start-Sleep 15
docker compose logs fluent-bit --no-log-prefix | Select-String 'PROOF3-AFTER|Skipping long lines'
# expect: the "Skipping long lines" warning AND the PROOF3-AFTER record
```

Clean up (also deletes the test logs and downloads):

```powershell
docker compose down -v
Remove-Item -Recurse -Force .local-test
```

## How each plan.md control is implemented

| Control ([plan.md](../docs/plan.md#security-controls-owner-due-day)) | Where |
|---|---|
| Cowrie ≥ 3.1.5, pinned by digest | `cowrie/Dockerfile` (3.1.10) |
| Downloads capped at 10 MB; SFTP/SCP under the same caps | `download_limit_size` (Cowrie applies it to wget, curl, SFTP and SCP) |
| `ttylog_min_free` about 1 GB | `ttylog_min_free = 1073741824` |
| nc can't connect | `nc_rate_limit_requests = 0` (no on/off switch exists; a limit of 0 refuses every connection) |
| wget/curl at 3 per 60 s | `*_rate_limit_requests = 3`, `*_rate_limit_window = 60` (per destination host). The host's `DOCKER-USER` firewall adds the **overall** cap: 20 new web connections a minute ([sensor module](../infra/modules/sensor/README.md)) |
| `forward_redirect`, `forward_tunnel` off | `cowrie.cfg` `[ssh]` |
| Telnet off | `cowrie.cfg` `[telnet]` |
| `--cap-drop ALL`, `no-new-privileges`, `--read-only`, memory and pids limits, no Docker socket | `compose.yaml` locally; the sensor module's systemd units on a sensor |
| Log rotation, swap file, `dnf upgrade` at boot; `DOCKER-USER` blocks IMDS and private ranges, caps 80/443; IMDS hop limit 1 | [`infra/modules/sensor`](../infra/modules/sensor/README.md) (boot script and EC2 settings) |
| Custom `userdb.txt` | `cowrie/userdb.txt.example` (format), real file injected at deploy |
| Fluent Bit ≥ 4.2 with `skip_long_lines` and a read-only log mount | `fluent-bit/` (5.2.1, `buffer_max_size: 64k`), `compose.yaml` (`cowrie-log:...:ro`) |
