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
| `cowrie/Dockerfile` | `cowrie/cowrie:3.1.8`, pinned by digest, plus our `cowrie.cfg`. Runs as uid 999, not root |
| `cowrie/cowrie.cfg` | Only the settings we change, each with the reason and the plan.md control it implements. No persona values |
| `cowrie/userdb.txt.example` | The login-rules format, with fake pairs. The real `userdb.txt` is a secret (gitignored) |
| `persona/persona.env.example` | The persona env var **names**, with obvious placeholder values. The real `persona.env` is a secret (gitignored) |
| `compose.yaml` | **Local test only.** Same hardening flags as production, port bound to `127.0.0.1` |

### Where the private values come from

| Value | Locally | On a sensor (Day 3) |
|---|---|---|
| Persona (hostname, banner, `ssh -V`, kernel strings) | `persona/persona.env`, copied from the example | GitHub Environment secrets, injected by CI |
| Login rules | `cowrie/userdb.txt`, copied from the example | GitHub Environment secret, injected by CI |
| Region code (`use1`, `euw1`, `aps1`) | `SENSOR_CODE` env var, default `use1` | Set by the Terraform module |

Cowrie reads `COWRIE_<SECTION>_<OPTION>` env vars (uppercased) before its
config files, so the persona never has to be written into a file in the
image.

**Two things fail open if they're missing, so Day 3 must make them
mandatory:**
- **`userdb.txt` missing:** Cowrie falls back to its bundled example, which
  accepts almost any login. `compose.yaml` refuses to start without the file.
- **A persona variable missing:** Cowrie uses its public default, a known
  honeypot fingerprint. Its default banner and `ssh -V` string don't even
  match each other, which fails proof test 5.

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

Clean up (also deletes the test logs and downloads):

```powershell
docker compose down -v
```

## How each plan.md control is implemented

| Control ([plan.md](../docs/plan.md#security-controls-owner-due-day)) | Where |
|---|---|
| Cowrie ≥ 3.1.5, pinned by digest | `cowrie/Dockerfile` (3.1.8) |
| Downloads capped at 10 MB; SFTP/SCP under the same caps | `download_limit_size` (Cowrie applies it to wget, curl, SFTP and SCP) |
| `ttylog_min_free` about 1 GB | `ttylog_min_free = 1073741824` |
| nc can't connect | `nc_rate_limit_requests = 0` (no on/off switch exists; a limit of 0 refuses every connection) |
| wget/curl at 3 per 60 s | `*_rate_limit_requests = 3`, `*_rate_limit_window = 60`. **Per destination host only**; the overall cap is the Day 3 `DOCKER-USER` firewall |
| `forward_redirect`, `forward_tunnel` off | `cowrie.cfg` `[ssh]` |
| Telnet off | `cowrie.cfg` `[telnet]` |
| `--cap-drop ALL`, `no-new-privileges`, `--read-only`, memory and pids limits, no Docker socket | `compose.yaml` now; the Day 3 module repeats them |
| Custom `userdb.txt` | `cowrie/userdb.txt.example` (format), real file injected at deploy |
