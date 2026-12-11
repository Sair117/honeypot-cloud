# sensor/

The container images and configs that run on each honeypot sensor
(Member 1, @mr-kraken2411). The [sensor module](../infra/modules/sensor/README.md)
starts them on EC2; test changes here on your laptop first, then run the
[proof tests on a real sensor](#proof-tests-on-a-real-sensor).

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
| `fluent-bit/fluent-bit.yaml` | Production: tail `cowrie.json*`, except its dated copies → S3 `raw/<sensor>/<YYYY-MM-DD>/<HHMMSS>-<uuid>.jsonl.gz`, gzip, about every minute. Bucket and sensor code come from env vars |
| `fluent-bit/fluent-bit.local.yaml` | Laptop: the same tail input, printed to stdout. No AWS |
| `compose.yaml` | **Local test only.** Same hardening flags as production, port bound to `127.0.0.1`, Fluent Bit with no network |

### How a log line travels

Cowrie writes one JSON event per line to `cowrie.json`. Fluent Bit tails it
**without parsing** and wraps each line as `{"log": "<the raw line>"}`
([data contract](../docs/data-contract.md) section 3), so the sensor never
parses attacker-controlled JSON. Lines over 64 KB are skipped, not fatal.
An offsets DB and a filesystem buffer on the `fluent-bit-state` volume mean
a restart neither loses nor re-sends lines (one exception, below). Fluent Bit
mounts Cowrie's log volume **read-only**.

**At midnight UTC** Cowrie renames `cowrie.json` to `cowrie.json.YYYY-MM-DD`
(on its first write of the new day) and opens a new one. Fluent Bit finishes
the renamed file, then leaves it alone: `exclude_path` hides the dated copies.
Without that it read each one again from the first line, so every sensor
re-sent its whole previous day every night until 2026-12-11.

**The exception:** if Fluent Bit is down when the rename happens, the lines
written since it stopped aren't shipped. systemd restarts it after 10 s, so
this takes an outage that spans the rename. The lines stay on the sensor's
disk for 3 days.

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
are deleted by a daily timer once they're 3 days old. They were shipped while
they were still `cowrie.json`.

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

**Rotation test** (nothing is sent twice at midnight). It doesn't need Cowrie:
made-up lines go into a log that is renamed the way Cowrie renames it. Takes
about 2 minutes.

```powershell
docker build -q --platform linux/amd64 -t hp-fluent-bit:local fluent-bit
$alpine = 'alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2'
docker run --rm -v hprot-log:/log $alpine touch /log/cowrie.json
docker run -d --name hprot-fb --network none --read-only -v hprot-log:/var/log/cowrie:ro -v hprot-state:/fluent-bit/state hp-fluent-bit:local -c /fluent-bit/etc/fluent-bit.local.yaml
Start-Sleep 5
docker run --rm -v hprot-log:/log $alpine sh -c 'for i in $(seq 200); do echo ROT-A-$i; done >> /log/cowrie.json; mv /log/cowrie.json /log/cowrie.json.2026-12-10; for i in $(seq 200); do echo ROT-B-$i; done >> /log/cowrie.json'
Start-Sleep 100
$sent = @(docker logs hprot-fb 2>$null | Select-String 'ROT-' | ForEach-Object { $_.Line })
"$($sent.Count) lines sent, $(@($sent | Sort-Object -Unique).Count) different"
# pass: 400 lines sent, 400 different. Without exclude_path: 600 sent.
docker rm -f hprot-fb
docker volume rm hprot-log hprot-state
```

## Proof tests on a real sensor

The Day-3 proof tests ([plan.md](../docs/plan.md#security-controls-owner-due-day)),
run on a live sensor. Never paste the values these commands print (IPs,
account IDs, the bucket name, credentials) into a chat, issue or PR.

**Get a shell** (in the sensor's own account; there is no SSH for admins):

```powershell
aws ec2 describe-instances --region <region> --filters Name=tag:Name,Values=hp-sensor-<code> --query "Reservations[].Instances[].InstanceId" --output text
aws ssm start-session --region <region> --target <instance id>
```

**1. Cowrie's network can't reach IMDS, private IPs, the host or port 22.**
On the host, a throwaway container shares Cowrie's network namespace, so it
gets exactly Cowrie's firewall rules:

```sh
HOSTIP=$(ip -4 -o route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
GW=$(sudo docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')
drops() { sudo iptables -L DOCKER-USER -v -n -x | awk '$3=="DROP" && ($9=="10.0.0.0/8" || $9=="169.254.0.0/16") {print $9, $1}'; }
drops   # before: packet counts of our two DROP rules
sudo docker run --rm --network container:hp-cowrie -e HOSTIP="$HOSTIP" -e GW="$GW" \
  alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 sh -c '
t() { if nc -z -w 5 "$1" "$2" 2>/dev/null; then echo "OPEN    $3"; else echo "blocked $3"; fi; }
t aws.amazon.com 443 control-tcp-443
t 169.254.169.254 80 imds
t 10.42.0.1 443 vpc-router
t 10.42.0.10 22 vpc-other-ip
t github.com 22 public-ssh-22
t "$HOSTIP" 22 host-private-ip-22
t "$GW" 22 docker0-gateway-22
wget -q -T 5 -O /dev/null https://aws.amazon.com/ && echo "OPEN    control-https" || echo "blocked control-https"'
drops   # after
sudo docker rmi alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
```

Pass: both `control-*` lines say `OPEN` (so `nc` and DNS work), every other
line says `blocked`, and both `drops` packet counts went up. Nothing listens
on `vpc-router` or `vpc-other-ip`, so those two would time out even with no
firewall; the rising `10.0.0.0/8` counter shows our rule dropped them. IMDS,
`github.com:22`, the host IP and the gateway do listen, so those lines are
proof on their own; the last two prove `HP-INPUT`. Wait a minute before
re-running: the firewall allows 3 new web connections a minute to one host.

**2. The sensor's credentials are useless off the sensor.** On the host,
read the role's temporary credentials from IMDSv2:

```sh
TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 300")
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/hp-sensor-<code>
```

Then, in a **new** PowerShell window on a laptop (hub access for the bucket
name first, then the sensor's credentials):

```powershell
$b = (aws s3 ls | Select-String 'hp-raw-logs-').Line.Split(' ')[-1]
$env:AWS_ACCESS_KEY_ID = "<AccessKeyId>"; $env:AWS_SECRET_ACCESS_KEY = "<SecretAccessKey>"; $env:AWS_SESSION_TOKEN = "<Token>"
(aws sts get-caller-identity --query Arn --output text) -match 'assumed-role/hp-sensor-<code>/'
Set-Content proof2.txt PROOF2
aws s3 cp proof2.txt "s3://$b/raw/<code>/proof2.txt"
```

Pass: `True` (the credentials are valid) and the upload fails with
`AccessDenied` (they only work from the sensor's Elastic IP). Close the
window afterwards. Fluent Bit's own uploads keep arriving under
`raw/<code>/` (`aws s3 ls`, keys only).

**3. A 100 KB line doesn't stop Fluent Bit.** Made-up lines go into a
separate file that matches Fluent Bit's `cowrie.json*` path, so Cowrie's own
log is never touched. The long line is skipped; the next line reaches S3 as
one `{"log": "PROOF3-AFTER ..."}` record under `raw/<code>/`.

```sh
V=/var/lib/docker/volumes/hp-cowrie-log/_data
{ printf 'PROOF3-LONG-'; head -c 102400 /dev/zero | tr '\0' X; printf '\nPROOF3-AFTER normal line\n'; } | sudo tee $V/cowrie.json.proof3 >/dev/null
sudo chmod 0644 $V/cowrie.json.proof3
sleep 90
sudo docker logs --since 5m hp-fluent-bit 2>&1 | grep -ciE 'long line'
systemctl is-active hp-fluent-bit
```

Then on a laptop (hub), count the markers in the newest uploads without
printing any line:

```powershell
$b = (aws s3 ls | Select-String 'hp-raw-logs-').Line.Split(' ')[-1]
$d = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$dir = New-Item -ItemType Directory -Force "$env:TEMP\hp-proof3"
foreach ($k in (aws s3api list-objects-v2 --bucket $b --prefix "raw/<code>/$d/" --query "sort_by(Contents,&LastModified)[-3:].Key" --output text).Split()) { aws s3 cp "s3://$b/$k" $dir.FullName --only-show-errors }
python -I -c "import gzip,glob,sys;fs=glob.glob(sys.argv[1]+'/*.gz');n=lambda m:sum(l.count(m) for f in fs for l in gzip.open(f));print('AFTER',n(b'PROOF3-AFTER'),'LONG',n(b'PROOF3-LONG'))" $dir.FullName
Remove-Item -Recurse -Force $dir
```

Pass: the warning count is at least 1, Fluent Bit is `active`, and the
laptop prints `AFTER 1 LONG 0`. Then delete the file on the host:
`sudo rm $V/cowrie.json.proof3`.

**4. A download over 10 MB is refused.** From a laptop, log in to the sensor
on port 22 with a real login-rules pair and, inside the honeypot, download a
public test file of random bytes (OVH's network test file, 100 MB). Run it
in the **honeypot** (`ssh <user>@<elastic ip>`), not in the Session Manager
shell (`sh-5.2$`), where the host's real `wget` would download it. Use a
writable folder in the fake filesystem:

```text
cd /tmp
wget https://proof.ovh.net/files/100Mb.dat
```

Don't press Ctrl+C: that also ends `wget` with no event, so the test would
pass even with a broken limit. With the limit working, the prompt comes back
by itself right after "awaiting response...". Cowrie 3.1.10
(`src/cowrie/commands/wget.py`) checks the response's size before saving
anything; over `download_limit_size` it logs a plain line, "Not saving URL
... exceeds file size limit", with **no** event ID, and stops. Only a real
network failure logs `cowrie.session.file_download.failed`.

On the host, with your laptop's public IP in `MYIP`, count the limit lines
and print only event IDs (never open the downloads folder):

```sh
sudo docker logs hp-cowrie 2>&1 | grep -c 'exceeds file size limit'
sudo python3 -I -c "
import json,sys
for l in open('/var/lib/docker/volumes/hp-cowrie-log/_data/cowrie.json',encoding='utf-8',errors='replace'):
    try: e=json.loads(l)
    except Exception: continue
    if e.get('src_ip')==sys.argv[1] and str(e.get('eventid','')).startswith('cowrie.session.file_download'): print(e.get('timestamp'),e.get('eventid'))
" "$MYIP"
sudo find /var/lib/docker/volumes/hp-cowrie-lib/_data/downloads -type f -size +10M | wc -l
```

Pass: the limit count is at least 1, there is no `cowrie.session.file_download`
event (a `.failed` one means the network failed, so the test proves nothing:
run it again), and `0` files over 10 MB.

**Tests 4 and 5 are real sessions from your IP.** They reach `raw/<code>/`
like any attack. Send your public IP privately to the owner of the team
allowlist (Parameter Store `/hp/allowlist/team-ips`,
[data contract](../docs/data-contract.md) section 8) before the pipeline
scores anything, so it is never blocklisted. Never write it in the repo.

**5. `ssh -V` matches the banner.** From a laptop:

```powershell
ssh -v -o UserKnownHostsFile=NUL -o StrictHostKeyChecking=no -o PreferredAuthentications=none <elastic ip> exit 2>&1 | Select-String "remote software version"
```

Pass: the version after "remote software version" equals the start of what
`ssh -V` prints inside the honeypot (run it in test 4's session).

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
