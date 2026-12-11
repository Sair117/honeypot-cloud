# infra/modules/sensor

One honeypot sensor: its own VPC, an Elastic IP, an instance role, and a
t3.micro running Cowrie and Fluent Bit (images from `sensor/`, pulled from
the hub's ECR, set up by `boot.sh.tftpl`). Owner: Member 1 (@mr-kraken2411).
Used by the spoke stacks (`infra/live/spoke-*/sensors`); a module alone
builds nothing.

## Inputs

| Input | From |
|---|---|
| `sensor_code` | `use1`, `euw1` or `aps1` |
| `raw_bucket_name`, `raw_bucket_arn` | `infra/live/hub/ingestion` outputs |
| `repository_urls` | `infra/live/hub/ecr` output |
| `image_tags` | CI, `TF_VAR_image_tags` ([ADR-0003](../../../docs/adr/0003-container-images-scan-before-credentials.md)) |

The persona and login rules are **not** inputs: Terraform never sees them
(below).

Outputs: `instance_id`, `role_arn`, `flow_log_group`, `alarm_names`, and
`public_ip`. The IP lands in state
only: never put it in git, docs, PRs or chat.

## Persona and login rules (ADR-0004)

The approved deploy copies the `prod` secrets `SENSOR_<CODE>_PERSONA` and
`SENSOR_<CODE>_USERDB` to Parameter Store, `/hp/sensor/<code>/persona` and
`/hp/sensor/<code>/userdb` (`SecureString`, `aws/ssm` key), in the sensor's
own account and region
([ADR-0004](../../../docs/adr/0004-sensor-secrets-github-to-parameter-store.md)).
This module only uses the names:
- **Role:** `ssm:GetParameters` on `parameter/hp/sensor/<code>/*` in its own
  account and region, only from its EIP (`ReadOwnSecrets` in `iam.tf`).
- **Boot:** `hp-secrets.service` runs at **every start**. It fetches both
  values into `/run/hp/` (memory only, never on disk; `persona.env` root-only,
  `userdb.txt` root and uid 999, read-only into Cowrie), and checks them. Values
  are never printed.
- **Fail closed:** Cowrie (and so Fluent Bit) doesn't start if a value is
  missing or empty, the persona lacks any of the 7 variables, or the login
  rules are empty or accept any password for any user (`*:x:*`). The reason
  goes to the journal (`journalctl -u hp-secrets`) and `/var/log/hp-boot.log`.
- **After changing a secret:** rerun the deploy (it copies the new value), then
  reboot the sensor (it reads the values only when it starts).

The user data holds no secrets, so a changed boot script or image tag simply
replaces the instance (`user_data_replace_on_change`).

## How plan.md's controls map to this module

| Control (plan.md, Security controls / Member 1 Day 3) | Where |
|---|---|
| VPC, public subnet (in a zone that offers t3.micro), IGW; no NAT Gateway, no VPC endpoints | `network.tf` |
| SG: inbound 22 only, outbound 80/443 only; no admin SSH | `network.tf` (`aws_security_group.this` + rules) |
| Elastic IP | `network.tf` (`aws_eip.this`, on the network card before boot) |
| Credentials work only from the sensor's own EIP | `iam.tf` (`aws:SourceIp` on every statement) |
| S3 write only under `raw/<code>/`; ECR pull only | `iam.tf` (`PutOwnRawLogs`, `EcrLogin`, `PullSensorImages`) |
| SSM through DHMC, not `AmazonSSMManagedInstanceCore` | `iam.tf` (not attached) |
| t3.micro, standard credit mode | `ec2.tf` |
| IMDSv2, hop limit 1 | `ec2.tf` (`metadata_options`) |
| Encrypted root volume | `ec2.tf` (`root_block_device`) |
| `dnf upgrade` at boot, swap file, Docker log rotation | `boot.sh.tftpl` (Host, Docker) |
| `--cap-drop ALL`, `no-new-privileges`, `--read-only`, memory/pids limits, no Docker socket | `boot.sh.tftpl` (`hp-cowrie`, `hp-fluent-bit` units) |
| `DOCKER-USER` blocks IMDS and private ranges; per-destination and overall caps on 80/443; containers can't reach the host (`HP-INPUT`) | `boot.sh.tftpl` (`hp-firewall`) |
| Host keys generated at boot | Cowrie creates them on first start in `hp-cowrie-lib` (the image has none) |
| Fluent Bit on the host network, read-only log mount | `boot.sh.tftpl` (`hp-fluent-bit` unit) |
| Persona and login rules mandatory (fail closed) | `boot.sh.tftpl` (`hp-secrets`) |
| Each sensor reads only its own Parameter Store values | `iam.tf` (`ReadOwnSecrets`) |
| Rotated logs pruned after 3 days | `boot.sh.tftpl` (`hp-prune.timer`) |
| Detection: a break-out onto the host (flow logs, 2 alarms) | `flow_logs.tf` (below) |

## The container firewall (`DOCKER-USER`), rule by rule

Applied at boot and whenever Docker restarts (`hp-firewall.service`). It
covers only container traffic; Fluent Bit is on the host network.

0. Containers can't reach the host itself (its private IP, the `docker0`
   gateway), only replies to connections the host started. That traffic goes
   through `INPUT` (chain `HP-INPUT`), which `DOCKER-USER` never sees;
   without it, Docker's helper on host port 22 would answer from inside.
1. Replies to allowed connections pass (inbound SSH sessions, allowed downloads).
2. New SSH sessions from the internet to Cowrie pass.
3. DNS passes only to the Amazon resolver (VPC base + 2).
4. IMDS, link-local, private, shared, loopback, multicast and reserved ranges: dropped.
5. New web connections (80/443): at most 3 a minute to one host, 20 a minute in total.
6. Anything else a container starts (outbound 22, nc's targets, other ports): dropped.

**Proof test 1** must also show the host's private IP and the `docker0`
gateway as unreachable from inside the Cowrie container.

The security group still blocks everything but 80/443 out, but it doesn't
filter Amazon's link-local services (DNS, NTP, IMDS). Rules 3 and 4 decide
those for Cowrie.

## Flow logs and break-out alarms

Every connection in and out of the sensor's VPC, accepted or refused, is
logged in 1-minute windows to CloudWatch Logs `/hp/sensor/<code>/flow-logs`
(kept 7 days). VPC Flow Logs writes them with role `hp-flow-logs-<code>`,
which can write only to that group. The sensor's own role has no Logs or EC2
permissions, so an intruder holding it can't switch them off.

| Alarm | Fires when | Why that's suspicious |
|---|---|---|
| `hp-sensor-<code>-outbound-blocked` | The host started a TCP or UDP connection that the security group refused (not from port 22, not to NTP's port 123), in a 5-minute window | Cowrie can't: the host firewall drops its traffic first (rule 6 above). The host's own services use only 443, plus Amazon's DNS and NTP, which flow logs don't record. Normally zero |
| `hp-sensor-<code>-outbound-volume` | Over 100 MiB sent in 15 minutes on connections the host started | Normal is a few MB of log uploads. More means flooding someone or sending data out |

Both email `hp-ops` in the sensor's own account and region, on firing and on
clearing: account B's us-east-1 topic (`use1`) and eu-west-1 topic (`euw1`),
account C's ap-south-1 topic (`aps1`). An alarm can only notify a topic in its
own region. **Subscribe to each topic in your account.**

**What they can't see:** what was sent (flow logs record who, when and how
much, not content); an intruder who stays on 80/443 at low volume; traffic to
Amazon's DNS, NTP and IMDS.

**Test (account owner, after the apply):**
1. Open a Session Manager shell on the sensor. That's the host, not Cowrie.
2. Run `timeout 5 bash -c '</dev/tcp/203.0.113.10/6667'`. 203.0.113.10 is a
   documentation address; the security group refuses the connection, so
   nothing leaves the VPC.
3. Within about 10 to 15 minutes the alarm goes **In alarm** and emails. About
   5 minutes later it clears and emails again.

**If it fires:**
1. **CloudWatch** > **Logs Insights**, log group `/hp/sensor/<code>/flow-logs`:
   ```
   parse @message "* * * * * * * * * * * * * * *" as version, account, eni, src, dst, srcport, dstport, protocol, packets, bytes, start, end, action, status, direction
   | filter direction = "egress" and srcport != "22"
   | sort @timestamp desc
   | limit 50
   ```
2. If no teammate can explain it (a test, an update), stop the instance:
   **EC2** > the instance > **Instance state** > **Stop**. The disk stays,
   for a look later. Then tell the team.
3. Don't paste the addresses into GitHub or chat (conventions, private
   values).

**Changing a filter:** test it first. In the console: the log group >
**Metric filters** > **Create metric filter** > paste the pattern > **Test
pattern** against sample lines. `tests/validation.tftest.hcl` pins the
tested patterns.

**Cost:** CloudWatch Logs charges $0.50 per GB ingested. Most records are
refused scans: expect tens of MB a day per sensor, so well under $1 a month.
The 2 alarms and 2 metrics per sensor fit the free tier (10 of each per
account).

## Checks

```sh
terraform init -backend=false
terraform validate
terraform test        # input validation, with a mocked AWS provider
```

`shellcheck` on the boot script: render it with `templatefile` and fake
values first, and check the helper scripts it writes (`hp-secrets`,
`hp-firewall`) too.
