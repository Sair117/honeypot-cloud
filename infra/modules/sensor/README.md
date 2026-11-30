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

Outputs: `instance_id`, `role_arn`, and `public_ip`. The IP lands in state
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

## Checks

```sh
terraform init -backend=false
terraform validate
terraform test        # input validation, with a mocked AWS provider
```

`shellcheck` on the boot script: render it with `templatefile` and fake
values first, and check the helper scripts it writes (`hp-secrets`,
`hp-firewall`) too.
