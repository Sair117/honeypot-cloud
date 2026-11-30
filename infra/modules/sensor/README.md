# infra/modules/sensor

One honeypot sensor: its own VPC, an Elastic IP, an instance role, and a
t3.micro that will run Cowrie and Fluent Bit (images from `sensor/`, pulled
from the hub's ECR; the boot script that sets them up is the next PR). Owner: Member 1 (@mr-kraken2411). Used by the spoke stacks
(`infra/live/spoke-*/sensors`); a module alone builds nothing.

## Inputs

| Input | From |
|---|---|
| `sensor_code` | `use1`, `euw1` or `aps1` |
| `raw_bucket_name`, `raw_bucket_arn` | `infra/live/hub/ingestion` outputs |
| `repository_urls` | `infra/live/hub/ecr` output |

Outputs: `instance_id`, `role_arn`, and `public_ip`. The IP lands in state
only: never put it in git, docs, PRs or chat.

## How plan.md's controls map to this module

| Control (plan.md, Security controls / Member 1 Day 3) | Where |
|---|---|
| VPC, public subnet, IGW; no NAT Gateway, no VPC endpoints | `network.tf` |
| SG: inbound 22 only, outbound 80/443 only; no admin SSH | `network.tf` (`aws_security_group.this` + rules) |
| Elastic IP | `network.tf` (`aws_eip.this`, on the network card before boot) |
| Credentials work only from the sensor's own EIP | `iam.tf` (`aws:SourceIp` on every statement) |
| S3 write only under `raw/<code>/`; ECR pull only | `iam.tf` (`PutOwnRawLogs`, `EcrLogin`, `PullSensorImages`) |
| SSM through DHMC, not `AmazonSSMManagedInstanceCore` | `iam.tf` (not attached) |
| t3.micro, standard credit mode | `ec2.tf` |
| IMDSv2, hop limit 1 | `ec2.tf` (`metadata_options`) |
| Encrypted root volume | `ec2.tf` (`root_block_device`) |

## Checks

```sh
terraform init -backend=false
terraform validate
terraform test        # input validation, with a mocked AWS provider
```

Next PR (B2): the boot script (host setup, Docker, the `DOCKER-USER` firewall,
the Cowrie and Fluent Bit units), and the persona and `userdb` inputs.
