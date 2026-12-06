# infra/modules/k3s-cluster

The hub's k3s cluster: `hp-k3s-server` and `hp-k3s-agent` on t3.small, in their
own VPC, with their IAM roles
([ADR-0007](../../../docs/adr/0007-k3s-cluster-on-two-t3-small-nodes.md)). Used
by `infra/live/hub/k3s`, which also writes the release the server installs.
Owner: Member 3 (@Sair117).

## What it makes

| Resource | Why |
|---|---|
| VPC `hp-k3s` (`10.60.0.0/24`), one public subnet, internet gateway | No NAT Gateway, no VPC endpoints (never-use list). Not `10.42/16` or `10.43/16`, which are k3s's pod and service networks |
| Security group `hp-k3s-nodes` | In: only from itself (node to node). Out: itself, and HTTPS anywhere |
| Roles `hp-k3s-server`, `hp-k3s-agent` (+ instance profiles) | Pull `hp-api`/`hp-grafana`; `GetItem`/`Query` on the API's tables and their indexes; the join token (the server writes it, the agent reads it); the server reads the release object. No SSM management permissions: Session Manager comes from Default Host Management |
| Instances `hp-k3s-server` (fixed address `.10`), `hp-k3s-agent` | IMDSv2 only, hop limit 2; encrypted gp3 root; standard CPU credits; powering off stops them |

## What runs on a node

cloud-init writes these once per instance, from `files/`:

| File | Does |
|---|---|
| `/etc/hp-k3s/env` | The settings: role, server address, join token name, release location, pinned versions and SHA-256s. No secrets |
| `/usr/local/sbin/hp-k3s` | `files/hp-k3s.sh`: `setup`, `fetch-token`, `publish-token`, `deploy` |
| `k3s.service` (server) / `k3s-agent.service` | k3s, with `hp-k3s setup` before every start (and on the agent, `hp-k3s fetch-token`) |
| `hp-k3s-token.service` (server) | Publishes the join token once k3s is up, when it changed |
| `hp-k3s-deploy.timer` + `.service` (server) | Every 5 minutes: installs a new release, if there is one |
| `hp-k3s-autostop.timer` + `.service` | Powers the node off 6 hours after every boot (`auto_stop_hours`) |

**`hp-k3s setup`, before every k3s start:**
1. OS updates (`dnf upgrade --releasever=latest`, once per boot; a failure
   doesn't stop the cluster).
2. Turns off sshd.
3. Downloads k3s and AWS's ECR credential provider (the server also gets
   Helm), checking each against its pinned SHA-256. A mismatch never gets
   installed, and k3s doesn't start. Files that already match aren't
   downloaded again.
4. Writes the k3s config and the kubelet's ECR credential provider config.

**Release (server):** see the stack README for how releases arrive and what
to do when one fails.

## Inputs

| Variable | Default | |
|---|---|---|
| `release_bucket_name`, `release_bucket_arn` | | The bucket the server reads `release_key` from |
| `release_key` | `release.zip` | |
| `table_names` | | The tables the API reads |
| `repository_names` | | The ECR repositories the nodes pull from |
| `vpc_cidr` | `10.60.0.0/24` | A `10.x` network outside `10.42/16` and `10.43/16` |
| `instance_type` | `t3.small` | `t3.micro` or `t3.small` (free-tier eligible, x86_64) |
| `root_volume_gb` | `16` | 12 to 30 |
| `auto_stop_hours` | `6` | 1 to 24 |

Outputs: `instance_ids` (server first), `server_private_ip`, `role_names`,
`security_group_id`, `join_token_parameter`.

## Upgrading the pinned downloads

The versions and SHA-256s are in `locals.pins` in `nodes.tf`. Change a version
and its SHA-256 together, from its project's own release:

| Download | Where its SHA-256 is published |
|---|---|
| k3s | The release's `sha256sum-amd64.txt`, line `k3s` (github.com/k3s-io/k3s/releases) |
| ECR credential provider | `https://artifacts.k8s.io/binaries/cloud-provider-aws/<version>/linux/amd64/ecr-credential-provider-linux-amd64.sha256` |
| Helm | `https://get.helm.sh/helm-<version>-linux-amd64.tar.gz.sha256sum`, and the release notes. Keep it the same as `.github/workflows/checks.yml` |

A change rebuilds both nodes, so it's a new cluster (ADR-0007, decision 8).
Test a new k3s minor version against the chart locally first
(`deploy/README.md`).

## Checks

```sh
terraform init -backend=false
terraform validate
terraform test     # mocked AWS: IMDS, security group, roles, each node's setup, input checks
```

CI runs `terraform test` in the `terraform test` check.
