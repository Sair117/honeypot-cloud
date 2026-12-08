# 7. The k3s cluster: two t3.small nodes, run only when needed, deploys pulled from a release

- **Status:** Proposed
- **Date:** 2026-12-06
- **Deciders:** @Sair117, @mr-kraken2411, @ArhamKhalid1

## Context

The plan runs FastAPI and Grafana on k3s in the hub, not EKS, whose control
plane alone costs about $73 a month (plan.md, Key decisions). It asks for two
nodes, kubectl over Session Manager, no inbound traffic from the internet, and
a NetworkPolicy so that only the API's pods reach IMDS (plan.md, Security
controls: Network, Cluster). The API (`services/api`) and the chart
(`deploy/honeypot`) are built. Building the cluster, we found:

- **The plan says t4g.small, but our images are x86_64 only.** CI builds
  every image for `linux/amd64` (`.github/scripts/images.sh`). t3.small has the
  same 2 GiB, and the Free plan can launch it.
- **Nobody needs the cluster all month.** Two t3.small nodes with their public
  IPv4 addresses cost about $38 a month of credits if they never stop. The
  team needs the cluster while building dashboards and for the demo.
- **GitHub Actions can't reach the cluster.** The nodes take no inbound
  traffic, so CI can't run `helm` against the Kubernetes API, and a node that
  is stopped can't take a command at deploy time.
- **The plan role can't read Parameter Store under `/hp/`** (ADR-0004,
  public logs). A value Terraform writes, and must read back on every plan,
  can't live there. The chart is also too big for a parameter (4 KB standard).
- **A pod on k3s has no AWS identity of its own.** EKS's IRSA and Pod Identity
  need EKS, or a public OIDC issuer for the cluster.
- **The chart needs the registry and both image tags at install time,** and
  the Grafana image (`services/grafana`) doesn't exist yet.

## Decision

**1. Two nodes, kept small.** `hp-k3s-server` and `hp-k3s-agent`: t3.small,
Amazon Linux 2023, in their own VPC (one public subnet, no NAT Gateway, no VPC
endpoints). k3s `v1.36.7+k3s1`, the version the chart was tested on, with a
single server and its embedded datastore. Turned off because nothing uses
them: the ingress controller, the load balancer, metrics-server, the local
volume provisioner and the HelmChart controller. Secrets encryption is on.
Built by `infra/modules/k3s-cluster`, deployed by `infra/live/hub/k3s`.

**2. It runs only when needed.** Each node stops itself 6 hours after every
boot: a systemd timer powers it off, and EC2 stops it
(`instance_initiated_shutdown_behavior = stop`). Start both from the EC2
console. Every boot step can run again safely, so a node can be stopped at any
time, even during its first boot. The hub's budget kill switch (ADR-0006,
$60, `infra/live/hub/k3s/kill_switch.tf`) is the backstop.

**3. Nothing reaches the nodes from outside.** Their security group admits
only each other (the k3s API, the kubelet, flannel's VXLAN). Out, HTTPS only.
Each node gets an auto-assigned public IPv4 address, outbound only and free
while stopped. People use Session Manager (Default Host Management): a shell
for `sudo k3s kubectl`, and a port-forward to Grafana's NodePort 30300.

**4. One role per node, read-only where it matters.** Both `hp-k3s-server`
and `hp-k3s-agent` may pull `hp-api` and `hp-grafana`, and `GetItem` and
`Query` the four tables the API reads, with their indexes. Nothing else on
project data. The server also reads the release object and writes the join
token; the agent reads the join token. IMDSv2 hop limit 2 lets the API's pods
use their node's role. The chart's NetworkPolicy lets only the API's pods reach
IMDS. The kubelet pulls from ECR through AWS's credential provider.

**5. Downloads are pinned by SHA-256.** k3s, AWS's ECR credential provider and
Helm (the same version CI uses) are downloaded at boot and checked against
the SHA-256 their projects publish. That value is pinned in `nodes.tf`, and a
mismatch stops the boot.

**6. The join token never leaves AWS.** The server publishes its own token as
the `SecureString` `/hp/k3s/join-token`. The agent fetches it before every
start, so it isn't in user data, Terraform or its state. The server's private
address is fixed. A rebuilt server is a new cluster, so the agent is rebuilt
with it (`replace_triggered_by`).

**7. Deploys are pulled, from a release the approved deploy writes.**
`infra/live/hub/k3s` packs `deploy/namespace.yaml`, the chart and a values file
(the registry and this deploy's image tags) into `release.zip`, in a private
bucket that only `gha-apply` may write. The zip is the same bytes for the same
files, so the plan shows it only when the chart or a tag changed. Every
5 minutes, the server checks for a new release. When there is one, it runs
`helm upgrade --install --wait --rollback-on-failure`, and remembers how that
went: a release that failed isn't tried again until a new one arrives or the
server reboots. A merge while the cluster is stopped is installed when it next
starts. The terraform workflow now also runs for changes to `deploy/`.
There's no release until the `hp-api` image exists, and Grafana stays off
until its image does.

**8. The cluster keeps no data.** The API reads DynamoDB, Grafana's settings
are in its image, and Grafana's admin password is generated again if the
cluster is rebuilt. Rebuilding is safe, and it's how k3s and the pinned tools
are upgraded.

## Alternatives considered

- **EKS:** about $73 a month for the control plane alone (never-use list).
- **t4g.small, as planned:** arm64. Multi-arch images would double the time CI
  spends building and scanning, for the same 2 GiB.
- **One node:** "one API pod per node" and the disruption budget would mean
  nothing, and a t3.micro (1 GiB) is too small for the server and Grafana.
- **Always on:** about $38 a month of credits, for a cluster used a few hours
  a week.
- **CI pushes deploys.** `helm` from GitHub Actions needs the Kubernetes API
  open to the internet. An SSM command from the deploy job needs the cluster
  running at deploy time, and would let `gha-apply` run commands on the nodes.
- **A GitOps controller (Argo CD, Flux):** more components competing for
  each node's 2 GiB, and access to GitHub. The release object gives the same
  "the cluster runs what `main` says" with one short script.
- **The release in Parameter Store:** the plan role can't read `/hp/`, and
  the chart is over the 4 KB limit of a standard parameter.
- **A per-pod AWS identity:** needs a public OIDC issuer for the cluster
  (a discovery document in S3, an IAM OIDC provider). That's more to build and
  secure than a read-only node role plus the NetworkPolicy.
- **Elastic IPs, to pin the roles' credentials to the nodes' addresses as the
  sensors do:** $3.60 a month each, even while stopped, to protect credentials
  that can only read.

## Consequences

- **Cost** (credits; us-east-1 on-demand prices):
  - Running: about $0.05 an hour for both nodes (2 × $0.0208 for t3.small,
    2 × $0.005 for public IPv4), so about $0.31 for a 6-hour session.
  - Stopped: about $2.56 a month for the two 16 GB gp3 volumes.
  - The bucket, the parameter and ECR pulls in the same region cost next to
    nothing.
- **New nodes start running.** An apply that builds or replaces them starts
  them; the 6-hour stop limits that cost.
- **The first boot is the slowest** (OS updates, downloads). On the first
  cluster (2026-12-06) the API was serving about 3.5 minutes after boot. A
  new release is installed within 5 minutes once the cluster is up.
- **Only the hub owner can start or stop the cluster,** since `hp-team` is
  read-only. If teammates need to, a narrow start/stop permission is a
  `bootstrap/hub` change.
- **The nodes' credentials aren't pinned to an address,** unlike the sensors'.
  They can only read the project's data, and only the API's pods reach IMDS.
- **The NetworkPolicies cover the `honeypot` namespace only.** The only
  other pods are k3s's own (CoreDNS), which could reach IMDS. Anything we add
  runs in `honeypot`, under the same policies.
- **The API's pods share their node's role.** On the server, that includes
  writing the join token, so a compromised API pod could break the agent's
  next join. It couldn't read or change project data.
- **Upgrading** k3s, Helm or the credential provider means changing a version
  and its SHA-256 together in `nodes.tf`. That rebuilds both nodes.
- **Hand edits block deploys.** Helm 4 applies changes server-side, so the next
  deploy stops on a conflict (deploy/README.md). A failed release stays failed
  until there's a new one or the server reboots (stack README).
- **Teardown** must also delete `/hp/k3s/join-token`, which the server made
  and Terraform doesn't manage. Nobody but `gha-apply`, admins included, can
  write or delete a release, so a destroy run with anyone else's credentials
  deletes the bucket policy first (stack README).
