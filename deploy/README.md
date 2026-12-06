# deploy/

What runs on the hub's k3s cluster (Member 3, @Sair117): one Helm chart,
[`honeypot/`](honeypot/), with `hp-api` (services/api, the read-only API) and
`hp-grafana` (services/grafana, our Grafana image). Nothing here is public.

| File | What |
|---|---|
| `namespace.yaml` | Namespace `honeypot`, with Pod Security **restricted** enforced. Applied before the chart |
| `honeypot/` | The chart |
| `ci-values.yaml` | Placeholder values for checking the chart with no cluster (`.github/scripts/helm-checks.sh`) |

## What the chart creates

| Object | Notes |
|---|---|
| `hp-api` Deployment, 2 replicas | One per node (a node that is down or cordoned doesn't count). New pods must be ready before old ones stop, and each pod keeps answering for 5 s after it's told to stop, so a rollout drops no requests. PodDisruptionBudget: at least 1 |
| `hp-api` Service | ClusterIP: in the cluster only |
| `hp-grafana` Deployment, 1 replica | Its settings, datasource and dashboards are in its image. State is a SQLite file on an `emptyDir`: a restart loses only logins |
| `hp-grafana` Service | NodePort `30300`, for the SSM tunnel |
| Secret `hp-grafana-admin` | The admin password: 32 random characters made at the first install and **kept on every upgrade**. Mounted as a file, never in the environment |
| 4 NetworkPolicies | Below |

**Every container:** a non-root UID (hp-api 10001, Grafana 10472), a
read-only root filesystem, all capabilities dropped, no privilege
escalation, the `RuntimeDefault` seccomp profile, and no service account
token (neither talks to Kubernetes). Images come only from an ECR registry,
by `tree-<hash>` tag: the chart refuses any other registry or tag, and an
empty one.

**Nothing private is in the chart.** The registry (which holds the account
ID) and the two image tags are set at install time:

```sh
kubectl apply -f deploy/namespace.yaml
helm upgrade --install hp deploy/honeypot -n honeypot \
  --set registry=<account>.dkr.ecr.us-east-1.amazonaws.com \
  --set api.image.tag=tree-<hash> --set grafana.image.tag=tree-<hash>
```

On the cluster, nobody runs this by hand. The approved deploy packs
`namespace.yaml`, the chart and the values above into a release
(`infra/live/hub/k3s`), and the k3s server installs each new one within
5 minutes, rolling back if it fails
([ADR-0007](../docs/adr/0007-k3s-cluster-on-two-t3-small-nodes.md)). So a
merge that changes `deploy/` deploys like any other.

## Network policies

Everything is refused unless allowed here, in both directions:

```
laptop --SSM tunnel--> node:30300 --> hp-grafana:3000 --> hp-api:8000 --> DynamoDB, STS (443, public endpoints)
                                                                  \--> metadata service 169.254.169.254:80
```

| Pod | May receive | May send to |
|---|---|---|
| `hp-api` | port 8000, from `hp-grafana` only | the metadata service (80), public addresses on 443 (never private or link-local ranges), DNS |
| `hp-grafana` | port 3000, from inside the pod network (`10.42.0.0/16`) | `hp-api` on 8000, DNS. No internet: plugins are in the image |

**Only `hp-api` reaches the metadata service,** where the node role's
credentials (DynamoDB reads) are. Grafana, and anything else in this
namespace, can't. System pods in `kube-system` aren't limited by these
policies.

## Tested on a local k3s cluster

On k3s **v1.36.7+k3s1** in Docker (2 nodes, traefik and servicelb off), with
the real hp-api image and a stand-in for Grafana, on 2026-12-05:

- **Admission:** Pod Security "restricted" admits every pod. The pods run
  with read-only root filesystems, and their health probes get through the
  default-deny policies.
- **Allowed:** Grafana → hp-api:8000, hp-api → an AWS endpoint on 443.
- **Refused:**
  - Grafana → the Kubernetes API, Grafana → the internet;
  - hp-api → the Kubernetes API (private range), hp-api → Grafana, hp-api →
    port 80 on the internet;
  - a pod in another namespace → hp-api.
- **Grafana's port:**
  - a tunnel to **either** node's `localhost:30300` reaches Grafana,
    whichever node it runs on;
  - another machine hitting a node's IP on 30300 is refused: the policy sees
    its real address, outside the pod network.
- **Spread:** a new version puts one hp-api pod on each node. With one node
  cordoned, both run on the other.
- **Rollouts:** Grafana called hp-api 5 times a second during each rollout.
  Before the 5 s `preStop` pause, 1 request in 222 failed. After it, 0 failed
  in 4 rollouts (about 1,000 requests).
- **Password:** the admin password stays the same across upgrades. It's
  mounted as a file and isn't in the pod's environment.

Not testable locally: the metadata service (a laptop has none) and pulling
from ECR. Both get checked on the real cluster.

## Good to know

- **Helm 4 applies changes server-side.** If someone edits a chart object by
  hand (`kubectl edit`, `kubectl patch`), the next deploy stops with a
  "conflict" error instead of silently overwriting it. Undo the hand edit
  (or delete that object) and deploy again. As with Terraform, only the
  chart changes what the chart made.
- **Reaching Grafana** (the chart's NOTES print this too), from your laptop:

  ```sh
  aws ssm start-session --target <a k3s node's instance id> --region us-east-1 \
    --document-name AWS-StartPortForwardingSession \
    --parameters portNumber=30300,localPortNumber=3000
  ```

  Then open http://localhost:3000 and sign in as `admin`. To get the password
  (a Session Manager shell on the server):
  `sudo k3s kubectl -n honeypot get secret hp-grafana-admin -o jsonpath='{.data.admin-password}' | base64 -d`

## Checks

```sh
bash .github/scripts/helm-checks.sh   # lint, render, the guards, Checkov (if installed)
```

CI runs the same script in the `checkov` job of
`.github/workflows/checks.yml` on every PR, with a pinned Helm release.
