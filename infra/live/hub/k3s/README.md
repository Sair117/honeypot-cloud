# infra/live/hub/k3s

The hub's k3s cluster, where `hp-api` and Grafana run
([ADR-0007](../../../../docs/adr/0007-k3s-cluster-on-two-t3-small-nodes.md)):
two nodes from `infra/modules/k3s-cluster`, and the **release** the server
installs. Account A, us-east-1. Owner: Member 3 (@Sair117).

| File | Holds |
|---|---|
| `cluster.tf` | The module: VPC, security group, roles, `hp-k3s-server` and `hp-k3s-agent` |
| `release.tf` | Bucket `hp-k3s-<suffix>` and `release.zip`: `deploy/namespace.yaml`, the chart, and the registry and image tags of this deploy |
| `kill_switch.tf` | The hub's budget kill switch ([module](../../../modules/kill-switch/README.md), ADR-0006): at $60 a month, credits excluded, it stops both nodes and tells `hp-ops` ([`hub/alerts`](../alerts/README.md)) |

This stack uses `var.image_tags`, so CI skips it when the images weren't
pushed.

**Plan:** the first apply (2026-12-06) added 25: 18 in the module, 6 for the
bucket, and the release. The kill switch adds 4 (a budget, its action, and the
action's role and policy). After that, the plan changes
`aws_s3_object.release` only when `deploy/` or an image tag changed, and the
kill switch's action only when the nodes are rebuilt (new instance IDs).

## Starting and stopping

The cluster runs only when someone needs it. **Each node stops itself 6 hours
after it boots.**

- **Start:** EC2 console → us-east-1 → **Instances** → select `hp-k3s-server`
  and `hp-k3s-agent` → **Instance state** → **Start instance**. On the first
  boot (2026-12-06), Session Manager had both nodes after about 30 seconds,
  and the API was serving after about 3.5 minutes. Later boots skip the
  downloads.
- **Stop early:** the same, **Stop instance**.
- **Keep it running longer this time** (a Session Manager shell on each node):
  `sudo systemctl stop hp-k3s-autostop.timer`. The next boot sets it again.
- **If the kill switch stopped them** (an email from `hp-ops`), the month's
  cost passed $60. Find out why before starting them again. Budgets won't run
  the action again until it's reset: Billing → **Budgets** → `hp-kill-switch`
  → the action → **Reset** (ADR-0006).

New nodes (the first apply, or a change that rebuilds them) start on their own.

## Using it

Everything goes through Session Manager; the nodes accept nothing from the
internet.

- **A shell:** EC2 console → the node → **Connect** → **Session Manager**, or
  `aws ssm start-session --target <instance id> --region us-east-1`.
- **kubectl** (on the server): `sudo k3s kubectl get nodes`,
  `sudo k3s kubectl -n honeypot get pods`.
- **Grafana** (from your laptop): `scripts/grafana.sh --profile <profile>`
  (or `scripts\grafana.ps1`) starts the nodes if needed, opens the tunnel and
  the browser ([`scripts/README.md`](../../../../scripts/README.md#grafana-for-the-team)).
  By hand, with either node:

  ```sh
  aws ssm start-session --target <a node's instance id> --region us-east-1 \
    --document-name hp-grafana-tunnel --parameters localPortNumber=3000
  ```

  Then open http://localhost:3000. Visitors see every dashboard as
  read-only Viewers without logging in. To change anything, sign in as
  `admin`. The password (on the server):
  `sudo k3s kubectl -n honeypot get secret hp-grafana-admin -o jsonpath='{.data.admin-password}' | base64 -d`

  **`hp-grafana-tunnel`** (`tunnel.tf`) forwards only to Grafana's NodePort,
  30300; the caller can't pick another port. It's the only document `hp-team`
  may start a session with (`bootstrap/hub/hp_team.tf`), so teammates get
  Grafana and no shell. Admins can still use `AWS-StartPortForwardingSession`
  or a shell.

## How a deploy reaches it

1. A merge changes `deploy/` or an image. CI pushes the images, then the
   approved apply writes a new `release.zip`. Only `gha-apply` may write that
   bucket.
2. Every 5 minutes, the server compares the release with the last one it
   handled. A new one is installed with `helm upgrade --install --wait
   --rollback-on-failure`. A cluster that was stopped installs it when it
   next starts.
3. To see what happened (on the server):
   `sudo journalctl -u hp-k3s-deploy -n 50`, and `sudo helm -n honeypot history hp --kubeconfig /etc/rancher/k3s/k3s.yaml`.

**Grafana** is on in every release once the `hp-grafana` image
(`services/grafana`) is in ECR; until then the release leaves it off. The
merge that adds or changes that image pushes it first, then writes the
release, so the server installs both together.

**A release that failed** was rolled back to the last good one, and isn't
tried again until a new release arrives or the server reboots. To try it
again now:

```sh
sudo rm /var/lib/hp-k3s/failed && sudo systemctl start hp-k3s-deploy
```

**Deploy now** instead of waiting for the timer: `sudo systemctl start hp-k3s-deploy`.

## When something's wrong

| Symptom | Look at |
|---|---|
| A node never becomes Ready | `sudo journalctl -u k3s -n 100` (server) or `-u k3s-agent` (agent). `hp-k3s setup` logs each download and checksum |
| The agent doesn't join | `sudo journalctl -u k3s-agent`: it waits up to 10 minutes for the join token, which the server publishes once k3s is up (`journalctl -u hp-k3s-token`) |
| Pods stuck in `ImagePullBackOff` | The tag must be in ECR. The kubelet pulls with the node role through `/var/lib/rancher/credentialprovider` |
| The API answers 503 | It can't read DynamoDB: the node role, or IMDS. Only the API's pods may reach IMDS (the chart's NetworkPolicy) |
| A deploy stops on "conflict" | Someone edited a chart object by hand (`deploy/README.md`). Undo it, then retry as above |

## Checking a new cluster

After the first apply, and after anything that rebuilds the nodes, in a shell
on the server:

1. `sudo k3s kubectl get nodes`: both `Ready`, version `v1.36.7+k3s1`.
2. `sudo k3s kubectl -n honeypot get pods -o wide`: two `hp-api` pods
   `Running`, one per node. This proves the pull from ECR.
3. The API reads DynamoDB through IMDS:
   `sudo k3s kubectl -n honeypot exec deploy/hp-api -- python -c "import urllib.request; print(urllib.request.urlopen('http://localhost:8000/stats').status)"`
   prints `200`.
4. `sudo journalctl -u hp-k3s-deploy --no-pager | grep 'hp-k3s:'`: a line
   ending `release "…" installed`. (`tail` isn't enough: the 5-minute timer's
   runs that find nothing new log nothing but systemd's own lines.)
5. Only the API's pods reach IMDS. A throwaway pod with another label tries:

   ```sh
   IMG=$(sudo k3s kubectl -n honeypot get deploy hp-api -o jsonpath='{.spec.template.spec.containers[0].image}')
   sudo k3s kubectl -n honeypot run imds-test --rm -i --restart=Never --image="$IMG" --override-type=strategic --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"imds-test","command":["python","-c","import urllib.request as u; u.urlopen(u.Request(\"http://169.254.169.254/latest/api/token\",method=\"PUT\",headers={\"X-aws-ec2-metadata-token-ttl-seconds\":\"60\"}),timeout=5); print(\"REACHED IMDS\")"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}'
   ```

   It must end in `Connection refused` (k3s's network policy controller
   rejects, rather than drops, what the policies don't allow), then
   `pod "imds-test" deleted`. `REACHED IMDS` means the policy isn't working:
   stop the cluster and find out why.

All five passed on 2026-12-06, on the first cluster.

## Teardown

Terraform deletes the nodes, the network and the bucket (it empties it
first). The bucket policy lets only `gha-apply` delete the release, so a
destroy run with your own credentials stops there. Delete the policy first:
S3 → the `hp-k3s-` bucket → **Permissions** → **Bucket policy** → **Delete**.

Then delete the join token, which the server made and Terraform doesn't
manage: Systems Manager → Parameter Store → `/hp/k3s/join-token` →
**Delete**.
