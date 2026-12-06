# infra/live/hub/k3s

The hub's k3s cluster, where `hp-api` and Grafana run
([ADR-0007](../../../../docs/adr/0007-k3s-cluster-on-two-t3-small-nodes.md)):
two nodes from `infra/modules/k3s-cluster`, and the **release** the server
installs. Account A, us-east-1. Owner: Member 3 (@Sair117).

| File | Holds |
|---|---|
| `cluster.tf` | The module: VPC, security group, roles, `hp-k3s-server` and `hp-k3s-agent` |
| `release.tf` | Bucket `hp-k3s-<suffix>` and `release.zip`: `deploy/namespace.yaml`, the chart, and the registry and image tags of this deploy |

This stack uses `var.image_tags`, so CI skips it when the images weren't
pushed.

**Expected plan, first time:** 24 to add (18 in the module, 6 for the bucket),
25 once the `hp-api` image exists (the release). After that, the plan changes
`aws_s3_object.release` only when `deploy/` or an image tag changed.

## Starting and stopping

The cluster runs only when someone needs it. **Each node stops itself 6 hours
after it boots.**

- **Start:** EC2 console → us-east-1 → **Instances** → select `hp-k3s-server`
  and `hp-k3s-agent` → **Instance state** → **Start instance**. The first boot
  takes a few minutes longer than later ones (OS updates and downloads).
- **Stop early:** the same, **Stop instance**.
- **Keep it running longer this time** (a Session Manager shell on each node):
  `sudo systemctl stop hp-k3s-autostop.timer`. The next boot sets it again.

New nodes (the first apply, or a change that rebuilds them) start on their own.

## Using it

Everything goes through Session Manager; the nodes accept nothing from the
internet.

- **A shell:** EC2 console → the node → **Connect** → **Session Manager**, or
  `aws ssm start-session --target <instance id> --region us-east-1`.
- **kubectl** (on the server): `sudo k3s kubectl get nodes`,
  `sudo k3s kubectl -n honeypot get pods`.
- **Grafana** (from your laptop; either node works):

  ```sh
  aws ssm start-session --target <a node's instance id> --region us-east-1 \
    --document-name AWS-StartPortForwardingSession \
    --parameters portNumber=30300,localPortNumber=3000
  ```

  Open http://localhost:3000 and sign in as `admin`. The password (on the
  server):
  `sudo k3s kubectl -n honeypot get secret hp-grafana-admin -o jsonpath='{.data.admin-password}' | base64 -d`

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

**No release yet** until the `hp-api` image exists. Grafana stays off until
the `hp-grafana` image does.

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
4. `sudo journalctl -u hp-k3s-deploy | tail`: `release ... installed`.

## Teardown

Terraform deletes the nodes, the network and the bucket (it empties it
first). The bucket policy lets only `gha-apply` delete the release, so a
destroy run with your own credentials stops there. Delete the policy first:
S3 → the `hp-k3s-` bucket → **Permissions** → **Bucket policy** → **Delete**.

Then delete the join token, which the server made and Terraform doesn't
manage: Systems Manager → Parameter Store → `/hp/k3s/join-token` →
**Delete**.
