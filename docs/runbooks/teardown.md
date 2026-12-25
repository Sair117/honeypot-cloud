# Teardown runbook

Removes everything the project built in accounts A (hub), B and C, so nothing
billable is left (plan.md, Done means 8). The GitHub repo stays.

**Order matters:** CI destroys every stack first, while its roles still
exist. Then the hub owner removes `bootstrap/hub` from a laptop, and each spoke
owner removes `bootstrap/member-account`.

## 0. Before you start

- [x] The data is exported (2026-12-23): every object in the raw log bucket
  and every DynamoDB table, kept privately outside the repo. The raw logs
  hold attacker IPs and passwords, so they never go into the repo.
- [x] The report and demo are done.

## 1. Merge the teardown PR

It adds the `teardown` workflow (`.github/workflows/teardown.yml`) and turns off
`prevent_destroy` on the three buckets that hold data (raw logs, CloudTrail,
Terraform state), with `force_destroy` so destroy empties them.

The merge starts the usual deploy. Approving it only writes `force_destroy`
into the two hub buckets' state (no change in AWS). Rejecting it is fine too:
the destroy job does the same step itself.

## 2. Run the destroy (hub owner)

Actions → **teardown** → **Run workflow** → branch `main` → approve the
`prod` deployment. The workflow takes no inputs: choosing it and approving it
is the confirmation, so read the approval dialog before you approve.

The job runs as `gha-apply` (spokes through `hp-deploy`):

1. `terraform-stacks.sh destroy` runs `plan -destroy` and applies it for each
   stack in `DESTROY_ORDER`. A stack goes before the stacks whose state it
   reads:

   | # | Stacks |
   |---|---|
   | 1 | `spoke-c/sensors`, `spoke-b/sensors` (the instances stop first) |
   | 2 | `hub/summarize`, `hub/monitoring`, `hub/parser`, `hub/workflow`, `hub/k3s`, `hub/geo` |
   | 3 | `hub/ingestion` (raw bucket emptied), `hub/tables`, `hub/ecr` |
   | 4 | `spoke-c/platform`, `spoke-b/platform`, `hub/platform` (CloudTrail bucket emptied) |
   | 5 | `hub/alerts` (`hp-ops`, last, because everything emails it) |

   It stops at the first stack that fails. Fix the cause and run it again:
   stacks already empty show "No changes".
2. `teardown-leftovers.sh params` deletes the parameters Terraform never
   managed: `/hp/geoip/*`, `/hp/reputation/*` and `/hp/k3s/join-token` in the
   hub (ADR-0005, ADR-0007), and `/hp/sensor/*` in B and C (ADR-0004).
3. `teardown-leftovers.sh inventory` puts a table of what's left in the run
   summary. Expect zeros everywhere except the hub's `hp-tfstate-` bucket. Some
   cells in account C may show `?`: `hp-deploy` may only call ap-south-1 there.

Also gone with the stacks: the `hp-trail` trails, the `hp-kill-switch` budgets
(ADR-0006), the k3s release bucket (CI is the one role its policy lets delete
the release), the ECR images, and the email subscriptions to `hp-ops` and
`hp-attack-alerts`.

## 3. Remove `bootstrap/hub` (hub owner, laptop)

Only after step 2 succeeds: this deletes the state bucket and CI's roles.

```sh
cd bootstrap/hub
aws login                       # the hub admin user, account A
aws sts get-caller-identity     # check the account

# Bring this stack's state back to the laptop: drop the S3 backend, then migrate.
mv backend.tf backend.tf.off
terraform init -migrate-state   # answer "yes"

terraform plan -destroy         # expect: the state bucket, hp-team, the OIDC provider, gha-plan, gha-apply, gha-images
terraform destroy
mv backend.tf.off backend.tf    # leave the repo as it was
rm -f terraform.tfstate terraform.tfstate.backup
```

After this, CI can't log in to AWS any more.

## 4. Remove `bootstrap/member-account` (each spoke owner, laptop)

Only after step 2: the destroy job needs `hp-deploy`.

```sh
cd bootstrap/member-account     # with your local terraform.tfstate
aws login                       # YOUR admin user, YOUR account
terraform destroy               # expect: hp-plan, hp-deploy and their policies
```

Lost the state file? Delete the roles `hp-plan` and `hp-deploy` in the IAM
console instead (delete their inline policies first if the console asks).

## 5. GitHub (repo admin)

- Delete the repository and `prod` environment secrets: the account IDs,
  `SENSOR_*` and the API keys.
- Actions → **terraform** → **Disable workflow**, so later pushes don't fail
  trying to log in. The `checks` workflow can stay.

## 6. Outside AWS

- Revoke the API keys at the providers: AbuseIPDB and MaxMind.
- A day later, check each account's bill (Billing → Bills) for anything still
  charging. The hub's manual alert budgets ($30, $60, $90) can stay as a guard,
  or be deleted in the console.
