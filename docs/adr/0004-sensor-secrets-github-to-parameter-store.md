# 4. Sensor secrets: kept in GitHub, copied to Parameter Store by the approved deploy, read by each sensor at boot

- **Status:** Accepted (PR #16, 2026-11-30). Built in PR #19. The hub's API
  keys take the same route ([ADR-0005](0005-hub-secrets-same-route.md))
- **Date:** 2026-11-30
- **Deciders:** @Sair117, @mr-kraken2411, @ArhamKhalid1

## Context

Each sensor needs two private values while it runs:
- **Its persona:** the 7 `COWRIE_...` variables in
  `sensor/persona/persona.env.example` (hostname, SSH banner, `ssh -V`,
  kernel strings). A public persona lets attackers fingerprint the honeypot.
- **Its login rules:** Cowrie's `userdb.txt`, the logins it accepts.

**Both fail open if they're missing.** Cowrie falls back to its public
defaults (a known honeypot fingerprint) and to accepting almost any login
(`sensor/README.md`).

**Already decided:**
- The repo holds templates only. The real values are GitHub Environment
  secrets, injected by CI (`plan.md`, Persona; `conventions.md`, Secrets).
- Terraform never reads secret values, so they never land in state or plans
  (`conventions.md`, Terraform).
- Secrets Manager and customer-managed KMS keys are on the never-use list.
- PR runs are read-only, but a PR author could print what they read into the
  public logs, so the read-only CI roles must be denied secrets
  ([ADR-0002](0002-ci-identity-oidc-and-gated-deploy-role.md)).

**Not yet decided:** how a value gets from GitHub onto a sensor.

**Two gaps found while checking.** We checked with the IAM policy simulator
on 2026-11-30:
- **Hub `gha-plan`:** its deny blocks reading `/hp/...` parameters one at a
  time, but two calls get around it:
  - `GetParameterHistory`, which returns old values;
  - `GetParametersByPath` on `/hp`, which returns every value under it.
    AWS checks a path query against the path, not against the parameters
    it returns.
- **Spoke `hp-plan`:** no deny at all.

Nothing secret is stored yet, so nothing has leaked.

## Decision

**1. GitHub holds the values,** as secrets of the `prod` environment, two per
sensor:

| Secret | Contents |
|---|---|
| `SENSOR_<CODE>_PERSONA` | That sensor's `persona.env`: the 7 `COWRIE_...` lines |
| `SENSOR_<CODE>_USERDB` | That sensor's `userdb.txt` |

- **`<CODE>`** is `USE1`, `EUW1` or `APS1`.
- **Only jobs in `prod` can read them:** after a merge to `main` and a human
  approval. PR jobs can't.
- **Who stores them:**
  1. The sensors' owner writes the files from the templates and sends them
     privately.
  2. The repo admin stores them with `gh secret set --env prod`. On a personal
     repo, only the admin can set secrets.
  3. Both delete their local copies.

**2. The approved deploy copies them to Parameter Store,** before Terraform
runs. A step in the `apply` job (`.github/scripts/sensor-secrets.sh`) gets
the secrets in its own environment. No other step sees them.

- **Where they go:** for each sensor whose secrets are set, the step writes
  `/hp/sensor/<code>/persona` and `/hp/sensor/<code>/userdb` as
  `SecureString`. It writes into the sensor's own account and region,
  through `hp-deploy`:

  | Sensor | Account | Region |
  |---|---|---|
  | `use1` | B | us-east-1 |
  | `euw1` | B | eu-west-1 |
  | `aps1` | C | ap-south-1 |

- **Free:** standard tier, with the AWS-managed key `aws/ssm`. Each value can
  be at most 4 KB.
- **Writes only what changed,** so each deploy doesn't add a new version.
- **Checks before writing (fail closed):**
  - the persona has all 7 variables, and none is empty;
  - the banner starts with `SSH-2.0-` and names the same OpenSSH version as
    `ssh -V` (proof test 5);
  - the login rules aren't empty, and don't accept any password for any user
    (`*:x:*`, or a match-everything regex like `*:x:/.*/`);
  - neither still has the template's placeholder values;
  - each value fits in 4 KB.

  Windows line endings are removed first. Anyone can run the same checks
  locally, with no AWS, before sending their files:
  `bash .github/scripts/sensor-secrets.sh check persona.env userdb.txt`.

  If a check or a write fails, the job stops before Terraform runs.
- **Never printed:**
  - values pass through files only readable by the job's own user, never on
    a command line;
  - every value is also masked in the log;
  - the step prints only lines like `use1: persona updated` or
    `use1: userdb unchanged`.

**3. Terraform never sees them.**
- The sensor module refers to the two parameters by name only, in the
  instance role's policy and in the boot script.
- They aren't Terraform resources. So they're never in state, plans or PR
  comments, and `terraform destroy` doesn't remove them.

**4. Each sensor reads only its own, every time it starts.**
- **What its role may read:** the instance role `hp-sensor-<code>` may
  `ssm:GetParameters` on `parameter/hp/sensor/<code>/*`, in its own account
  and region, and nothing else in Parameter Store.
- **No KMS permission needed:** the `aws/ssm` key lets every principal in
  the account decrypt.
- **A boot service fetches them:** a systemd service runs on every start.
  - It writes them to `/run/hp/`, which lives in memory, not on disk.
    (Docker does keep Cowrie's environment, so the persona, in its container
    record under `/var/lib/docker` while Cowrie runs. That's root-only, on
    the encrypted root disk, and gone when the container is removed.)
  - Only root and Cowrie's user can read them there.
  - Then it starts the containers. The persona goes in as Cowrie's env file,
    and the login rules as its read-only `userdb.txt`.
- **Fails closed:** if either value is missing, empty or incomplete, Cowrie
  doesn't start. A sensor with no persona is worse than no sensor.
- **Cowrie's container still can't use the role:** it can't reach IMDS (hop
  limit 1).

**5. The read-only roles can't read any project secret, by any route.** In the
hub (`gha-plan`) and in each spoke (`hp-plan`), deny:
- **`ssm:GetParameter*`** (all four calls that return a value) on `/hp/*`, and
  on the paths above it, `/hp` and `/`;
- **`kms:Decrypt` through SSM**, as a backstop. This blocks every way of
  reading a `SecureString` value, even one we didn't think of.

This also closes the two gaps in the hub.

## Alternatives considered

- **Pass the values to Terraform as sensitive variables** (into user data, or
  into SSM resources). It's the least code, but:
  - the values land in Terraform state;
  - user data is readable by anyone with read-only access, PR runs included;
  - it breaks "Terraform never reads secret values".
- **Spoke owners type the values into Parameter Store by hand.** There'd be no
  secrets in CI at all, but:
  - it's a manual step per sensor, per account;
  - nothing checks the values;
  - it isn't what the plan promised ("injected by CI").
- **Secrets Manager.** It's made for this, but it's on the never-use list.
- **Bake them into the image.** The image is built by a public repo's CI.
  Every sensor would share one persona, and changing it would mean a rebuild.
- **Send them with SSM Run Command.** Run Command keeps each command's inputs
  in its history, so the values would be readable there.

## Consequences

- **Changing a value takes three steps:**
  1. Update the secret.
  2. Run the workflow by hand (Actions → terraform → Run workflow), and
     approve it. Changing a secret doesn't start a run.
  3. Reboot the sensor. It reads its values only when it starts.
- **Set a sensor's secrets before its first deploy.** Without them, the
  sensor stays dark. That's safe, but it looks like a broken deploy.
- **Don't set `SENSOR_APS1_*` until account C is bootstrapped.** Otherwise
  the write to C fails and stops the apply.
- **Spoke owners can read their own sensors' values,** because they're admins
  of their account. That's fine: the point is keeping the values out of the
  public repo and logs, not hiding them from the team.
- **Teardown has to delete `/hp/sensor/*` itself,** because Terraform
  doesn't manage those parameters.
- **Canary tokens (later) use the same route:** `SENSOR_<CODE>_<NAME>` becomes
  `/hp/sensor/<code>/<name>`.
- **Work this creates:**

  | Who | What |
  |---|---|
  | @Sair117 | The `apply` step and `sensor-secrets.sh`. The read denies: in `bootstrap/hub` (applied by @Sair117) and in `bootstrap/member-account` (re-applied by @mr-kraken2411 in B, first applied by @ArhamKhalid1 in C). Storing the secrets |
  | @mr-kraken2411 | In the sensor module: the role's read permission, the boot service, the fail-closed start. The persona and login rules for each sensor |
