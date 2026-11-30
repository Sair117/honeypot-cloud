# 2. CI logs in with OIDC; the deploy role is broad but gated and fenced

- **Status:** Accepted (PR #2, 2026-11-29)
- **Date:** 2026-11-29
- **Deciders:** @Sair117, @mr-kraken2411, @ArhamKhalid1

## Context

GitHub Actions has to plan and apply Terraform in the hub (account A), and
through it in the spokes (B, C). The repo is public, so its Actions logs are
public, and anyone who can open a PR can change a workflow file.

There were two decisions:
1. **How CI proves who it is to AWS.**
2. **How much the deploy role may do.** Terraform creates Lambdas, IAM roles
   for them, EC2, DynamoDB, Step Functions, S3, SNS and more.

## Decision

**1. OIDC, with no stored AWS keys.** GitHub issues a signed, short-lived token
per run, and AWS swaps it for 1-hour credentials.

The trust policies match the token's `sub` claim **exactly**. We checked the
format this repo's tokens actually carry: GitHub's *immutable* subject,
`repo:Sair117@153018151/honeypot-cloud@1474886765:…`. It includes the owner
and repo IDs, so a deleted-and-recreated repo with the same name can't get
in. That's why it isn't the `repo:owner/name:…` format most tutorials show.

**2. Two roles, split by what they can do and when they can be used:**

| Role | Usable by | Can do |
|---|---|---|
| `gha-plan` | Any PR run (`…:pull_request`) | `ReadOnlyAccess` + state lock files + assume `hp-plan` in B/C. **Explicitly denied** reading `/hp/*` parameters (our API keys) |
| `gha-apply` | Only jobs in the `prod` GitHub Environment (`…:environment:prod`), which requires `main` and a human approval | `AdministratorAccess` + **guardrail Denies** (below) |

**Guardrails on `gha-apply`.** Explicit Denies, which always beat Allows:
- It can't modify the OIDC provider, `gha-plan`, `gha-apply` or `hp-team`, so
  CI can't widen its own trust policy.
- It can't weaken or delete the state bucket, or erase old state versions.
- It can't create IAM users, access keys or passwords, so there are never any
  long-lived credentials.

The bootstrap stack that creates all of this is applied only by a human, from
a laptop, never by CI.

## Consequences

- No AWS secret is stored in GitHub, so none can leak from it. Role ARNs are
  kept as GitHub *secrets* only so the account ID is masked in public logs.
- **The real control on deploys is the gate, not the IAM policy:** a reviewed
  PR, then `main`, then a human approval of the `prod` environment. If that
  gate is bypassed, the attacker gets admin, minus the guardrails. We accept
  this for a 2-week project because:
  - truly least-privilege deploy roles take days of trial and error;
  - each member's Terraform would keep failing on missing permissions;
  - every apply is visible in CloudTrail.
- **PR runs can read most of the hub** (`ReadOnlyAccess`), and a PR author
  could print that data into public logs. Only collaborators can open
  same-repo PRs, fork PRs get no OIDC token, and the API keys are explicitly
  denied. The remaining data (attack records, resource config) isn't secret.
- Terraform must never read secret values: no `data "aws_ssm_parameter"` for
  keys. Lambdas read them at runtime instead.
- **Future hardening** (an extra, if time allows): replace `AdministratorAccess`
  with PowerUser + IAM limited to `hp-*` roles that must carry a permissions
  boundary.
