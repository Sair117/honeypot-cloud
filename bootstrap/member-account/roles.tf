# The two doors CI uses to get into a spoke account (B or C).
#
# CI never logs in to a spoke directly. It logs in to the hub with OIDC
# (gha-plan / gha-apply), then "hops" into the matching role here:
#
#   PR checks:  GitHub -> gha-plan  (hub) -> hp-plan   (this account): read-only
#   Deploys:    GitHub -> gha-apply (hub) -> hp-deploy (this account): deploys sensors
#
# Each role trusts exactly ONE role in the hub. Not "the hub account", just
# that role, so nothing else in the hub can step in here.

locals {
  gha_plan_arn  = "arn:aws:iam::${var.hub_account_id}:role/gha-plan"
  gha_apply_arn = "arn:aws:iam::${var.hub_account_id}:role/gha-apply"
}

# ----------------------------------------------------------------------------
# hp-plan: read-only, for `terraform plan` on PRs.
# ----------------------------------------------------------------------------

data "aws_iam_policy_document" "hp_plan_trust" {
  statement {
    sid     = "OnlyHubGhaPlan"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [local.gha_plan_arn]
    }
  }
}

resource "aws_iam_role" "hp_plan" {
  name               = "hp-plan"
  description        = "CI PR checks from the hub (gha-plan): read-only"
  assume_role_policy = data.aws_iam_policy_document.hp_plan_trust.json
}

resource "aws_iam_role_policy_attachment" "hp_plan_read_only" {
  role       = aws_iam_role.hp_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# ----------------------------------------------------------------------------
# hp-deploy: deploys the sensors, only when called by the hub's gha-apply.
# ----------------------------------------------------------------------------

data "aws_iam_policy_document" "hp_deploy_trust" {
  statement {
    sid     = "OnlyHubGhaApply"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [local.gha_apply_arn]
    }
  }
}

resource "aws_iam_role" "hp_deploy" {
  name               = "hp-deploy"
  description        = "CI deploys from the hub (gha-apply, after prod approval)"
  assume_role_policy = data.aws_iam_policy_document.hp_deploy_trust.json
}

# Broad, for the same reason as gha-apply (see ADR-0002): the gate in front
# of it (review -> main -> approval) is the main control, and the guardrails
# below fence it in.
resource "aws_iam_role_policy_attachment" "hp_deploy_admin" {
  #checkov:skip=CKV_AWS_274:Deploy role for sensor stacks; only gha-apply (prod-gated) can assume it, and it's fenced by hp_deploy_guardrails (ADR-0002)
  role       = aws_iam_role.hp_deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

data "aws_iam_policy_document" "hp_deploy_guardrails" {
  # 1. CI can't change the doors it came in through.
  statement {
    sid    = "ProtectBootstrapRoles"
    effect = "Deny"
    actions = [
      "iam:Create*", "iam:Delete*", "iam:Update*", "iam:Put*",
      "iam:Attach*", "iam:Detach*", "iam:Tag*", "iam:Untag*",
    ]
    resources = [
      aws_iam_role.hp_plan.arn,
      "arn:aws:iam::${var.spoke_account_id}:role/hp-deploy",
    ]
  }

  # 2. No long-lived credentials, ever.
  statement {
    sid    = "NoLongLivedCredentials"
    effect = "Deny"
    actions = [
      "iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile",
      "iam:UpdateLoginProfile", "iam:CreateServiceSpecificCredential",
    ]
    resources = ["*"]
  }

  # 3. Region fence: CI can only build in this account's sensor regions. A
  #    typo (or a bad merge) can't start spending credits somewhere we never
  #    look. Global services (IAM, STS, billing, ...) aren't tied to a
  #    region, so they're exempt.
  statement {
    sid    = "OnlySensorRegions"
    effect = "Deny"
    not_actions = [
      "iam:*", "sts:*", "budgets:*", "ce:*", "cur:*", "freetier:*",
      "organizations:*", "account:*", "support:*", "health:*", "pricing:*",
      "cloudfront:*", "route53:*",
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = var.allowed_regions
    }
  }
}

resource "aws_iam_role_policy" "hp_deploy_guardrails" {
  name   = "guardrails"
  role   = aws_iam_role.hp_deploy.id
  policy = data.aws_iam_policy_document.hp_deploy_guardrails.json
}
