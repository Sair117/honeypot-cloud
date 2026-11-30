# How GitHub Actions logs in to AWS: OIDC, with no stored keys.
#
# On each run, GitHub hands the workflow a short-lived signed token that says
# "I am repo X, running for event Y". AWS checks GitHub's signature, compares
# the token's claims with the role's trust policy, and if they match returns
# 1-hour credentials. Nothing secret is stored in GitHub, so nothing can leak.

locals {
  # The exact `sub` claim prefix GitHub puts in this repo's tokens. This repo
  # uses GitHub's *immutable* subject format, which includes the owner and repo
  # IDs: if the repo were deleted and someone re-created one with the same name,
  # its IDs would differ and AWS would refuse it. Read from:
  #   gh api repos/Sair117/honeypot-cloud/actions/oidc/customization/sub
  github_sub_prefix = "repo:Sair117@153018151/honeypot-cloud@1474886765"

  # Who `sub` says is calling, for each kind of run.
  sub_pull_request = "${local.github_sub_prefix}:pull_request"        # any PR into this repo
  sub_prod_env     = "${local.github_sub_prefix}:environment:prod"    # a job in the approval-gated `prod` environment
  sub_main_branch  = "${local.github_sub_prefix}:ref:refs/heads/main" # a job on `main` with no environment
}

# Registers GitHub as an identity provider AWS will accept tokens from.
# AWS verifies GitHub's certificate itself, so no thumbprint is needed.
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# ----------------------------------------------------------------------------
# gha-plan: used by PR checks. Can read, can't change anything.
# ----------------------------------------------------------------------------

data "aws_iam_policy_document" "gha_plan_trust" {
  statement {
    sid     = "GitHubPullRequestsFromThisRepo"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Exact match, no wildcards: only PR runs of this repo.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.sub_pull_request]
    }
  }
}

resource "aws_iam_role" "gha_plan" {
  name               = "gha-plan"
  description        = "GitHub Actions PR checks: read-only, runs terraform plan"
  assume_role_policy = data.aws_iam_policy_document.gha_plan_trust.json
}

resource "aws_iam_role_policy_attachment" "gha_plan_read_only" {
  role       = aws_iam_role.gha_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "gha_plan_extras" {
  # Same as hp-team: plan needs to take the state lock.
  statement {
    sid       = "TerraformPlanLockFiles"
    actions   = ["s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.tfstate.arn}/*.tflock"]
  }

  # To plan the spoke stacks, hop into the read-only hp-plan role in B and C.
  statement {
    sid       = "AssumeSpokePlanRoles"
    actions   = ["sts:AssumeRole"]
    resources = [for id in local.teammate_account_ids : "arn:aws:iam::${id}:role/hp-plan"]
  }

  # Anyone who can open a PR can change the workflow, and this public repo's
  # Actions logs are public. So PR runs must never be able to read our
  # secrets, by any route (ADR-0004, decision 5). Terraform only ever refers
  # to these parameters by name.
  #   - ssm:GetParameter* is all four calls that return a value, including
  #     GetParameterHistory (old values).
  #   - A path query (GetParametersByPath) is checked against the PATH, not
  #     the parameters it returns, so the paths above /hp/* are denied too.
  statement {
    sid     = "NeverReadProjectSecrets"
    effect  = "Deny"
    actions = ["ssm:GetParameter*"]
    resources = [
      "arn:aws:ssm:*:${var.hub_account_id}:parameter/",
      "arn:aws:ssm:*:${var.hub_account_id}:parameter/hp",
      "arn:aws:ssm:*:${var.hub_account_id}:parameter/hp/*",
    ]
  }

  # Backstop: no decrypting through Parameter Store at all, so no SecureString
  # value can come back by a route we didn't think of. The aws/ssm key lets
  # everyone in the account decrypt, so only a deny can stop it.
  statement {
    sid       = "NeverDecryptThroughSsm"
    effect    = "Deny"
    actions   = ["kms:Decrypt"]
    resources = ["*"]

    condition {
      test     = "StringLike"
      variable = "kms:ViaService"
      values   = ["ssm.*.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "gha_plan_extras" {
  name   = "plan-locks-spokes-no-secrets"
  role   = aws_iam_role.gha_plan.id
  policy = data.aws_iam_policy_document.gha_plan_extras.json
}

# ----------------------------------------------------------------------------
# gha-apply: used by the deploy workflow, after a human approves.
# ----------------------------------------------------------------------------

data "aws_iam_policy_document" "gha_apply_trust" {
  statement {
    sid     = "GitHubProdEnvironmentOnly"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Only jobs in the `prod` environment. GitHub only lets a job enter `prod`
    # from `main` and after a reviewer approves (set up on Day 3).
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.sub_prod_env]
    }
  }
}

resource "aws_iam_role" "gha_apply" {
  name               = "gha-apply"
  description        = "GitHub Actions deploys: prod environment only, after approval"
  assume_role_policy = data.aws_iam_policy_document.gha_apply_trust.json
}

# Terraform creates almost every kind of resource (Lambdas, roles, k3s nodes,
# ...), so the deploy role needs broad power. The real control is the gate in
# front of it: reviewed PR -> main -> human approval. See ADR-0002.
resource "aws_iam_role_policy_attachment" "gha_apply_admin" {
  #checkov:skip=CKV_AWS_274:Deploy role must manage most services; it is gated by PR review + prod approval and fenced by gha_apply_guardrails (ADR-0002)
  role       = aws_iam_role.gha_apply.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# Guardrails: explicit Denies always beat Allows, so even an "admin" CI can't
# do these.
data "aws_iam_policy_document" "gha_apply_guardrails" {
  # 1. CI can't change who may log in as CI (or as a teammate). Otherwise one
  #    bad merge could widen its own trust policy and lock the change in.
  statement {
    sid    = "ProtectBootstrapIdentity"
    effect = "Deny"
    actions = [
      "iam:Create*", "iam:Delete*", "iam:Update*", "iam:Put*",
      "iam:Attach*", "iam:Detach*", "iam:Tag*", "iam:Untag*",
      "iam:AddClientIDToOpenIDConnectProvider",
      "iam:RemoveClientIDFromOpenIDConnectProvider",
    ]
    resources = [
      aws_iam_openid_connect_provider.github.arn,
      aws_iam_role.gha_plan.arn,
      "arn:aws:iam::${var.hub_account_id}:role/gha-apply",
      aws_iam_role.gha_images.arn,
      aws_iam_role.hp_team.arn,
    ]
  }

  # 2. CI can write state, but can't weaken or delete the bucket, or erase
  #    the old versions we'd roll back to.
  statement {
    sid    = "ProtectStateBucket"
    effect = "Deny"
    actions = [
      "s3:DeleteBucket", "s3:PutBucket*", "s3:DeleteBucketPolicy",
      "s3:PutEncryptionConfiguration", "s3:PutLifecycleConfiguration",
      "s3:DeleteObjectVersion",
    ]
    resources = [
      aws_s3_bucket.tfstate.arn,
      "${aws_s3_bucket.tfstate.arn}/*",
    ]
  }

  # 3. No long-lived credentials, ever: IAM users, access keys, passwords.
  statement {
    sid    = "NoLongLivedCredentials"
    effect = "Deny"
    actions = [
      "iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile",
      "iam:UpdateLoginProfile", "iam:CreateServiceSpecificCredential",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "gha_apply_guardrails" {
  name   = "guardrails"
  role   = aws_iam_role.gha_apply.id
  policy = data.aws_iam_policy_document.gha_apply_guardrails.json
}

# ----------------------------------------------------------------------------
# gha-images: pushes container images to ECR, from `main` only.
# ----------------------------------------------------------------------------
# Pushing an image changes nothing that runs. A sensor only switches to a new
# image when a reviewed Terraform change, applied after approval, points it
# there. So this role needs no approval gate, and in exchange it can do almost
# nothing: push to the project's ECR repositories and read what's in them. It
# can't create or delete repositories or images (Terraform does that). The
# workflow builds and scans images *before* it logs in, so the build and the
# scanner never run with AWS credentials. See ADR-0003.

data "aws_iam_policy_document" "gha_images_trust" {
  statement {
    sid     = "GitHubMainBranchOnly"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Only jobs running on `main` (pushes and manual runs there), never PRs.
    # A job inside an environment gets a different `sub`, so it can't use
    # this role either.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [local.sub_main_branch]
    }
  }
}

resource "aws_iam_role" "gha_images" {
  name               = "gha-images"
  description        = "GitHub Actions on main: push container images to the project's ECR repositories, nothing else"
  assume_role_policy = data.aws_iam_policy_document.gha_images_trust.json
}

data "aws_iam_policy_document" "gha_images_push" {
  # Logging in to ECR. This action has no resource-level permissions.
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  # Push, and read back (to skip an image that's already there). Only the
  # project's repositories (hp-*), only in the hub's region.
  statement {
    sid = "PushToProjectRepos"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:InitiateLayerUpload",
      "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload",
      "ecr:PutImage",
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
      "ecr:DescribeImages",
    ]
    resources = ["arn:aws:ecr:us-east-1:${var.hub_account_id}:repository/hp-*"]
  }
}

resource "aws_iam_role_policy" "gha_images_push" {
  name   = "ecr-push-project-repos"
  role   = aws_iam_role.gha_images.id
  policy = data.aws_iam_policy_document.gha_images_push.json
}
