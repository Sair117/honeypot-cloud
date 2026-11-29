# hp-team: how teammates get into the hub (account A).
#
# Teammates never get IAM users in A. They sign in to their OWN account (B or C)
# and "switch role" into hp-team. A has one front door, with a list of who may
# use it, and nobody has a password or access key for A that could leak.
#
# What the role can do: look at everything (logs, DynamoDB items, S3 objects,
# Lambda config) and run `terraform plan`. It cannot change anything. Changes
# to the hub go through a PR and CI (gha-apply, Day 2-3).

locals {
  teammate_account_ids = values(var.teammate_account_ids)
}

data "aws_iam_policy_document" "hp_team_trust" {
  statement {
    sid     = "TeammateIamUsersWithMfa"
    actions = ["sts:AssumeRole"]

    # Trust the teammates' accounts...
    principals {
      type        = "AWS"
      identifiers = [for id in local.teammate_account_ids : "arn:aws:iam::${id}:root"]
    }

    # ...but only their IAM users, not roles. Accounts B and C run the
    # attacker-facing sensors. If a sensor is ever taken over, its instance
    # role must not be able to step into the hub.
    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = [for id in local.teammate_account_ids : "arn:aws:iam::${id}:user/*"]
    }

    # ...and only if they signed in with MFA.
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }

  # Teammates who sign in through IAM Identity Center (an `awsapps.com/start`
  # SSO portal) arrive as a role, not a user: Identity Center creates one per
  # permission set, always under the protected path below. Only Identity Center
  # can create roles there, so a sensor's instance role still can't match.
  #
  # Identity Center checks MFA itself at sign-in, but doesn't pass the MFA
  # flag on, so this statement can't require it. MFA must be on in their
  # Identity Center settings instead.
  statement {
    sid     = "TeammateIdentityCenterUsers"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [for id in local.teammate_account_ids : "arn:aws:iam::${id}:root"]
    }

    # Covers both ARN shapes: with a region segment, and without one (when
    # Identity Center lives in us-east-1).
    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = [for id in local.teammate_account_ids : "arn:aws:iam::${id}:role/aws-reserved/sso.amazonaws.com/*"]
    }
  }
}

resource "aws_iam_role" "hp_team" {
  name               = "hp-team"
  description        = "Teammates from accounts B and C: read-only access to the hub plus terraform plan"
  assume_role_policy = data.aws_iam_policy_document.hp_team_trust.json
}

# AWS-managed read-only policy: read everything, change nothing.
resource "aws_iam_role_policy_attachment" "hp_team_read_only" {
  role       = aws_iam_role.hp_team.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# `terraform plan` takes a lock first: it writes a small <key>.tflock file next
# to the state and deletes it when done. Read-only can't do that, so allow
# exactly that and nothing more: lock files only, never the state itself.
data "aws_iam_policy_document" "hp_team_plan_locks" {
  statement {
    sid       = "TerraformPlanLockFiles"
    actions   = ["s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.tfstate.arn}/*.tflock"]
  }
}

resource "aws_iam_role_policy" "hp_team_plan_locks" {
  name   = "terraform-plan-locks"
  role   = aws_iam_role.hp_team.id
  policy = data.aws_iam_policy_document.hp_team_plan_locks.json
}
