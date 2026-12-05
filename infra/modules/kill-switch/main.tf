# The budget kill switch (ADR-0006): when this account's actual cost for the
# month passes limit_usd, AWS Budgets stops the listed instances through SSM,
# with no one needing to approve it.
#
# Call it from the stack that creates the instances. A budget action names
# instance IDs, and a sensor gets a new ID whenever its image changes, so the
# same apply that replaces an instance must update the action.

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
}

resource "aws_budgets_budget" "this" {
  name         = "hp-kill-switch"
  budget_type  = "COST"
  time_unit    = "MONTHLY"
  limit_amount = tostring(var.limit_usd)
  limit_unit   = "USD"

  # What we'd pay without credits, the same way the owners' console budgets
  # count it: every account is spending credits, so "after credits" stays at
  # $0 until the credits are gone.
  metrics = ["UnblendedCost"]

  filter_expression {
    not {
      dimensions {
        key    = "RECORD_TYPE"
        values = ["Credit", "Refund"]
      }
    }
  }

  # A warning while there's still time to act: at 80 %, the switch fires at
  # 100 %.
  notification {
    notification_type         = "ACTUAL"
    comparison_operator       = "GREATER_THAN"
    threshold                 = 80
    threshold_type            = "PERCENTAGE"
    subscriber_sns_topic_arns = [var.notify_topic_arn]
  }
}

# The role Budgets uses to run the action. AWS's managed policy may only
# start or stop EC2/RDS instances, only when called through SSM, and only
# through AWS's own Start/Stop documents.
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["budgets.amazonaws.com"]
    }

    # Only Budgets acting for this account (AWS's confused-deputy example).
    # Not narrowed to one budget name: AWS documents budget/*, and a kill
    # switch has to work the one time it's needed.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:budgets::${local.account_id}:budget/*"]
    }
  }
}

resource "aws_iam_role" "this" {
  name               = "hp-kill-switch"
  description        = "AWS Budgets stops this account's instances through SSM when hp-kill-switch passes its limit (ADR-0006)"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy_attachment" "this" {
  role       = aws_iam_role.this.name
  policy_arn = "arn:aws:iam::aws:policy/AWSBudgetsActions_RolePolicyForResourceAdministrationWithSSM"
}

# One action per region: an SSM action runs in one region.
resource "aws_budgets_budget_action" "stop" {
  for_each = var.instances

  budget_name        = aws_budgets_budget.this.name
  action_type        = "RUN_SSM_DOCUMENTS"
  approval_model     = "AUTOMATIC"
  notification_type  = "ACTUAL"
  execution_role_arn = aws_iam_role.this.arn

  action_threshold {
    action_threshold_type  = "PERCENTAGE"
    action_threshold_value = 100
  }

  definition {
    ssm_action_definition {
      action_sub_type = "STOP_EC2_INSTANCES"
      region          = each.key
      instance_ids    = each.value
    }
  }

  subscriber {
    address           = var.notify_topic_arn
    subscription_type = "SNS"
  }

  # The role must be able to act before an action can point at it.
  depends_on = [aws_iam_role_policy_attachment.this]
}
