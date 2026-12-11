# hp-ops: the account's channel for platform alerts, starting with the
# budget kill switch (ADR-0006). Each person subscribes their own email in
# the console (README), so no address is in git, CI or Terraform state.

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  # The provider's region unless a region is given (AWS provider 6.x puts
  # `region` on each resource).
  region = coalesce(var.region, data.aws_region.current.region)
}

resource "aws_sns_topic" "this" {
  #checkov:skip=CKV_AWS_26:Budgets can't publish to a topic encrypted with the AWS-managed key, and customer-managed keys are on the never-use list; messages hold only costs and resource names
  region = var.region
  name   = "hp-ops"
}

# Who may publish. Same-account people and roles need nothing here (their
# IAM policies decide), but AWS services do.
data "aws_iam_policy_document" "this" {
  # AWS Budgets, for this account's budgets only (AWS's documented policy).
  statement {
    sid       = "BudgetsPublish"
    actions   = ["SNS:Publish"]
    resources = [aws_sns_topic.this.arn]

    principals {
      type        = "Service"
      identifiers = ["budgets.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:budgets::${data.aws_caller_identity.current.account_id}:*"]
    }
  }

  # CloudWatch alarms in this account and the topic's region (the hub's
  # dead-letter alarm first). An alarm can only notify a topic in its own
  # region, so each region with alarms needs its own hp-ops. A topic policy of our own replaces SNS's default one, so
  # without this an alarm's action fails with "CloudWatch Alarms is not
  # authorized to perform: SNS:Publish" (AWS's documented statement).
  statement {
    sid       = "CloudWatchAlarmsPublish"
    actions   = ["SNS:Publish"]
    resources = [aws_sns_topic.this.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudwatch:${local.region}:${data.aws_caller_identity.current.account_id}:alarm:*"]
    }
  }
}

resource "aws_sns_topic_policy" "this" {
  region = var.region
  arn    = aws_sns_topic.this.arn
  policy = data.aws_iam_policy_document.this.json
}
