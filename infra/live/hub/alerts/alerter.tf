# Attack alerts (data contract, section 7): hp-decide asks hp-alerter, which
# emails the team through hp-attack-alerts, at most once per IP per 24 hours.
#
# This stack applies before hub/tables and hub/workflow (alphabetical order),
# so it reads neither's state: the hp-attackers ARN is built from the name,
# and hp-decide already invokes hp-alerter by name.

locals {
  alerter_name    = "hp-alerter"
  attackers_table = "hp-attackers"
  attackers_arn   = "arn:aws:dynamodb:us-east-1:${var.hub_account_id}:table/${local.attackers_table}"
}

# The team's attack alerts, separate from hp-ops (platform alerts): every
# member can subscribe to these without the budget and health emails. Each
# person's email is subscribed in the console (README), so no address is in
# git, CI or Terraform state.
resource "aws_sns_topic" "attack_alerts" {
  #checkov:skip=CKV_AWS_26:Customer-managed KMS keys are on the never-use list; like hp-ops, the topic keeps SNS's default at-rest protection. Messages are defanged and hold no secrets
  name = "hp-attack-alerts"
}

data "aws_iam_policy_document" "attack_alerts" {
  # Only hp-alerter may publish, so nothing else in the account (a k3s node,
  # a Lambda with a bug) can put text in the team's inboxes. Same-account
  # admins still manage the topic and its subscriptions through IAM.
  statement {
    sid       = "OnlyHpAlerterPublishes"
    effect    = "Deny"
    actions   = ["SNS:Publish"]
    resources = [aws_sns_topic.attack_alerts.arn]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalArn"
      values   = [aws_iam_role.alerter.arn]
    }
  }

  # Publishing over TLS only (AWS's pattern for SNS). A topic policy accepts
  # only topic actions, so not "SNS:*": SNS rejects that with "Policy
  # statement action out of service scope" (the first deploy, 2026-12-12).
  statement {
    sid       = "PublishOverTlsOnly"
    effect    = "Deny"
    actions   = ["SNS:Publish"]
    resources = [aws_sns_topic.attack_alerts.arn]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sns_topic_policy" "attack_alerts" {
  arn    = aws_sns_topic.attack_alerts.arn
  policy = data.aws_iam_policy_document.attack_alerts.json
}

data "archive_file" "alerter" {
  type        = "zip"
  source_dir  = "${path.module}/../../../../services/alerter"
  output_path = "${path.module}/.build/hp-alerter.zip"
  excludes    = ["tests", "tests/**", "**/__pycache__/**", "**/*.pyc", "README.md"]
}

resource "aws_cloudwatch_log_group" "alerter" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.alerter_name}"
  retention_in_days = 7
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.hub_account_id]
    }
  }
}

resource "aws_iam_role" "alerter" {
  name               = local.alerter_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "alerter" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.alerter.arn}:*"]
  }

  # alerted_at only, through one conditional UpdateItem (and its undo).
  statement {
    sid       = "MarkAttackerAlerted"
    actions   = ["dynamodb:UpdateItem"]
    resources = [local.attackers_arn]
  }

  statement {
    sid       = "EmailTheTeam"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.attack_alerts.arn]
  }
}

resource "aws_iam_role_policy" "alerter" {
  name   = local.alerter_name
  role   = aws_iam_role.alerter.id
  policy = data.aws_iam_policy_document.alerter.json
}

resource "aws_lambda_function" "alerter" {
  #checkov:skip=CKV_AWS_116:No DLQ: a failed request holds raw attacker text, and its failure already raises hp-alerter-errors; the analysis and blocklist entry are saved either way
  #checkov:skip=CKV_AWS_117:No VPC: it only calls AWS APIs, and a VPC would need endpoints or a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only a table name and a topic ARN, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; one call per alert, and the logs say what happened
  function_name    = local.alerter_name
  description      = "Email the team about a high-risk attacker, at most once per IP per 24 h"
  role             = aws_iam_role.alerter.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.alerter.output_path
  source_code_hash = data.archive_file.alerter.output_base64sha256
  timeout          = 30
  memory_size      = 128

  # One at a time: requests are rare (an IP reaching 70), and a burst can't
  # turn into a burst of emails. Waiting requests queue in Lambda.
  reserved_concurrent_executions = 1

  environment {
    variables = {
      ATTACKERS_TABLE = local.attackers_table
      TOPIC_ARN       = aws_sns_topic.attack_alerts.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.alerter, aws_iam_role_policy.alerter]
}

# hp-decide invokes asynchronously. A failed attempt is retried twice; a
# request still waiting after an hour (say, while throttled) is dropped,
# since its attacker is in Grafana by then anyway.
resource "aws_lambda_function_event_invoke_config" "alerter" {
  function_name                = aws_lambda_function.alerter.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 3600
}
