# hp-scorer: the workflow's score-and-save step (services/scorer). It reads
# the session and the IP's last 7 days from hp-sessions, then writes the
# session's `analysis` and the IP's hp-attackers item.

locals {
  scorer_name = "hp-scorer"
}

data "archive_file" "scorer" {
  type        = "zip"
  source_dir  = "${local.services_dir}/scorer"
  output_path = "${path.module}/.build/hp-scorer.zip"
  excludes    = ["tests", "tests/**", "**/__pycache__/**", "**/*.pyc"]
}

resource "aws_cloudwatch_log_group" "scorer" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.scorer_name}"
  retention_in_days = 7
}

resource "aws_iam_role" "scorer" {
  name               = local.scorer_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "scorer" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.scorer.arn}:*"]
  }

  # Read the session and write its analysis.
  statement {
    sid       = "ReadAndScoreSession"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [local.table_arns["sessions"]]
  }

  # The IP's sessions from the last 7 days. Query only, on one index.
  statement {
    sid       = "ReadIpHistory"
    actions   = ["dynamodb:Query"]
    resources = ["${local.table_arns["sessions"]}/index/by-ip"]
  }

  # Read (ConsistentRead) and write under the version lock.
  statement {
    sid       = "ReadAndWriteAttacker"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [local.table_arns["attackers"]]
  }
}

resource "aws_iam_role_policy" "scorer" {
  name   = local.scorer_name
  role   = aws_iam_role.scorer.id
  policy = data.aws_iam_policy_document.scorer.json
}

resource "aws_lambda_function" "scorer" {
  #checkov:skip=CKV_AWS_115:Reserved concurrency would come out of a new account's 10-execution limit; the workflow's own concurrency bounds it
  #checkov:skip=CKV_AWS_116:No DLQ: it's invoked synchronously by Step Functions, which retries and records failures
  #checkov:skip=CKV_AWS_117:No VPC: it only calls DynamoDB, and a VPC would need endpoints or a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only table names, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; Step Functions' execution history already shows each step
  function_name    = local.scorer_name
  description      = "Compute the session and attacker scores and save them"
  role             = aws_iam_role.scorer.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.scorer.output_path
  source_code_hash = data.archive_file.scorer.output_base64sha256
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      SESSIONS_TABLE  = local.tables["sessions"]
      ATTACKERS_TABLE = local.tables["attackers"]
    }
  }

  depends_on = [aws_cloudwatch_log_group.scorer, aws_iam_role_policy.scorer]
}
