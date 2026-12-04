# hp-attack-rules: the workflow's ATT&CK tagging step
# (services/attack-rules). It reads a session's events from hp-events and
# counts unmatched commands in hp-unmatched; the workflow (Day 7) calls it.

# The table names and ARNs come from the tables stack, which sorts (and so
# applies) before this one.
data "terraform_remote_state" "tables" {
  backend = "s3"

  config = {
    bucket = "hp-tfstate-0eb889046d00839d0570cd5357"
    key    = "infra/live/hub/tables/terraform.tfstate"
    region = "us-east-1"
  }
}

locals {
  services_dir      = "${path.module}/../../../../services"
  tables            = data.terraform_remote_state.tables.outputs.table_names
  table_arns        = data.terraform_remote_state.tables.outputs.table_arns
  attack_rules_name = "hp-attack-rules"
}

data "archive_file" "attack_rules" {
  type        = "zip"
  source_dir  = "${local.services_dir}/attack-rules"
  output_path = "${path.module}/.build/hp-attack-rules.zip"
  excludes    = ["tests", "tests/**", "**/__pycache__/**", "**/*.pyc"]
}

# 7-day log retention, like every log in the project (plan.md, cost).
resource "aws_cloudwatch_log_group" "attack_rules" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.attack_rules_name}"
  retention_in_days = 7
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "attack_rules" {
  name               = local.attack_rules_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "attack_rules" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.attack_rules.arn}:*"]
  }

  # Read one session's events. Query only: nothing in the system scans.
  statement {
    sid       = "ReadSessionEvents"
    actions   = ["dynamodb:Query"]
    resources = [local.table_arns["events"]]
  }

  # Markers and counters, written together in one transaction.
  statement {
    sid       = "CountUnmatchedCommands"
    actions   = ["dynamodb:PutItem", "dynamodb:UpdateItem"]
    resources = [local.table_arns["unmatched"]]
  }
}

resource "aws_iam_role_policy" "attack_rules" {
  name   = local.attack_rules_name
  role   = aws_iam_role.attack_rules.id
  policy = data.aws_iam_policy_document.attack_rules.json
}

resource "aws_lambda_function" "attack_rules" {
  #checkov:skip=CKV_AWS_115:Reserved concurrency would come out of a new account's 10-execution limit; the workflow's own concurrency bounds it
  #checkov:skip=CKV_AWS_116:No DLQ: it's invoked synchronously by Step Functions, which retries and records failures
  #checkov:skip=CKV_AWS_117:No VPC: it only calls DynamoDB, and a VPC would need endpoints or a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only table names, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; Step Functions' execution history already shows each step
  function_name    = local.attack_rules_name
  description      = "Tag a session's commands with MITRE ATT&CK techniques; count unmatched commands"
  role             = aws_iam_role.attack_rules.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.attack_rules.output_path
  source_code_hash = data.archive_file.attack_rules.output_base64sha256
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      EVENTS_TABLE    = local.tables["events"]
      UNMATCHED_TABLE = local.tables["unmatched"]
    }
  }

  depends_on = [aws_cloudwatch_log_group.attack_rules, aws_iam_role_policy.attack_rules]
}
