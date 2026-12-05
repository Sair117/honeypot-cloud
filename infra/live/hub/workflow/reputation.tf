# hp-reputation: the workflow's IP-reputation step (services/reputation).
# The workflow invokes handler.handler; a daily schedule invokes the same
# code's refresh_blacklist through a second function, hp-reputation-blacklist.
#
# The AbuseIPDB key lives in Parameter Store. Terraform only names it; the
# functions read it at run time (conventions.md). Until it's stored, every
# lookup returns "unknown" and the refresh does nothing.

locals {
  reputation_name = "hp-reputation"
  abuseipdb_param = "/hp/reputation/abuseipdb-key"
}

data "archive_file" "reputation" {
  type        = "zip"
  source_dir  = "${local.services_dir}/reputation"
  output_path = "${path.module}/.build/hp-reputation.zip"
  excludes    = ["tests", "tests/**", "**/__pycache__/**", "**/*.pyc"]
}

resource "aws_cloudwatch_log_group" "reputation" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  for_each          = toset([local.reputation_name, "${local.reputation_name}-blacklist"])
  name              = "/aws/lambda/${each.key}"
  retention_in_days = 7
}

resource "aws_iam_role" "reputation" {
  name               = local.reputation_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "reputation" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [for group in aws_cloudwatch_log_group.reputation : "${group.arn}:*"]
  }

  # Only the AbuseIPDB key. The default aws/ssm key lets a reader of the
  # parameter decrypt it.
  statement {
    sid       = "ReadAbuseIpdbKey"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:us-east-1:${var.hub_account_id}:parameter${local.abuseipdb_param}"]
  }

  # The cache: one item per IP. BatchWriteItem for the daily blacklist.
  statement {
    sid       = "UseReputationCache"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:BatchWriteItem"]
    resources = [local.table_arns["reputation"]]
  }
}

resource "aws_iam_role_policy" "reputation" {
  name   = local.reputation_name
  role   = aws_iam_role.reputation.id
  policy = data.aws_iam_policy_document.reputation.json
}

locals {
  reputation_functions = {
    # name => handler, timeout, what it's for
    (local.reputation_name)              = { handler = "handler.handler", timeout = 30, description = "Reputation of one IP: cache, then AbuseIPDB check; unknown when out of quota" }
    "${local.reputation_name}-blacklist" = { handler = "handler.refresh_blacklist", timeout = 300, description = "Daily: copy AbuseIPDB's top-10,000 blacklist into hp-reputation" }
  }
}

resource "aws_lambda_function" "reputation" {
  #checkov:skip=CKV_AWS_115:Reserved concurrency would come out of a new account's 10-execution limit; the workflow's own concurrency bounds it
  #checkov:skip=CKV_AWS_116:No DLQ: the workflow invokes one synchronously and retries; the other runs daily and logs failures
  #checkov:skip=CKV_AWS_117:No VPC: it only calls AbuseIPDB, SSM and DynamoDB over HTTPS, and a VPC would need a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only a table and a parameter name, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; Step Functions' execution history already shows each step
  for_each = local.reputation_functions

  function_name    = each.key
  description      = each.value.description
  role             = aws_iam_role.reputation.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = each.value.handler
  filename         = data.archive_file.reputation.output_path
  source_code_hash = data.archive_file.reputation.output_base64sha256
  timeout          = each.value.timeout
  memory_size      = 256

  environment {
    variables = {
      REPUTATION_TABLE = local.tables["reputation"]
      KEY_PARAM        = local.abuseipdb_param
    }
  }

  depends_on = [aws_cloudwatch_log_group.reputation, aws_iam_role_policy.reputation]
}

# Daily at 01:00 UTC, just after AbuseIPDB's quotas reset at midnight UTC.
# The free plan allows 5 blacklist calls a day; this uses 1.
resource "aws_cloudwatch_event_rule" "blacklist_daily" {
  name                = "${local.reputation_name}-blacklist-daily"
  description         = "Refresh the AbuseIPDB blacklist in hp-reputation"
  schedule_expression = "cron(0 1 * * ? *)"
}

resource "aws_cloudwatch_event_target" "blacklist_daily" {
  rule = aws_cloudwatch_event_rule.blacklist_daily.name
  arn  = aws_lambda_function.reputation["${local.reputation_name}-blacklist"].arn
}

resource "aws_lambda_permission" "blacklist_daily" {
  statement_id  = "AllowDailySchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.reputation["${local.reputation_name}-blacklist"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.blacklist_daily.arn
}
