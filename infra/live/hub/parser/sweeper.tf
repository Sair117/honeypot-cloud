# hp-sweeper (services/parser/sweeper.py): every 10 minutes, ends the sessions
# that had no new event for 30 minutes and runs the same gate. The parser's
# code package, with its own handler and role.

locals {
  sweeper_name = "hp-sweeper"
}

resource "aws_cloudwatch_log_group" "sweeper" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.sweeper_name}"
  retention_in_days = 7
}

resource "aws_iam_role" "sweeper" {
  name               = local.sweeper_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "sweeper" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.sweeper.arn}:*"]
  }

  # The index of open sessions only: it can't read the table itself.
  statement {
    sid       = "FindOpenSessions"
    actions   = ["dynamodb:Query"]
    resources = ["${local.sessions_table_arn}/index/open"]
  }

  # UpdateItem only: it can't replace or delete a session.
  statement {
    sid       = "EndSessions"
    actions   = ["dynamodb:UpdateItem"]
    resources = [local.sessions_table_arn]
  }

  statement {
    sid       = "StartAnalysis"
    actions   = ["states:StartExecution"]
    resources = [local.state_machine_arn]
  }
}

resource "aws_iam_role_policy" "sweeper" {
  name   = local.sweeper_name
  role   = aws_iam_role.sweeper.id
  policy = data.aws_iam_policy_document.sweeper.json
}

resource "aws_lambda_function" "sweeper" {
  #checkov:skip=CKV_AWS_116:No DLQ: what a run misses is still in the index, and the next run, 10 minutes later, finds it again
  #checkov:skip=CKV_AWS_117:No VPC: it only calls AWS APIs, and a VPC would need endpoints or a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only resource names, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; the logs count what each run did
  function_name    = local.sweeper_name
  description      = "End sessions with no event for 30 minutes and run the gate"
  role             = aws_iam_role.sweeper.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "sweeper.handler"
  filename         = data.archive_file.parser.output_path
  source_code_hash = data.archive_file.parser.output_base64sha256
  timeout          = 60
  memory_size      = 256

  # Two runs must never overlap.
  reserved_concurrent_executions = 1

  environment {
    variables = {
      SESSIONS_TABLE    = local.sessions_table
      STATE_MACHINE_ARN = local.state_machine_arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.sweeper, aws_iam_role_policy.sweeper]
}

# Every 10 minutes, so a session is swept 30 to 40 minutes after its last
# event. Disabling this rule stops the sweeper.
resource "aws_cloudwatch_event_rule" "sweeper" {
  name                = "${local.sweeper_name}-every-10-minutes"
  description         = "Run hp-sweeper"
  schedule_expression = "rate(10 minutes)"
}

resource "aws_cloudwatch_event_target" "sweeper" {
  rule = aws_cloudwatch_event_rule.sweeper.name
  arn  = aws_lambda_function.sweeper.arn
}

resource "aws_lambda_permission" "sweeper" {
  statement_id  = "AllowSweeperSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.sweeper.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sweeper.arn
}
