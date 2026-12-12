# AI session summaries (Member 3): when an hp-workflow run succeeds,
# EventBridge invokes hp-summarize, which asks Amazon Nova 2 Lite on Bedrock
# for a short, display-only summary of that session's analysis and saves it as
# hp-sessions.ai_summary (data contract, section 5). Grafana shows it, labelled
# "AI-generated, may be wrong". hp-workflow itself doesn't change.
#
# This stack applies before hub/tables and hub/workflow (alphabetical order),
# so it reads neither's state: the table and state machine ARNs are built from
# their names. Rules and policies may name resources that don't exist yet.

locals {
  function_name  = "hp-summarize"
  sessions_table = "hp-sessions"
  sessions_arn   = "arn:aws:dynamodb:us-east-1:${var.hub_account_id}:table/${local.sessions_table}"
  workflow_arn   = "arn:aws:states:us-east-1:${var.hub_account_id}:stateMachine:hp-workflow"

  # Nova 2 Lite through the US cross-Region inference profile: requests start
  # in us-east-1, and Bedrock may serve them from any of these Regions.
  model_id          = "us.amazon.nova-2-lite-v1:0"
  foundation_model  = "amazon.nova-2-lite-v1:0"
  model_regions     = ["us-east-1", "us-east-2", "us-west-2"]
  inference_profile = "arn:aws:bedrock:us-east-1:${var.hub_account_id}:inference-profile/${local.model_id}"
}

data "archive_file" "summarize" {
  type        = "zip"
  source_dir  = "${path.module}/../../../../services/summarize"
  output_path = "${path.module}/.build/hp-summarize.zip"
  excludes    = ["tests", "tests/**", "**/__pycache__/**", "**/*.pyc", "README.md"]
}

resource "aws_cloudwatch_log_group" "summarize" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.function_name}"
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

resource "aws_iam_role" "summarize" {
  name               = local.function_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "summarize" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.summarize.arn}:*"]
  }

  # One GetItem, then one conditional UpdateItem that sets ai_summary.
  statement {
    sid       = "ReadSessionSetSummary"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [local.sessions_arn]
  }

  # The inference profile, and the model in each Region it routes to, but
  # only through that profile: no other model, and no direct calls.
  statement {
    sid       = "InvokeNovaProfile"
    actions   = ["bedrock:InvokeModel"]
    resources = [local.inference_profile]
  }

  statement {
    sid       = "InvokeNovaThroughProfile"
    actions   = ["bedrock:InvokeModel"]
    resources = [for region in local.model_regions : "arn:aws:bedrock:${region}::foundation-model/${local.foundation_model}"]

    condition {
      test     = "StringEquals"
      variable = "bedrock:InferenceProfileArn"
      values   = [local.inference_profile]
    }
  }
}

resource "aws_iam_role_policy" "summarize" {
  name   = local.function_name
  role   = aws_iam_role.summarize.id
  policy = data.aws_iam_policy_document.summarize.json
}

resource "aws_lambda_function" "summarize" {
  #checkov:skip=CKV_AWS_116:No DLQ: a lost summary only leaves the Grafana row empty, and failures raise hp-summarize-errors; the function can be re-run with {"session_id": ...}
  #checkov:skip=CKV_AWS_117:No VPC: it only calls AWS APIs, and a VPC would need endpoints or a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only a table name and a model ID, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; one model call per session, and the logs record its token counts
  function_name    = local.function_name
  description      = "Display-only AI summary of each analysed session (Nova 2 Lite)"
  role             = aws_iam_role.summarize.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.summarize.output_path
  source_code_hash = data.archive_file.summarize.output_base64sha256
  timeout          = 60
  memory_size      = 256

  # One at a time: a burst of finished sessions queues in Lambda instead of
  # bursting Bedrock calls, and a repeat event finds the first one's summary.
  reserved_concurrent_executions = 1

  environment {
    variables = {
      SESSIONS_TABLE = local.sessions_table
      MODEL_ID       = local.model_id
    }
  }

  depends_on = [aws_cloudwatch_log_group.summarize, aws_iam_role_policy.summarize]
}

# EventBridge invokes asynchronously. A failed attempt is retried twice; a
# queued event is kept up to 6 hours, enough to work through a backlog.
resource "aws_lambda_function_event_invoke_config" "summarize" {
  function_name                = aws_lambda_function.summarize.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 21600
}

# Standard workflows send every run's status change to the default event bus.
resource "aws_cloudwatch_event_rule" "workflow_succeeded" {
  name        = "hp-workflow-succeeded"
  description = "hp-workflow finished a session's analysis: summarise it"

  event_pattern = jsonencode({
    source        = ["aws.states"]
    "detail-type" = ["Step Functions Execution Status Change"]
    detail = {
      status          = ["SUCCEEDED"]
      stateMachineArn = [local.workflow_arn]
    }
  })
}

resource "aws_cloudwatch_event_target" "summarize" {
  rule      = aws_cloudwatch_event_rule.workflow_succeeded.name
  target_id = local.function_name
  arn       = aws_lambda_function.summarize.arn
}

resource "aws_lambda_permission" "events" {
  statement_id   = "AllowHpWorkflowSucceededRule"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.summarize.function_name
  principal      = "events.amazonaws.com"
  source_arn     = aws_cloudwatch_event_rule.workflow_succeeded.arn
  source_account = var.hub_account_id
}
