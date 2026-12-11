# hp-parser (services/parser): reads the raw events queue, writes hp-events and
# hp-sessions, and starts hp-workflow for sessions that pass the gate.

# Both sort (and so apply) before this stack.
data "terraform_remote_state" "ingestion" {
  backend = "s3"

  config = {
    bucket = "hp-tfstate-0eb889046d00839d0570cd5357"
    key    = "infra/live/hub/ingestion/terraform.tfstate"
    region = "us-east-1"
  }
}

data "terraform_remote_state" "geo" {
  backend = "s3"

  config = {
    bucket = "hp-tfstate-0eb889046d00839d0570cd5357"
    key    = "infra/live/hub/geo/terraform.tfstate"
    region = "us-east-1"
  }
}

locals {
  parser_name = "hp-parser"
  ingestion   = data.terraform_remote_state.ingestion.outputs
  geo         = data.terraform_remote_state.geo.outputs

  # The tables and the workflow live in stacks that sort after this one, so
  # their outputs can't be read here (conventions.md, "Order"). Their names are
  # fixed by the data contract and hub/workflow; the ARNs are built from them.
  events_table       = "hp-events"
  sessions_table     = "hp-sessions"
  events_table_arn   = "arn:aws:dynamodb:us-east-1:${var.hub_account_id}:table/${local.events_table}"
  sessions_table_arn = "arn:aws:dynamodb:us-east-1:${var.hub_account_id}:table/${local.sessions_table}"
  state_machine_arn  = "arn:aws:states:us-east-1:${var.hub_account_id}:stateMachine:hp-workflow"
}

data "archive_file" "parser" {
  type        = "zip"
  source_dir  = "${path.module}/../../../../services/parser"
  output_path = "${path.module}/.build/hp-parser.zip"
  excludes    = ["tests", "tests/**", "**/__pycache__/**", "**/*.pyc"]
}

resource "aws_cloudwatch_log_group" "parser" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.parser_name}"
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

resource "aws_iam_role" "parser" {
  name               = local.parser_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "parser" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.parser.arn}:*"]
  }

  statement {
    sid       = "ReadRawEventsQueue"
    actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
    resources = [local.ingestion.queue_arn]
  }

  # Raw logs only: not enriched/, and nothing it could change.
  statement {
    sid       = "ReadRawLogs"
    actions   = ["s3:GetObject"]
    resources = ["${local.ingestion.raw_bucket_arn}/raw/*"]
  }

  statement {
    sid       = "ReadGeoDatabases"
    actions   = ["s3:GetObject"]
    resources = ["${local.geo.geoip_bucket_arn}/${local.geo.geoip_prefix}*"]
  }

  # BatchWriteItem overwrites like PutItem, 25 events a call.
  statement {
    sid       = "StoreEvents"
    actions   = ["dynamodb:BatchWriteItem", "dynamodb:Query"]
    resources = [local.events_table_arn]
  }

  # UpdateItem only: it can't replace or delete a session.
  statement {
    sid       = "UpdateSessions"
    actions   = ["dynamodb:UpdateItem"]
    resources = [local.sessions_table_arn]
  }

  statement {
    sid       = "StartAnalysis"
    actions   = ["states:StartExecution"]
    resources = [local.state_machine_arn]
  }
}

resource "aws_iam_role_policy" "parser" {
  name   = local.parser_name
  role   = aws_iam_role.parser.id
  policy = data.aws_iam_policy_document.parser.json
}

resource "aws_lambda_function" "parser" {
  #checkov:skip=CKV_AWS_116:No function DLQ: it reads from SQS, whose own dead-letter queue (hp-raw-events-dlq) takes what fails
  #checkov:skip=CKV_AWS_117:No VPC: it only calls AWS APIs, and a VPC would need endpoints or a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only resource names, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; the logs count what each run did
  function_name    = local.parser_name
  description      = "Parse raw Cowrie logs into hp-events and hp-sessions; start the analysis"
  role             = aws_iam_role.parser.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.parser.output_path
  source_code_hash = data.archive_file.parser.output_base64sha256
  layers           = [local.geo.geo_layer_arn]
  # The queue's 1080 s visibility timeout is 6 x this (hub/ingestion/queue.tf):
  # raise that first.
  timeout = 180
  # Memory also sets the CPU share. At 256 MB and 60 s, an object near Fluent
  # Bit's 5M upload limit (about 2,000 sessions) couldn't finish.
  memory_size = 512

  # Its own share of the account's concurrency: always available to it, and a
  # ceiling on what it can take from the other functions.
  reserved_concurrent_executions = 5

  environment {
    variables = {
      RAW_BUCKET        = local.ingestion.raw_bucket_name
      EVENTS_TABLE      = local.events_table
      SESSIONS_TABLE    = local.sessions_table
      STATE_MACHINE_ARN = local.state_machine_arn
      HP_GEO_BUCKET     = local.geo.geoip_bucket_name
      HP_GEO_PREFIX     = local.geo.geoip_prefix
    }
  }

  depends_on = [aws_cloudwatch_log_group.parser, aws_iam_role_policy.parser]
}

# The trigger. Disabling it is the stop switch for the pipeline's spend
# (ADR-0006): the logs wait in S3 and the queue.
resource "aws_lambda_event_source_mapping" "raw_events" {
  event_source_arn = local.ingestion.queue_arn
  function_name    = aws_lambda_function.parser.arn

  # One object per run. With more, one slow object timed out the whole run
  # and cost every message in it a try, and messages skipped for lack of time
  # used up a try too, so objects could reach the DLQ without failing.
  batch_size = 1

  # Only the messages that failed are retried, not the whole batch.
  function_response_types = ["ReportBatchItemFailures"]

  # At most 2 runs at once, however long the queue is.
  scaling_config {
    maximum_concurrency = 2
  }

  depends_on = [aws_iam_role_policy.parser]
}
