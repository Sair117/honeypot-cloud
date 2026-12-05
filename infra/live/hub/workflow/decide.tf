# hp-decide: the workflow's last step (services/decide). It saves the
# enriched record to the raw bucket's enriched/ prefix, blocklists the IP in
# hp-attackers, and asks hp-alerter (Member 3) to email the team.

data "terraform_remote_state" "ingestion" {
  backend = "s3"

  config = {
    bucket = "hp-tfstate-0eb889046d00839d0570cd5357"
    key    = "infra/live/hub/ingestion/terraform.tfstate"
    region = "us-east-1"
  }
}

locals {
  decide_name     = "hp-decide"
  enriched_prefix = "enriched/"
  allowlist_param = "/hp/allowlist/team-ips"
  alerter_name    = "hp-alerter" # Member 3's function; until it exists, alerts are skipped
}

data "archive_file" "decide" {
  type        = "zip"
  source_dir  = "${local.services_dir}/decide"
  output_path = "${path.module}/.build/hp-decide.zip"
  excludes    = ["tests", "tests/**", "**/__pycache__/**", "**/*.pyc"]
}

resource "aws_cloudwatch_log_group" "decide" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.decide_name}"
  retention_in_days = 7
}

resource "aws_iam_role" "decide" {
  name               = local.decide_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "decide" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.decide.arn}:*"]
  }

  statement {
    sid       = "ReadSession"
    actions   = ["dynamodb:GetItem"]
    resources = [local.table_arns["sessions"]]
  }

  # Only the block_* fields, through UpdateItem.
  statement {
    sid       = "BlockAttacker"
    actions   = ["dynamodb:UpdateItem"]
    resources = [local.table_arns["attackers"]]
  }

  # The enriched records for Athena, and nothing else in the raw bucket.
  statement {
    sid       = "WriteEnrichedRecords"
    actions   = ["s3:PutObject"]
    resources = ["${data.terraform_remote_state.ingestion.outputs.raw_bucket_arn}/${local.enriched_prefix}*"]
  }

  statement {
    sid       = "ReadTeamAllowlist"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:us-east-1:${var.hub_account_id}:parameter${local.allowlist_param}"]
  }

  # By name, so it works as soon as Member 3 creates hp-alerter.
  statement {
    sid       = "RequestAlert"
    actions   = ["lambda:InvokeFunction"]
    resources = ["arn:aws:lambda:us-east-1:${var.hub_account_id}:function:${local.alerter_name}"]
  }
}

resource "aws_iam_role_policy" "decide" {
  name   = local.decide_name
  role   = aws_iam_role.decide.id
  policy = data.aws_iam_policy_document.decide.json
}

resource "aws_lambda_function" "decide" {
  #checkov:skip=CKV_AWS_115:Reserved concurrency would come out of a new account's 10-execution limit; the workflow's own concurrency bounds it
  #checkov:skip=CKV_AWS_116:No DLQ: it's invoked synchronously by Step Functions, which retries and records failures
  #checkov:skip=CKV_AWS_117:No VPC: it only calls AWS APIs, and a VPC would need endpoints or a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only resource names, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; Step Functions' execution history already shows each step
  function_name    = local.decide_name
  description      = "Save the enriched record; blocklist and alert at attacker score 70+"
  role             = aws_iam_role.decide.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.decide.output_path
  source_code_hash = data.archive_file.decide.output_base64sha256
  timeout          = 30
  memory_size      = 256

  environment {
    variables = {
      SESSIONS_TABLE   = local.tables["sessions"]
      ATTACKERS_TABLE  = local.tables["attackers"]
      ENRICHED_BUCKET  = data.terraform_remote_state.ingestion.outputs.raw_bucket_name
      ENRICHED_PREFIX  = local.enriched_prefix
      ALLOWLIST_PARAM  = local.allowlist_param
      ALERTER_FUNCTION = local.alerter_name
    }
  }

  depends_on = [aws_cloudwatch_log_group.decide, aws_iam_role_policy.decide]
}
