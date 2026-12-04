# hp-geoip-update: weekly, downloads GeoLite2 City and ASN from MaxMind and
# puts them in the GeoIP bucket (services/geoip-update/handler.py).
#
# The MaxMind account ID and license key live in Parameter Store under
# /hp/geoip/. Terraform only names them; the function reads the values at
# run time (conventions.md: Terraform never reads secret values).

locals {
  updater_name      = "hp-geoip-update"
  geoip_prefix      = "geoip/"
  account_id_param  = "/hp/geoip/account-id"
  license_key_param = "/hp/geoip/license-key"
}

data "archive_file" "updater" {
  type        = "zip"
  source_file = "${local.services_dir}/geoip-update/handler.py"
  output_path = "${path.module}/.build/hp-geoip-update.zip"
}

# 7-day log retention, like every log in the project (plan.md, cost).
resource "aws_cloudwatch_log_group" "updater" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.updater_name}"
  retention_in_days = 7
}

data "aws_iam_policy_document" "updater_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "updater" {
  name               = local.updater_name
  assume_role_policy = data.aws_iam_policy_document.updater_assume.json
}

data "aws_iam_policy_document" "updater" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.updater.arn}:*"]
  }

  # Only the two MaxMind parameters. SecureStrings use the default aws/ssm
  # key, which lets anyone allowed to read the parameter decrypt it.
  statement {
    sid     = "ReadMaxMindCredentials"
    actions = ["ssm:GetParameters"]
    resources = [
      "arn:aws:ssm:us-east-1:${var.hub_account_id}:parameter${local.account_id_param}",
      "arn:aws:ssm:us-east-1:${var.hub_account_id}:parameter${local.license_key_param}",
    ]
  }

  # Write the databases, and nothing else in the bucket.
  statement {
    sid       = "WriteDatabases"
    actions   = ["s3:PutObject", "s3:AbortMultipartUpload"]
    resources = ["${aws_s3_bucket.geoip.arn}/${local.geoip_prefix}*"]
  }
}

resource "aws_iam_role_policy" "updater" {
  name   = local.updater_name
  role   = aws_iam_role.updater.id
  policy = data.aws_iam_policy_document.updater.json
}

resource "aws_lambda_function" "updater" {
  #checkov:skip=CKV_AWS_115:Reserved concurrency would come out of a new account's 10-execution limit; a weekly schedule runs one at a time anyway
  #checkov:skip=CKV_AWS_116:No DLQ: a failed weekly run just logs an error, and next week's run (or a manual invoke) retries
  #checkov:skip=CKV_AWS_117:No VPC: it only calls MaxMind, SSM and S3 over HTTPS, and a VPC would need a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds only bucket and parameter names, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost and nothing for a weekly batch job; errors are in its logs
  function_name    = local.updater_name
  description      = "Weekly: copy GeoLite2 City and ASN from MaxMind into the GeoIP bucket"
  role             = aws_iam_role.updater.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.updater.output_path
  source_code_hash = data.archive_file.updater.output_base64sha256
  layers           = [aws_lambda_layer_version.geo.arn] # for maxminddb, to check each download
  timeout          = 300
  memory_size      = 512

  # The download, the .mmdb and S3's upload buffers fit in the default 512 MB.
  ephemeral_storage {
    size = 512
  }

  environment {
    variables = {
      GEOIP_BUCKET      = aws_s3_bucket.geoip.bucket
      GEOIP_PREFIX      = local.geoip_prefix
      ACCOUNT_ID_PARAM  = local.account_id_param
      LICENSE_KEY_PARAM = local.license_key_param
    }
  }

  depends_on = [aws_cloudwatch_log_group.updater, aws_iam_role_policy.updater]
}

# Every Wednesday at 06:00 UTC. MaxMind updates GeoLite2 on Tuesdays and
# Fridays, and allows 30 downloads a day; we use 4 a week.
resource "aws_cloudwatch_event_rule" "updater_weekly" {
  name                = "${local.updater_name}-weekly"
  description         = "Run hp-geoip-update weekly"
  schedule_expression = "cron(0 6 ? * WED *)"
}

resource "aws_cloudwatch_event_target" "updater_weekly" {
  rule = aws_cloudwatch_event_rule.updater_weekly.name
  arn  = aws_lambda_function.updater.arn
}

resource "aws_lambda_permission" "updater_weekly" {
  statement_id  = "AllowWeeklySchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.updater.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.updater_weekly.arn
}
