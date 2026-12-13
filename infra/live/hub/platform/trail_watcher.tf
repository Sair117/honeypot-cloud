# The trail watcher (ADR-0006, decision 2): the Free plan has no GuardDuty, so
# hp-trail-watcher reads every new CloudTrail log file from all three
# accounts and emails the hub's hp-ops when it finds root activity, a failed
# or MFA-less console sign-in, a new IAM user or access key, hp-trail or a
# budget being changed, or a write in a region we don't use
# (services/trail-watcher).
#
# S3 invokes it for each new file in the CloudTrail bucket (cloudtrail.tf).
# hp-ops comes from hub/alerts, which sorts first, so its ARN is built from
# its name.

locals {
  watcher_name  = "hp-trail-watcher"
  ops_topic_arn = "arn:aws:sns:us-east-1:${var.hub_account_id}:hp-ops"

  # Every region a stack deploys to (plan.md, Accounts): the hub and B in
  # us-east-1, B in eu-west-1, C in ap-south-1. Global services (IAM, the
  # console, Budgets) log in us-east-1. A write anywhere else is emailed.
  used_regions = ["us-east-1", "eu-west-1", "ap-south-1"]

  # Account ID => the name its emails show. IDs come from CI's secrets.
  account_names = {
    (var.hub_account_id)     = "the hub (A)"
    (var.spoke_b_account_id) = "account B"
    (var.spoke_c_account_id) = "account C"
  }
}

data "archive_file" "watcher" {
  type        = "zip"
  source_dir  = "${path.module}/../../../../services/trail-watcher"
  output_path = "${path.module}/.build/hp-trail-watcher.zip"
  excludes    = ["tests", "tests/**", "**/__pycache__/**", "**/*.pyc", "README.md"]
}

resource "aws_cloudwatch_log_group" "watcher" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails)
  name              = "/aws/lambda/${local.watcher_name}"
  retention_in_days = 7
}

data "aws_iam_policy_document" "watcher_assume" {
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

resource "aws_iam_role" "watcher" {
  name               = local.watcher_name
  assume_role_policy = data.aws_iam_policy_document.watcher_assume.json
}

data "aws_iam_policy_document" "watcher" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.watcher.arn}:*"]
  }

  # Read the trail files, nothing else: no list, no write, no delete.
  statement {
    sid       = "ReadTrailFiles"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.cloudtrail.arn}/AWSLogs/*"]
  }

  statement {
    sid       = "EmailOps"
    actions   = ["sns:Publish"]
    resources = [local.ops_topic_arn]
  }
}

resource "aws_iam_role_policy" "watcher" {
  name   = local.watcher_name
  role   = aws_iam_role.watcher.id
  policy = data.aws_iam_policy_document.watcher.json
}

resource "aws_lambda_function" "watcher" {
  #checkov:skip=CKV_AWS_116:No DLQ: S3 retries twice, then hp-trail-watcher-errors fires; the file stays in the bucket for 90 days and can be checked again
  #checkov:skip=CKV_AWS_117:No VPC: it only calls AWS APIs, and a VPC would need endpoints or a NAT Gateway (never-use list)
  #checkov:skip=CKV_AWS_173:The environment holds names, regions and account IDs, no secrets
  #checkov:skip=CKV_AWS_272:Code signing isn't used in this project; code reaches AWS only through the reviewed, approval-gated pipeline
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost; each run reads one file, and its log line says what it found
  function_name    = local.watcher_name
  description      = "Emails hp-ops about risky account activity in CloudTrail (ADR-0006)"
  role             = aws_iam_role.watcher.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "handler.handler"
  filename         = data.archive_file.watcher.output_path
  source_code_hash = data.archive_file.watcher.output_base64sha256
  timeout          = 60
  memory_size      = 256

  # About 1,800 files a day, in bursts every 5 minutes. A few at a time is
  # plenty; S3 queues the rest.
  reserved_concurrent_executions = 5

  environment {
    variables = {
      TOPIC_ARN    = local.ops_topic_arn
      BUCKET       = aws_s3_bucket.cloudtrail.bucket
      ACCOUNTS     = jsonencode(local.account_names)
      USED_REGIONS = join(",", local.used_regions)
    }
  }

  depends_on = [aws_cloudwatch_log_group.watcher, aws_iam_role_policy.watcher]
}

# S3 invokes asynchronously. A failed attempt is retried twice, and an event
# is kept up to 6 hours.
resource "aws_lambda_function_event_invoke_config" "watcher" {
  function_name                = aws_lambda_function.watcher.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 21600
}

resource "aws_lambda_permission" "s3" {
  statement_id   = "AllowCloudTrailBucket"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.watcher.function_name
  principal      = "s3.amazonaws.com"
  source_arn     = aws_s3_bucket.cloudtrail.arn
  source_account = var.hub_account_id
}

# The bucket's only notification. Digest files (CloudTrail-Digest/) also end
# in .json.gz; the function skips them.
resource "aws_s3_bucket_notification" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  lambda_function {
    id                  = "trail-watcher"
    lambda_function_arn = aws_lambda_function.watcher.arn
    events              = ["s3:ObjectCreated:*"]
    filter_prefix       = "AWSLogs/"
    filter_suffix       = ".json.gz"
  }

  # S3 checks that it may invoke the function before it accepts this.
  depends_on = [aws_lambda_permission.s3]
}
