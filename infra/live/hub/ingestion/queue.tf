# The queue between the raw bucket and the parser (plan.md, "How one attack
# session moves", step 3): every new raw log object sends one message here.
# A message the parser fails on 5 times moves to the dead-letter queue.
#
# The parser (hub/parser) reads this queue. While it's off, messages wait up to
# 4 days and then expire; the objects stay in the bucket, and scripts/replay.py
# can point the parser at them again.

locals {
  # Only raw log objects start the parser. The same bucket also gets
  # enriched/<day>/<session_id>.json from hp-decide: those must never come
  # back through here, or the pipeline would feed itself.
  raw_events_prefix = "raw/"
  raw_events_suffix = ".jsonl.gz"

  # 6 x the longest timeout the parser may have (180 s), as AWS advises for a
  # Lambda reading from SQS, so a message isn't handed out again while a run
  # (or its retry after throttling) still holds it. Raise this first if the
  # parser needs longer, or a batching window.
  raw_events_visibility_timeout = 1080
}

resource "aws_sqs_queue" "raw_events_dlq" {
  name = "hp-raw-events-dlq"

  # 14 days, SQS's maximum. A moved message keeps its original send time, so
  # this must be longer than the main queue's retention.
  message_retention_seconds = 1209600

  # SSE-SQS: free, no KMS key (never-use list).
  sqs_managed_sse_enabled = true
}

resource "aws_sqs_queue" "raw_events" {
  name = "hp-raw-events"

  visibility_timeout_seconds = local.raw_events_visibility_timeout
  message_retention_seconds  = 345600 # 4 days
  sqs_managed_sse_enabled    = true

  # 5, not 3: when Lambda is throttled, its polling still receives the
  # message, and that counts as a receive, so a good file could otherwise reach
  # the DLQ without ever being parsed. AWS advises at least 5 for a Lambda
  # consumer.
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.raw_events_dlq.arn
    maxReceiveCount     = 5
  })
}

# Only the main queue may use this dead-letter queue.
resource "aws_sqs_queue_redrive_allow_policy" "raw_events_dlq" {
  queue_url = aws_sqs_queue.raw_events_dlq.id

  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.raw_events.arn]
  })
}

# Who may send: S3, and only for the raw bucket in the hub account. (People
# and roles in the hub need their own IAM permission; the spokes have none.)
data "aws_iam_policy_document" "raw_events" {
  statement {
    sid       = "RawBucketMaySend"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.raw_events.arn]

    principals {
      type        = "Service"
      identifiers = ["s3.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_s3_bucket.raw.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.hub_account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["sqs:*"]
    resources = [aws_sqs_queue.raw_events.arn]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sqs_queue_policy" "raw_events" {
  queue_url = aws_sqs_queue.raw_events.id
  policy    = data.aws_iam_policy_document.raw_events.json
}

data "aws_iam_policy_document" "raw_events_dlq" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["sqs:*"]
    resources = [aws_sqs_queue.raw_events_dlq.arn]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sqs_queue_policy" "raw_events_dlq" {
  queue_url = aws_sqs_queue.raw_events_dlq.id
  policy    = data.aws_iam_policy_document.raw_events_dlq.json
}

# S3 allows ONE notification configuration per bucket, and this resource owns
# all of it: any later notification on the raw bucket is added here, not in
# another resource or stack.
resource "aws_s3_bucket_notification" "raw" {
  bucket = aws_s3_bucket.raw.id

  # Every object event also goes to the hub's default EventBridge bus. Only
  # the sensor heartbeat alarms use it (infra/live/hub/monitoring,
  # heartbeat.tf): one rule per sensor matches raw/<sensor>/heartbeat. S3
  # events on EventBridge cost about $1 per million; this bucket makes about
  # 300,000 a month, mostly heartbeats and their expiry.
  eventbridge = true

  queue {
    id            = "raw-events"
    queue_arn     = aws_sqs_queue.raw_events.arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = local.raw_events_prefix
    filter_suffix = local.raw_events_suffix
  }

  # S3 checks that it may send before it accepts the configuration.
  depends_on = [aws_sqs_queue_policy.raw_events]
}
