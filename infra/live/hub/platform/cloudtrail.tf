# The CloudTrail bucket: every account's trail (hub, B, C) delivers here, so
# the record of who did what lives in the hub, where a spoke admin (or
# someone with a spoke's stolen keys) can't change or erase it (ADR-0006).
#
# Same settings as the raw log bucket (infra/live/hub/ingestion), with a
# policy that lets each account's trail add files to its own folder only.

locals {
  # Account => where its trail lives. A trail's ARN carries its home region,
  # and the account-trail module always names it hp-trail.
  trails = {
    Hub    = { account = var.hub_account_id, region = "us-east-1" }
    SpokeB = { account = var.spoke_b_account_id, region = "us-east-1" }
    SpokeC = { account = var.spoke_c_account_id, region = "ap-south-1" }
  }
  trail_arns = {
    for name, t in local.trails :
    name => "arn:aws:cloudtrail:${t.region}:${t.account}:trail/hp-trail"
  }
}

resource "aws_s3_bucket" "cloudtrail" {
  # AWS appends a unique suffix, so the name is free and holds no account ID.
  bucket_prefix = "hp-cloudtrail-"

  #checkov:skip=CKV_AWS_18:Access logs need a second bucket; CloudTrail itself is the access record, and every file is a versioned object
  #checkov:skip=CKV_AWS_144:Cross-region replication doubles storage cost; the logs only need to outlive the project
  #checkov:skip=CKV_AWS_145:SSE-S3 is enough; customer-managed KMS keys are on the never-use list (plan.md, cost guardrails)

  # The audit record can't be re-collected.
  # (conventions.md: prevent_destroy on data we can't recreate. Teardown
  # removes it on purpose.)
  # Teardown, 2026-12-26: the guard is off and destroy empties the bucket,
  # every version included (docs/runbooks/teardown.md).
  force_destroy = true

  lifecycle {
    prevent_destroy = false
  }
}

# An overwritten or deleted log file stays as an older version.
resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Encrypt at rest with S3-managed keys (free; no KMS key).
resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# ACLs off: the hub owns every file, even ones B's and C's trails wrote.
# CloudTrail still sends the bucket-owner-full-control ACL, which S3 accepts
# with ACLs off.
resource "aws_s3_bucket_ownership_controls" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Retention, a safety net if teardown (Day 10) is late. 90 days, twice the
# raw logs': an investigation may need the record from before an attack.
resource "aws_s3_bucket_lifecycle_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    id     = "cloudtrail-retention"
    status = "Enabled"
    filter {}

    expiration {
      days = 90
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  rule {
    id     = "remove-expired-delete-markers"
    status = "Enabled"
    filter {}

    expiration {
      expired_object_delete_marker = true
    }
  }

  depends_on = [aws_s3_bucket_versioning.cloudtrail]
}

data "aws_iam_policy_document" "cloudtrail" {
  # Refuse anything that isn't HTTPS.
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.cloudtrail.arn,
      "${aws_s3_bucket.cloudtrail.arn}/*",
    ]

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

  # CloudTrail checks it may write before it creates or updates a trail.
  # aws:SourceArn names our three trails, so no one else's trail can use the
  # bucket (the confused-deputy guard AWS recommends).
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = values(local.trail_arns)
    }
  }

  # One statement per account: its trail may only ADD files, and only in its
  # own AWSLogs/<account>/ folder. Naming a trail that doesn't exist yet is
  # fine; it's a condition, not a principal.
  dynamic "statement" {
    for_each = local.trails

    content {
      sid       = "CloudTrailWrite${statement.key}"
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.cloudtrail.arn}/AWSLogs/${statement.value.account}/*"]

      principals {
        type        = "Service"
        identifiers = ["cloudtrail.amazonaws.com"]
      }

      condition {
        test     = "StringEquals"
        variable = "s3:x-amz-acl"
        values   = ["bucket-owner-full-control"]
      }

      condition {
        test     = "StringEquals"
        variable = "aws:SourceArn"
        values   = [local.trail_arns[statement.key]]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  policy = data.aws_iam_policy_document.cloudtrail.json

  depends_on = [aws_s3_bucket_public_access_block.cloudtrail]
}

# The hub's own trail. CloudTrail refuses to create a trail until the bucket
# policy lets it write, so take the name from the policy resource: that makes
# Terraform create the policy first.
module "trail" {
  source      = "../../../modules/account-trail"
  bucket_name = aws_s3_bucket_policy.cloudtrail.bucket
}
