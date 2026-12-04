# The GeoIP bucket: the latest GeoLite2-City.mmdb and GeoLite2-ASN.mmdb, under
# geoip/. hp-geoip-update writes them weekly; Lambdas with the hp-geo layer
# read them.
#
# The databases are MaxMind's licensed data, so the bucket is private and
# they are never committed to the public repo or put in the layer.

resource "aws_s3_bucket" "geoip" {
  # AWS appends a unique suffix, so the name is free and holds no account ID.
  bucket_prefix = "hp-geoip-"

  # The databases are re-downloaded weekly, so teardown can delete them.
  force_destroy = true

  #checkov:skip=CKV_AWS_18:Access logs need a second bucket; the only writer is hp-geoip-update and CloudTrail covers the API calls
  #checkov:skip=CKV_AWS_21:No versioning: the files are re-downloaded from MaxMind each week, so old copies have no value
  #checkov:skip=CKV_AWS_144:Re-downloadable data; cross-region replication would only add cost
  #checkov:skip=CKV_AWS_145:SSE-S3 is enough; customer-managed KMS keys are on the never-use list (plan.md, cost guardrails)
  #checkov:skip=CKV2_AWS_62:Nothing reacts to new uploads; readers re-fetch the files at most a day later
}

# Encrypt at rest with S3-managed keys (free; no KMS key).
resource "aws_s3_bucket_server_side_encryption_configuration" "geoip" {
  bucket = aws_s3_bucket.geoip.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# ACLs off: only IAM and the bucket policy decide access.
resource "aws_s3_bucket_ownership_controls" "geoip" {
  bucket = aws_s3_bucket.geoip.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# The GeoLite2 license doesn't allow publishing the databases.
resource "aws_s3_bucket_public_access_block" "geoip" {
  bucket = aws_s3_bucket.geoip.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "geoip" {
  bucket = aws_s3_bucket.geoip.id

  rule {
    id     = "abort-unfinished-uploads"
    status = "Enabled"
    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

data "aws_iam_policy_document" "geoip_bucket" {
  # Refuse anything that isn't HTTPS.
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.geoip.arn,
      "${aws_s3_bucket.geoip.arn}/*",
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
}

resource "aws_s3_bucket_policy" "geoip" {
  bucket = aws_s3_bucket.geoip.id
  policy = data.aws_iam_policy_document.geoip_bucket.json

  # The policy must be added after public access is blocked.
  depends_on = [aws_s3_bucket_public_access_block.geoip]
}
