# The S3 bucket that holds Terraform state for every stack in the project.
#
# Chicken-and-egg: this stack creates the bucket, so its own state can't start
# out in that bucket. The first apply keeps state on the laptop; then backend.tf
# is added and `terraform init -migrate-state` moves it in (see README.md).

resource "aws_s3_bucket" "tfstate" {
  # AWS appends a unique suffix. Bucket names are global across all AWS
  # customers, so a fixed name could already be taken, and this way it
  # doesn't contain our account ID.
  bucket_prefix = "hp-tfstate-"

  #checkov:skip=CKV_AWS_18:Access logs need a second bucket; every state write is already kept as an object version
  #checkov:skip=CKV_AWS_144:State is a few KB and versioned; cross-region replication isn't worth the cost
  #checkov:skip=CKV_AWS_145:SSE-S3 is enough; a customer-managed KMS key costs $1/month and we don't need key policies
  #checkov:skip=CKV2_AWS_62:Nothing needs to react to state writes

  # Losing state means Terraform forgets everything it built.
  # Teardown, 2026-12-26: removed last, from a laptop, after every other stack
  # is destroyed and this stack's state is back on the laptop
  # (docs/runbooks/teardown.md). Destroy empties it, every version included.
  force_destroy = true

  lifecycle {
    prevent_destroy = false
  }
}

# Every write keeps the previous version, so a corrupted or bad state file can
# be rolled back.
resource "aws_s3_bucket_versioning" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Encrypt at rest with S3-managed keys (free).
resource "aws_s3_bucket_server_side_encryption_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Turn off ACLs: only IAM and the bucket policy decide who gets in.
resource "aws_s3_bucket_ownership_controls" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# State must never be public, even if someone writes a bad policy later.
resource "aws_s3_bucket_public_access_block" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Keep old state versions for 90 days (always the newest 20), so the bucket
# doesn't grow forever.
resource "aws_s3_bucket_lifecycle_configuration" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id

  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days           = 90
      newer_noncurrent_versions = 20
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  # Lifecycle rules on a versioned bucket only make sense once versioning is on.
  depends_on = [aws_s3_bucket_versioning.tfstate]
}

# Refuse any request that isn't over HTTPS, so state can't be read or changed
# in transit.
data "aws_iam_policy_document" "tfstate_bucket" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.tfstate.arn,
      "${aws_s3_bucket.tfstate.arn}/*",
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

resource "aws_s3_bucket_policy" "tfstate" {
  bucket = aws_s3_bucket.tfstate.id
  policy = data.aws_iam_policy_document.tfstate_bucket.json

  # AWS rejects a new bucket policy while Block Public Access is still being
  # set up, so wait for it.
  depends_on = [aws_s3_bucket_public_access_block.tfstate]
}
