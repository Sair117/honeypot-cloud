# The raw log bucket: every sensor's Fluent Bit uploads its Cowrie lines here
# (data-contract.md section 3), under raw/<sensor code>/<YYYY-MM-DD>/.
#
# Same settings as the state bucket (bootstrap/hub/state_bucket.tf), plus a
# cross-account policy: each sensor may only ADD files to its own folder.

locals {
  # Sensor code => the account its instance role lives in. The role name is
  # a contract with the sensor module and the ECR stack: hp-sensor-<code>.
  sensors = {
    use1 = var.spoke_b_account_id
    euw1 = var.spoke_b_account_id
    aps1 = var.spoke_c_account_id
  }
}

resource "aws_s3_bucket" "raw" {
  # AWS appends a unique suffix, so the name is free and holds no account ID.
  bucket_prefix = "hp-raw-logs-"

  #checkov:skip=CKV_AWS_18:Access logs need a second bucket; every write is already a versioned object and CloudTrail covers the API calls
  #checkov:skip=CKV_AWS_144:Raw logs are re-creatable research data; cross-region replication doubles storage cost for no benefit
  #checkov:skip=CKV_AWS_145:SSE-S3 is enough; customer-managed KMS keys are on the never-use list (plan.md, cost guardrails)

  # Raw logs are the project's data: they can't be re-collected.
  # (conventions.md: prevent_destroy on raw logs. Teardown removes it on purpose.)
  # Teardown, 2026-12-26: the logs are exported, so the guard is off and
  # destroy empties the bucket, every version included (docs/runbooks/teardown.md).
  force_destroy = true

  lifecycle {
    prevent_destroy = false
  }
}

# Keep every overwritten or deleted object as an older version, so a bad
# write can't wipe data.
resource "aws_s3_bucket_versioning" "raw" {
  bucket = aws_s3_bucket.raw.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Encrypt at rest with S3-managed keys (free; no KMS key).
resource "aws_s3_bucket_server_side_encryption_configuration" "raw" {
  bucket = aws_s3_bucket.raw.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# ACLs off: the hub owns every object, even ones a sensor in B or C wrote, and
# only IAM and the bucket policy decide access.
resource "aws_s3_bucket_ownership_controls" "raw" {
  bucket = aws_s3_bucket.raw.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# Attack logs must never be public, even if someone writes a bad policy later.
resource "aws_s3_bucket_public_access_block" "raw" {
  bucket = aws_s3_bucket.raw.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Retention. The project is due 17-18 December 2026 and teardown (Day 10)
# deletes the bucket anyway, so this is a safety net if teardown is late:
# - raw logs: deleted 45 days after upload (covers the report and grading);
# - an older version (only if a key is ever overwritten): deleted after 7 days;
# - unfinished uploads: aborted after 7 days, like the state bucket.
resource "aws_s3_bucket_lifecycle_configuration" "raw" {
  bucket = aws_s3_bucket.raw.id

  rule {
    id     = "raw-retention"
    status = "Enabled"
    filter {}

    expiration {
      days = 45
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  # On a versioned bucket, "expiring" an object only hides it behind a delete
  # marker. Once its old versions are gone, clean up the empty marker too.
  rule {
    id     = "remove-expired-delete-markers"
    status = "Enabled"
    filter {}

    expiration {
      expired_object_delete_marker = true
    }
  }

  # Lifecycle rules on a versioned bucket only make sense once versioning is on.
  depends_on = [aws_s3_bucket_versioning.raw]
}

data "aws_iam_policy_document" "raw" {
  # Refuse anything that isn't HTTPS.
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.raw.arn,
      "${aws_s3_bucket.raw.arn}/*",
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

  # One statement per sensor: only its own role, only PutObject (Fluent Bit
  # with use_put_object needs nothing else), only under raw/<its code>/.
  # No Get, List or Delete: a captured sensor can't read or erase anything.
  #
  # The principal is the spoke ACCOUNT, narrowed to one role by
  # aws:PrincipalArn. AWS rejects a policy that names a role that doesn't
  # exist yet, and this hub stack applies before the spoke stacks create the
  # roles (same pattern as infra/live/hub/ecr).
  dynamic "statement" {
    for_each = local.sensors

    content {
      sid       = "Sensor${title(statement.key)}PutOwnPrefix"
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.raw.arn}/raw/${statement.key}/*"]

      principals {
        type        = "AWS"
        identifiers = ["arn:aws:iam::${statement.value}:root"]
      }

      condition {
        test     = "ArnEquals"
        variable = "aws:PrincipalArn"
        values   = ["arn:aws:iam::${statement.value}:role/hp-sensor-${statement.key}"]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "raw" {
  bucket = aws_s3_bucket.raw.id
  policy = data.aws_iam_policy_document.raw.json

  # AWS rejects a new bucket policy while Block Public Access is still being
  # set up, so wait for it.
  depends_on = [aws_s3_bucket_public_access_block.raw]
}
