# The release: what the cluster should run (ADR-0007). One zip, written here by
# the approved deploy and nowhere else:
#
#   namespace.yaml         deploy/namespace.yaml (Pod Security restricted)
#   honeypot/...           the chart, deploy/honeypot
#   release-values.yaml    the registry and the image tags of this deploy
#
# hp-k3s deploy on the server looks for a new one every 5 minutes and runs
# `helm upgrade --install` with it, rolling back if it fails. A merge while
# the cluster is stopped is installed when it next starts.
#
# The zip is the same bytes for the same files (fixed timestamps), so the
# plan shows a change here only when the chart or an image tag changed.

locals {
  release_key = "release.zip"
  deploy_dir  = "${path.module}/../../../../deploy"
  chart_files = fileset("${local.deploy_dir}/honeypot", "**")

  api_tag     = lookup(var.image_tags, "api", null)
  grafana_tag = lookup(var.image_tags, "grafana", null)

  # The account ID only reaches AWS (the bucket), never git.
  release_values = yamlencode({
    registry = "${var.hub_account_id}.dkr.ecr.us-east-1.amazonaws.com"
    api      = { image = { tag = local.api_tag == null ? "" : local.api_tag } }
    # Grafana runs once its image (services/grafana) exists.
    grafana = {
      enabled = local.grafana_tag != null
      image   = { tag = local.grafana_tag == null ? "" : local.grafana_tag }
    }
  })
}

resource "aws_s3_bucket" "release" {
  # AWS appends a unique suffix, so the name is free and holds no account ID.
  bucket_prefix = "hp-k3s-"

  # Rebuilt from git on every deploy, so teardown can delete it.
  force_destroy = true

  #checkov:skip=CKV_AWS_18:Access logs need a second bucket; the only writer is gha-apply and CloudTrail covers the API calls
  #checkov:skip=CKV_AWS_21:No versioning: every release is rebuilt from git, which keeps the history
  #checkov:skip=CKV_AWS_144:Rebuilt from git; cross-region replication would only add cost
  #checkov:skip=CKV_AWS_145:SSE-S3 is enough; customer-managed KMS keys are on the never-use list (plan.md, cost guardrails)
  #checkov:skip=CKV2_AWS_62:The server polls for a new release every 5 minutes, so nothing needs to react to uploads
}

# Encrypt at rest with S3-managed keys (free; no KMS key).
resource "aws_s3_bucket_server_side_encryption_configuration" "release" {
  bucket = aws_s3_bucket.release.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# ACLs off: only IAM and the bucket policy decide access.
resource "aws_s3_bucket_ownership_controls" "release" {
  bucket = aws_s3_bucket.release.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "release" {
  bucket = aws_s3_bucket.release.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "release" {
  bucket = aws_s3_bucket.release.id

  rule {
    id     = "abort-unfinished-uploads"
    status = "Enabled"
    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

data "aws_iam_policy_document" "release_bucket" {
  # Refuse anything that isn't HTTPS.
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.release.arn,
      "${aws_s3_bucket.release.arn}/*",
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

  # What the cluster runs comes only from an approved deploy: nobody else,
  # admins included, may write or delete a release.
  statement {
    sid       = "OnlyTheApprovedDeployWrites"
    effect    = "Deny"
    actions   = ["s3:PutObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.release.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::${var.hub_account_id}:role/gha-apply"]
    }
  }
}

resource "aws_s3_bucket_policy" "release" {
  bucket = aws_s3_bucket.release.id
  policy = data.aws_iam_policy_document.release_bucket.json

  # The policy must be added after public access is blocked.
  depends_on = [aws_s3_bucket_public_access_block.release]
}

data "archive_file" "release" {
  type        = "zip"
  output_path = "${path.module}/.build/release.zip"

  source {
    content  = file("${local.deploy_dir}/namespace.yaml")
    filename = "namespace.yaml"
  }

  source {
    content  = local.release_values
    filename = "release-values.yaml"
  }

  dynamic "source" {
    for_each = local.chart_files

    content {
      content  = file("${local.deploy_dir}/honeypot/${source.value}")
      filename = "honeypot/${source.value}"
    }
  }
}

# No release until the hp-api image exists: the server waits for one.
resource "aws_s3_object" "release" {
  #checkov:skip=CKV_AWS_186:SSE-S3 (the bucket default) is enough; customer-managed KMS keys are on the never-use list
  count = local.api_tag == null ? 0 : 1

  bucket       = aws_s3_bucket.release.id
  key          = local.release_key
  source       = data.archive_file.release.output_path
  source_hash  = data.archive_file.release.output_base64sha256
  content_type = "application/zip"

  # Written under the final bucket policy, so the deny above is in force.
  depends_on = [aws_s3_bucket_policy.release]
}
