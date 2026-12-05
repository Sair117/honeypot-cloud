# Private container registry for the project's images (ADR-0003).
#
# One repository per image folder, named hp-<folder>. CI pushes to them with
# the push-only gha-images role, tagged tree-<hash of the folder>. Tags are
# immutable, so a tag always means the same image.

locals {
  # Adding an image: add its folder name here, and whether the sensors run it.
  images = {
    cowrie       = { sensor = true }  # sensor/cowrie
    "fluent-bit" = { sensor = true }  # sensor/fluent-bit
    api          = { sensor = false } # services/api: FastAPI, on k3s in the hub
    grafana      = { sensor = false } # services/grafana: Grafana + Infinity, on k3s in the hub
  }

  spoke_account_ids = [var.spoke_b_account_id, var.spoke_c_account_id]
}

resource "aws_ecr_repository" "this" {
  #checkov:skip=CKV_AWS_136:Default AES-256 encryption; customer-managed KMS keys are on the never-use list (plan.md, cost guardrails)
  for_each = local.images

  name                 = "hp-${each.key}"
  image_tag_mutability = "IMMUTABLE"

  # Teardown (Day 10) must leave nothing billable. Images are rebuilt from
  # git, so deleting a repository that still holds some is fine.
  force_delete = true

  # Basic scanning on push: free, and a second opinion after Trivy in CI.
  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "AES256"
  }
}

# Keep storage (and cost) small: drop untagged leftovers after a day, and
# keep the newest 20 builds of each image.
resource "aws_ecr_lifecycle_policy" "this" {
  for_each = aws_ecr_repository.this

  repository = each.value.name
  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Remove untagged images after 1 day"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 1
        }
        action = { type = "expire" }
      },
      {
        rulePriority = 2
        description  = "Keep the newest 20 builds"
        selection = {
          tagStatus     = "tagged"
          tagPrefixList = ["tree-"]
          countType     = "imageCountMoreThan"
          countNumber   = 20
        }
        action = { type = "expire" }
      },
    ]
  })
}

# Sensor images: the sensors in B and C pull them across accounts. Only their
# instance roles, and only to pull. The role name is a contract with the
# sensor module (Day 3): hp-sensor-<region code>, e.g. hp-sensor-euw1. Those
# roles also need ecr:GetAuthorizationToken in their own account.
data "aws_iam_policy_document" "sensor_pull" {
  statement {
    sid = "SensorInstanceRolesPull"
    actions = [
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchCheckLayerAvailability",
    ]

    principals {
      type        = "AWS"
      identifiers = [for id in local.spoke_account_ids : "arn:aws:iam::${id}:root"]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:PrincipalArn"
      values   = [for id in local.spoke_account_ids : "arn:aws:iam::${id}:role/hp-sensor-*"]
    }
  }
}

resource "aws_ecr_repository_policy" "sensor_pull" {
  for_each = { for name, image in local.images : name => image if image.sensor }

  repository = aws_ecr_repository.this[each.key].name
  policy     = data.aws_iam_policy_document.sensor_pull.json
}
