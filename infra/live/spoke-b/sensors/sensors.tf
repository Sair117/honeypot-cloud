# Account B's two sensors, use1 (us-east-1) and euw1 (eu-west-1), from the
# shared sensor module. Their persona and login rules aren't here: the
# approved deploy copies them to Parameter Store, and each sensor reads its
# own at boot (ADR-0004).

# What the hub built. Both hub stacks sort before this one, so they're
# always applied first (docs/conventions.md, "Order").
data "terraform_remote_state" "ingestion" {
  backend = "s3"

  config = {
    bucket = "hp-tfstate-0eb889046d00839d0570cd5357"
    key    = "infra/live/hub/ingestion/terraform.tfstate"
    region = "us-east-1"
  }
}

data "terraform_remote_state" "ecr" {
  backend = "s3"

  config = {
    bucket = "hp-tfstate-0eb889046d00839d0570cd5357"
    key    = "infra/live/hub/ecr/terraform.tfstate"
    region = "us-east-1"
  }
}

locals {
  hub = {
    raw_bucket_name = data.terraform_remote_state.ingestion.outputs.raw_bucket_name
    raw_bucket_arn  = data.terraform_remote_state.ingestion.outputs.raw_bucket_arn
    repository_urls = data.terraform_remote_state.ecr.outputs.repository_urls
  }
}

module "use1" {
  source    = "../../../modules/sensor"
  providers = { aws = aws.use1 }

  sensor_code     = "use1"
  raw_bucket_name = local.hub.raw_bucket_name
  raw_bucket_arn  = local.hub.raw_bucket_arn
  repository_urls = local.hub.repository_urls
  image_tags      = var.image_tags
}

module "euw1" {
  source    = "../../../modules/sensor"
  providers = { aws = aws.euw1 }

  sensor_code     = "euw1"
  raw_bucket_name = local.hub.raw_bucket_name
  raw_bucket_arn  = local.hub.raw_bucket_arn
  repository_urls = local.hub.repository_urls
  image_tags      = var.image_tags
}
