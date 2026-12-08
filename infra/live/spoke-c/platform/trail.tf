# Account C's trail, hp-trail (ADR-0006): management events in every region,
# delivered to the hub's CloudTrail bucket, so the record of who did what in
# this account lives where a spoke admin (or someone with this account's
# stolen keys) can't change or erase it. Its home region is ap-south-1, the
# provider's region, which the bucket's policy expects
# (infra/live/hub/platform/cloudtrail.tf).

# The hub's bucket. hub/platform sorts before every spoke stack, so it's
# always applied first (docs/conventions.md, "Order").
data "terraform_remote_state" "hub_platform" {
  backend = "s3"

  config = {
    bucket = "hp-tfstate-0eb889046d00839d0570cd5357"
    key    = "infra/live/hub/platform/terraform.tfstate"
    region = "us-east-1"
  }
}

module "trail" {
  source      = "../../../modules/account-trail"
  bucket_name = data.terraform_remote_state.hub_platform.outputs.cloudtrail_bucket_name
}
