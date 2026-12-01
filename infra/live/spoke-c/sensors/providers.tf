# Account C, its one sensor region (ap-south-1). CI steps in through hp-plan
# (PR checks) or hp-deploy (after approval) (bootstrap/member-account,
# docs/conventions.md "Spoke stacks"). The sensor module gets this provider,
# so the module itself needs no region setting.

provider "aws" {
  alias               = "aps1"
  region              = "ap-south-1"
  allowed_account_ids = [var.spoke_c_account_id]

  assume_role {
    role_arn = "arn:aws:iam::${var.spoke_c_account_id}:role/${var.spoke_role_name}"
  }

  default_tags {
    tags = {
      Project   = "honeypot"
      Stack     = "infra/live/spoke-c/sensors"
      Owner     = "mr-kraken2411"
      ManagedBy = "terraform"
    }
  }
}
