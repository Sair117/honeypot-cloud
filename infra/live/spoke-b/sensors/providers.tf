# Account B, one provider per sensor region. CI steps in through hp-plan
# (PR checks) or hp-deploy (after approval) (bootstrap/member-account,
# docs/conventions.md "Spoke stacks"). Each sensor module gets its region's
# provider, so the module itself needs no region setting.

provider "aws" {
  alias               = "use1"
  region              = "us-east-1"
  allowed_account_ids = [var.spoke_b_account_id]

  assume_role {
    role_arn = "arn:aws:iam::${var.spoke_b_account_id}:role/${var.spoke_role_name}"
  }

  default_tags {
    tags = {
      Project   = "honeypot"
      Stack     = "infra/live/spoke-b/sensors"
      Owner     = "mr-kraken2411"
      ManagedBy = "terraform"
    }
  }
}

provider "aws" {
  alias               = "euw1"
  region              = "eu-west-1"
  allowed_account_ids = [var.spoke_b_account_id]

  assume_role {
    role_arn = "arn:aws:iam::${var.spoke_b_account_id}:role/${var.spoke_role_name}"
  }

  default_tags {
    tags = {
      Project   = "honeypot"
      Stack     = "infra/live/spoke-b/sensors"
      Owner     = "mr-kraken2411"
      ManagedBy = "terraform"
    }
  }
}
