# Account C. CI steps in through hp-plan (PR checks) or hp-deploy (after
# approval) (bootstrap/member-account). C's only region is ap-south-1, so the
# provider sits there.
provider "aws" {
  region              = "ap-south-1"
  allowed_account_ids = [var.spoke_c_account_id]

  assume_role {
    role_arn = "arn:aws:iam::${var.spoke_c_account_id}:role/${var.spoke_role_name}"
  }

  default_tags {
    tags = {
      Project   = "honeypot"
      Stack     = "infra/live/spoke-c/platform"
      Owner     = "Sair117"
      ManagedBy = "terraform"
    }
  }
}
