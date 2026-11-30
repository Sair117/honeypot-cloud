# Account B. CI steps in through hp-plan (PR checks) or hp-deploy (after
# approval) (bootstrap/member-account). Resources in eu-west-1 set
# `region` on the resource itself (AWS provider 6.x), so one provider covers
# both of B's regions.
provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = [var.spoke_b_account_id]

  assume_role {
    role_arn = "arn:aws:iam::${var.spoke_b_account_id}:role/${var.spoke_role_name}"
  }

  default_tags {
    tags = {
      Project   = "honeypot"
      Stack     = "infra/live/spoke-b/platform"
      Owner     = "Sair117"
      ManagedBy = "terraform"
    }
  }
}
