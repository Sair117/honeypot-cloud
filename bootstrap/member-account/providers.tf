provider "aws" {
  # IAM is global; the region here only decides which endpoint we talk to.
  region = "us-east-1"

  # Safety catch: refuses to run in any account other than your own spoke.
  allowed_account_ids = [var.spoke_account_id]

  default_tags {
    tags = {
      Project   = "honeypot"
      Stack     = "bootstrap/member-account"
      Owner     = var.owner_github
      ManagedBy = "terraform"
    }
  }
}
