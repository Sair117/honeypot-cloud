provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = [var.hub_account_id]

  default_tags {
    tags = {
      Project   = "honeypot"
      Stack     = "infra/live/hub/monitoring"
      Owner     = "Sair117"
      ManagedBy = "terraform"
    }
  }
}
