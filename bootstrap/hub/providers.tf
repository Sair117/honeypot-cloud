provider "aws" {
  region = "us-east-1"

  # Safety catch: if your CLI is logged in to any other account (say, a
  # teammate's), Terraform refuses to run instead of building the hub there.
  allowed_account_ids = [var.hub_account_id]

  default_tags {
    tags = {
      Project   = "honeypot"
      Stack     = "bootstrap/hub"
      Owner     = "Sair117"
      ManagedBy = "terraform"
    }
  }
}
