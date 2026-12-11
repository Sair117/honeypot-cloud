terraform {
  backend "s3" {
    bucket       = "hp-tfstate-0eb889046d00839d0570cd5357"
    key          = "infra/live/hub/monitoring/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
