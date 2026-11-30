# State lives in the hub, like every stack (docs/conventions.md, Terraform).
terraform {
  backend "s3" {
    bucket       = "hp-tfstate-0eb889046d00839d0570cd5357"
    key          = "infra/live/spoke-b/platform/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
