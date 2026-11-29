# This stack's own state lives in the bucket it created (see README.md for how
# it got there). Backend blocks can't use variables, so the name is literal.
# The bucket name is not sensitive: the bucket policy and Block Public Access
# keep everyone without IAM permission out.

terraform {
  backend "s3" {
    bucket       = "hp-tfstate-0eb889046d00839d0570cd5357"
    key          = "bootstrap/hub/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
