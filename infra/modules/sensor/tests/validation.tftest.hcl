# Input validation only: plan with mocked AWS, never touches an account.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
}

variables {
  sensor_code     = "use1"
  raw_bucket_name = "hp-raw-logs-example"
  raw_bucket_arn  = "arn:aws:s3:::hp-raw-logs-example"
  repository_urls = {
    cowrie       = "111111111111.dkr.ecr.us-east-1.amazonaws.com/hp-cowrie"
    "fluent-bit" = "111111111111.dkr.ecr.us-east-1.amazonaws.com/hp-fluent-bit"
  }
}

run "plans_with_valid_inputs" {
  command = plan
}

run "rejects_unknown_sensor" {
  command = plan
  variables { sensor_code = "usw2" }
  expect_failures = [var.sensor_code]
}
