# Input validation only: plan with mocked AWS, never touches an account.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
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
  image_tags = { cowrie = "tree-0123456789ab", "fluent-bit" = "tree-0123456789ab" }
}

run "plans_with_valid_inputs" {
  command = plan
}

run "rejects_unknown_sensor" {
  command = plan
  variables { sensor_code = "usw2" }
  expect_failures = [var.sensor_code]
}

run "rejects_latest_tag" {
  command = plan
  variables { image_tags = { cowrie = "latest", "fluent-bit" = "tree-0123456789ab" } }
  expect_failures = [var.image_tags]
}

run "boot_script_has_no_secrets" {
  command = plan
  assert {
    condition     = strcontains(aws_instance.this.user_data, "/hp/sensor/use1/") && !strcontains(aws_instance.this.user_data, "COWRIE_HONEYPOT_HOSTNAME=")
    error_message = "The boot script must name the sensor's parameters, and contain no persona values."
  }
}
