# Input validation only: plan with mocked AWS, never touches an account.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "123456789012" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
}

run "plans_with_two_regions" {
  command = plan

  variables {
    regions = ["us-east-1", "eu-west-1"]
  }

  assert {
    condition     = length(aws_ssm_service_setting.this) == 2
    error_message = "Expected one DHMC setting per region."
  }

  assert {
    condition     = aws_ssm_service_setting.this["eu-west-1"].setting_value == "hp-ssm-default-host"
    error_message = "The setting must name the module's role."
  }
}

run "rejects_unknown_region" {
  command = plan

  variables {
    regions = ["us-west-2"]
  }

  expect_failures = [var.regions]
}

run "rejects_no_regions" {
  command = plan

  variables {
    regions = []
  }

  expect_failures = [var.regions]
}
