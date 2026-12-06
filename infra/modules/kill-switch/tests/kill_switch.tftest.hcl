# Plan with a mocked AWS provider: never touches an account.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
}

variables {
  limit_usd = 40
  instances = {
    "us-east-1" = ["i-0123456789abcdef0"]
    "eu-west-1" = ["i-0fedcba9876543210"]
  }
  notify_topic_arn = "arn:aws:sns:us-east-1:222222222222:hp-ops"
}

run "stops_each_region_automatically_at_the_limit" {
  command = plan

  assert {
    condition     = length(aws_budgets_budget_action.stop) == 2
    error_message = "Expected one stop action per region."
  }

  assert {
    condition = alltrue([
      for a in aws_budgets_budget_action.stop :
      a.action_type == "RUN_SSM_DOCUMENTS" && a.approval_model == "AUTOMATIC" && a.notification_type == "ACTUAL"
      && a.definition[0].ssm_action_definition[0].action_sub_type == "STOP_EC2_INSTANCES"
      && a.action_threshold[0].action_threshold_type == "PERCENTAGE" && a.action_threshold[0].action_threshold_value == 100
    ])
    error_message = "Each action must stop EC2 instances automatically at 100 % of the actual cost."
  }

  assert {
    condition     = aws_budgets_budget_action.stop["eu-west-1"].definition[0].ssm_action_definition[0].instance_ids == toset(["i-0fedcba9876543210"])
    error_message = "Each region's action must stop that region's instances."
  }
}

run "counts_cost_without_credits" {
  command = plan

  assert {
    condition     = aws_budgets_budget.this.limit_amount == "40" && aws_budgets_budget.this.time_unit == "MONTHLY"
    error_message = "The budget must be the monthly limit."
  }

  assert {
    condition     = contains(aws_budgets_budget.this.filter_expression[0].not[0].dimensions[0].values, "Credit") && aws_budgets_budget.this.filter_expression[0].not[0].dimensions[0].key == "RECORD_TYPE"
    error_message = "Credits must be excluded, or the cost stays at $0 while credits last."
  }
}

run "rejects_an_unknown_region" {
  command = plan
  variables {
    instances = { "us-west-2" = ["i-0123456789abcdef0"] }
  }
  expect_failures = [var.instances]
}

run "rejects_a_region_with_no_instances" {
  command = plan
  variables {
    instances = { "us-east-1" = [] }
  }
  expect_failures = [var.instances]
}

run "rejects_something_that_isnt_an_instance_id" {
  command = plan
  variables {
    instances = { "us-east-1" = ["hp-sensor-use1"] }
  }
  expect_failures = [var.instances]
}

run "rejects_a_zero_limit" {
  command = plan
  variables {
    limit_usd = 0
  }
  expect_failures = [var.limit_usd]
}

run "rejects_another_topic" {
  command = plan
  variables {
    notify_topic_arn = "arn:aws:sns:us-east-1:222222222222:hp-alerts"
  }
  expect_failures = [var.notify_topic_arn]
}
