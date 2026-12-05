# Plan with a mocked AWS provider: never touches an account.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
}

run "named_hp_ops" {
  command = plan

  assert {
    condition     = aws_sns_topic.this.name == "hp-ops"
    error_message = "Other stacks (the kill switch) build the ARN from the name hp-ops."
  }
}
