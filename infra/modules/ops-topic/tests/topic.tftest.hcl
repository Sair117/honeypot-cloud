# Plan with a mocked AWS provider: never touches an account.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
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

run "alarms_and_budgets_may_publish" {
  command = plan

  assert {
    condition = sort(flatten([
      for s in data.aws_iam_policy_document.this.statement : [for p in s.principals : tolist(p.identifiers)]
    ])) == tolist(["budgets.amazonaws.com", "cloudwatch.amazonaws.com"])
    error_message = "Only AWS Budgets and CloudWatch alarms may publish: our policy replaces SNS's default one."
  }

  assert {
    condition = contains(flatten([
      for s in data.aws_iam_policy_document.this.statement : [
        for c in s.condition : tolist(c.values) if c.variable == "aws:SourceArn"
      ] if s.sid == "CloudWatchAlarmsPublish"
    ]), "arn:aws:cloudwatch:us-east-1:222222222222:alarm:*")
    error_message = "CloudWatch may publish only for this account's alarms in this region."
  }
}

run "another_region" {
  command = plan

  variables {
    region = "eu-west-1"
  }

  assert {
    condition     = aws_sns_topic.this.region == "eu-west-1" && aws_sns_topic_policy.this.region == "eu-west-1"
    error_message = "With a region set, the topic and its policy are made there, not in the provider's region."
  }

  assert {
    condition = contains(flatten([
      for s in data.aws_iam_policy_document.this.statement : [
        for c in s.condition : tolist(c.values) if c.variable == "aws:SourceArn"
      ] if s.sid == "CloudWatchAlarmsPublish"
    ]), "arn:aws:cloudwatch:eu-west-1:222222222222:alarm:*")
    error_message = "CloudWatch may publish for the alarms in the topic's region, not the provider's."
  }
}
