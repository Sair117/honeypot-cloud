# hp-workflow: the Step Functions Standard workflow (plan.md, steps 6-10).
#
#   wait 75 s -> [reputation || ATT&CK rules] -> scorer -> decide
#
# The parser (Member 1) starts one execution per gated session, named after
# the session ID: Standard workflows refuse a second execution with the same
# name, so a duplicate start does nothing (catch ExecutionAlreadyExists).
# Its role needs states:StartExecution on `state_machine_arn` (outputs.tf).

locals {
  workflow_name = "hp-workflow"
  workflow_functions = [
    aws_lambda_function.reputation["hp-reputation"].arn,
    aws_lambda_function.attack_rules.arn,
    aws_lambda_function.scorer.arn,
    aws_lambda_function.decide.arn,
  ]
}

data "aws_iam_policy_document" "workflow_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }

    # Only this account's state machines may use the role.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.hub_account_id]
    }
  }
}

resource "aws_iam_role" "workflow" {
  name               = local.workflow_name
  assume_role_policy = data.aws_iam_policy_document.workflow_assume.json
}

# Invoke the four steps, and nothing else.
data "aws_iam_policy_document" "workflow" {
  statement {
    sid       = "InvokeSteps"
    actions   = ["lambda:InvokeFunction"]
    resources = concat(local.workflow_functions, [for arn in local.workflow_functions : "${arn}:*"])
  }
}

resource "aws_iam_role_policy" "workflow" {
  name   = local.workflow_name
  role   = aws_iam_role.workflow.id
  policy = data.aws_iam_policy_document.workflow.json
}

resource "aws_sfn_state_machine" "workflow" {
  #checkov:skip=CKV_AWS_284:X-Ray tracing adds cost; a Standard workflow's execution history already shows every step's input, output and error
  #checkov:skip=CKV_AWS_285:Execution logging to CloudWatch adds cost; Standard workflows keep their full execution history for 90 days
  name     = local.workflow_name
  type     = "STANDARD"
  role_arn = aws_iam_role.workflow.arn

  definition = templatefile("${path.module}/statemachine/workflow.asl.json", {
    # 60-90 s in the plan: Fluent Bit uploads about every minute.
    wait_seconds     = 75
    reputation_arn   = aws_lambda_function.reputation["hp-reputation"].arn
    attack_rules_arn = aws_lambda_function.attack_rules.arn
    scorer_arn       = aws_lambda_function.scorer.arn
    decide_arn       = aws_lambda_function.decide.arn
  })

  depends_on = [aws_iam_role_policy.workflow]
}
