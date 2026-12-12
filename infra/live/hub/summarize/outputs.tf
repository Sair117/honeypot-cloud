output "function_name" {
  description = "hp-summarize, which writes hp-sessions.ai_summary."
  value       = aws_lambda_function.summarize.function_name
}

output "rule_name" {
  description = "The EventBridge rule that invokes it when an hp-workflow run succeeds."
  value       = aws_cloudwatch_event_rule.workflow_succeeded.name
}
