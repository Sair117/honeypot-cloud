# The workflow (Day 7) invokes these.

output "attack_rules_function_arn" {
  description = "ARN of hp-attack-rules, the workflow's ATT&CK tagging step."
  value       = aws_lambda_function.attack_rules.arn
}

output "scorer_function_arn" {
  description = "ARN of hp-scorer, the workflow's score-and-save step."
  value       = aws_lambda_function.scorer.arn
}

output "reputation_function_arn" {
  description = "ARN of hp-reputation, the workflow's IP-reputation step."
  value       = aws_lambda_function.reputation["hp-reputation"].arn
}
