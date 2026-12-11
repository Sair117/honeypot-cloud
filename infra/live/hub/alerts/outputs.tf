output "ops_topic_arn" {
  description = "The hub's hp-ops topic. Other stacks build it from the name instead of reading this output (see main.tf)."
  value       = module.ops_topic.arn
}

output "attack_alerts_topic_arn" {
  description = "hp-attack-alerts, where hp-alerter emails the team."
  value       = aws_sns_topic.attack_alerts.arn
}

output "alerter_function_name" {
  description = "hp-alerter, which hp-decide invokes by this name."
  value       = aws_lambda_function.alerter.function_name
}
