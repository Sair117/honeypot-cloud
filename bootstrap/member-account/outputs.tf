output "hp_plan_role_arn" {
  description = "Send to @Sair117 privately; it becomes a GitHub secret for CI."
  value       = aws_iam_role.hp_plan.arn
}

output "hp_deploy_role_arn" {
  description = "Send to @Sair117 privately; it becomes a GitHub secret for CI."
  value       = aws_iam_role.hp_deploy.arn
}
