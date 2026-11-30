output "hp_plan_role_arn" {
  description = "Send to @Sair117 privately, to confirm the role exists. CI builds this ARN from the SPOKE_B/C_ACCOUNT_ID secret."
  value       = aws_iam_role.hp_plan.arn
}

output "hp_deploy_role_arn" {
  description = "Send to @Sair117 privately, to confirm the role exists. CI builds this ARN from the SPOKE_B/C_ACCOUNT_ID secret."
  value       = aws_iam_role.hp_deploy.arn
}
