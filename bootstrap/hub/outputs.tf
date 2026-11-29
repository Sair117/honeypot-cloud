output "state_bucket_name" {
  description = "Put this in every stack's backend.tf."
  value       = aws_s3_bucket.tfstate.bucket
}

output "hp_team_role_arn" {
  description = "Teammates use this in their CLI profile (role_arn)."
  value       = aws_iam_role.hp_team.arn
}

output "hp_team_switch_role_url" {
  description = "Teammates open this link while signed in to their own account to switch into the hub."
  value       = "https://signin.aws.amazon.com/switchrole?roleName=${aws_iam_role.hp_team.name}&account=${var.hub_account_id}&displayName=honeypot-hub"
}

output "gha_plan_role_arn" {
  description = "Store as GitHub Actions secret AWS_PLAN_ROLE_ARN (a secret, so the account ID is masked in public logs)."
  value       = aws_iam_role.gha_plan.arn
}

output "gha_apply_role_arn" {
  description = "Store as GitHub Environment `prod` secret AWS_APPLY_ROLE_ARN."
  value       = aws_iam_role.gha_apply.arn
}
