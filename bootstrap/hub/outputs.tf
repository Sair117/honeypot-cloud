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
