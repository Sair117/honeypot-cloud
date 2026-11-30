output "role_name" {
  description = "The DHMC role, hp-ssm-default-host."
  value       = aws_iam_role.this.name
}

output "regions" {
  description = "Regions where DHMC is on."
  value       = sort(keys(aws_ssm_service_setting.this))
}
