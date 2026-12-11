output "instance_id" {
  description = "The sensor's EC2 instance (for SSM sessions and describe-instances)."
  value       = aws_instance.this.id
}

output "role_arn" {
  description = "ARN of the sensor's instance role, hp-sensor-<code>."
  value       = aws_iam_role.this.arn
}

# Lands in state only. Never write it into git, docs, PRs or chat: a public
# sensor IP labels it as a honeypot (docs/conventions.md).
output "public_ip" {
  description = "The sensor's Elastic IP. State only; never publish it."
  value       = aws_eip.this.public_ip
}

output "flow_log_group" {
  description = "The CloudWatch Logs group with this sensor's VPC flow logs (7 days)."
  value       = aws_cloudwatch_log_group.flow_logs.name
}

output "alarm_names" {
  description = "The sensor's break-out alarms. Each emails hp-ops in the sensor's own account and region."
  value       = [aws_cloudwatch_metric_alarm.outbound_blocked.alarm_name, aws_cloudwatch_metric_alarm.outbound_volume.alarm_name]
}
