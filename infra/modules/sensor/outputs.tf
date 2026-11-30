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
