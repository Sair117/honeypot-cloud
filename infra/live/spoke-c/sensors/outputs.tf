# The Elastic IP stays inside the module's state: a public sensor IP labels
# it as a honeypot, so this stack doesn't re-export it.

output "instance_ids" {
  description = "Sensor code => EC2 instance ID (for Session Manager and describe-instances)."
  value = {
    aps1 = module.aps1.instance_id
  }
}

output "role_arns" {
  description = "Sensor code => instance role ARN (hp-sensor-<code>)."
  value = {
    aps1 = module.aps1.role_arn
  }
}
