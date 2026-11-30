# The Elastic IPs stay inside the module's state: a public sensor IP labels
# it as a honeypot, so this stack doesn't re-export them.

output "instance_ids" {
  description = "Sensor code => EC2 instance ID (for Session Manager and describe-instances)."
  value = {
    use1 = module.use1.instance_id
    euw1 = module.euw1.instance_id
  }
}

output "role_arns" {
  description = "Sensor code => instance role ARN (hp-sensor-<code>)."
  value = {
    use1 = module.use1.role_arn
    euw1 = module.euw1.role_arn
  }
}
