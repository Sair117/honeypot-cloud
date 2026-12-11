output "ssm_default_host_regions" {
  description = "Regions in account B where SSM Default Host Management is on."
  value       = module.ssm_default_host.regions
}

output "ops_topic_arn" {
  description = "Account B's hp-ops topic (us-east-1): kill switch alerts. Subscribe in the console (infra/modules/ops-topic/README.md)."
  value       = module.ops_topic.arn
}

output "ops_topic_euw1_arn" {
  description = "Account B's hp-ops topic in eu-west-1: the euw1 sensor's alarms. Subscribe in the console, in eu-west-1."
  value       = module.ops_topic_euw1.arn
}
