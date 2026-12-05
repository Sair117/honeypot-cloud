output "ssm_default_host_regions" {
  description = "Regions in account B where SSM Default Host Management is on."
  value       = module.ssm_default_host.regions
}

output "ops_topic_arn" {
  description = "Account B's hp-ops topic (us-east-1): kill switch alerts. Subscribe in the console (infra/modules/ops-topic/README.md)."
  value       = module.ops_topic.arn
}
