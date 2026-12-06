output "ssm_default_host_regions" {
  description = "Regions in account C where SSM Default Host Management is on."
  value       = module.ssm_default_host.regions
}

output "ops_topic_arn" {
  description = "Account C's hp-ops topic (ap-south-1): kill switch alerts. Subscribe in the console (infra/modules/ops-topic/README.md)."
  value       = module.ops_topic.arn
}
