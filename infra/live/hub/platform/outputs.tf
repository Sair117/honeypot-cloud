output "ssm_default_host_regions" {
  description = "Regions where SSM Default Host Management is on."
  value       = module.ssm_default_host.regions
}
