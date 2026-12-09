output "ops_topic_arn" {
  description = "The hub's hp-ops topic. Other stacks build it from the name instead of reading this output (see main.tf)."
  value       = module.ops_topic.arn
}
