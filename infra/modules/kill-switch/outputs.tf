output "budget_name" {
  description = "The budget, hp-kill-switch."
  value       = aws_budgets_budget.this.name
}

output "regions" {
  description = "Regions with a stop action."
  value       = sort(keys(aws_budgets_budget_action.stop))
}
