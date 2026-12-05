output "arn" {
  description = "The hp-ops topic. Other stacks build it from the account and region (arn:aws:sns:<region>:<account>:hp-ops), so they can plan before it exists."
  value       = aws_sns_topic.this.arn
}
