output "table_names" {
  description = "Short name (events, sessions, ...) => table name. Lambdas get these as environment variables."
  value       = { for key, table in aws_dynamodb_table.this : key => table.name }
}

output "table_arns" {
  description = "Short name => table ARN. For IAM policies, also grant \"<arn>/index/*\" when the code queries an index."
  value       = { for key, table in aws_dynamodb_table.this : key => table.arn }
}
