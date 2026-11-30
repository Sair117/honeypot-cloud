# The spoke sensor stacks read these with terraform_remote_state (Day 3, Part C).
# The name has a random suffix: it lives in state and outputs, never in git.

output "raw_bucket_name" {
  description = "Name of the raw log bucket (hp-raw-logs-<suffix>). Sensors pass it to Fluent Bit as HP_RAW_BUCKET."
  value       = aws_s3_bucket.raw.bucket
}

output "raw_bucket_arn" {
  description = "ARN of the raw log bucket. The sensor roles allow s3:PutObject on <arn>/raw/<sensor code>/*."
  value       = aws_s3_bucket.raw.arn
}
