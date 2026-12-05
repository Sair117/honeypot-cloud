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

# The parser (Day 6) reads these. The URLs and ARNs hold the account ID, so
# they live in state and outputs, never in git.

output "queue_name" {
  description = "Name of the raw events queue: one S3 event message per new raw log object."
  value       = aws_sqs_queue.raw_events.name
}

output "queue_arn" {
  description = "ARN of the raw events queue. The parser's role needs sqs:ReceiveMessage, sqs:DeleteMessage and sqs:GetQueueAttributes on it."
  value       = aws_sqs_queue.raw_events.arn
}

output "queue_url" {
  description = "URL of the raw events queue."
  value       = aws_sqs_queue.raw_events.url
}

output "dlq_name" {
  description = "Name of the dead-letter queue (messages the parser failed on 3 times)."
  value       = aws_sqs_queue.raw_events_dlq.name
}

output "dlq_arn" {
  description = "ARN of the dead-letter queue."
  value       = aws_sqs_queue.raw_events_dlq.arn
}

output "dlq_url" {
  description = "URL of the dead-letter queue."
  value       = aws_sqs_queue.raw_events_dlq.url
}
