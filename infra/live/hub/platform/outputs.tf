output "ssm_default_host_regions" {
  description = "Regions where SSM Default Host Management is on."
  value       = module.ssm_default_host.regions
}

output "cloudtrail_bucket_name" {
  description = "Where every account's hp-trail delivers (the account-trail module's bucket_name)."
  value       = aws_s3_bucket.cloudtrail.bucket
}

output "cloudtrail_bucket_arn" {
  description = "ARN of the CloudTrail bucket."
  value       = aws_s3_bucket.cloudtrail.arn
}
