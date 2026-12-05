# One trail per account (ADR-0006): every region's management events, read
# and write, delivered to the hub's CloudTrail bucket under
# AWSLogs/<this account>/. The name and home region are a contract with that
# bucket's policy (infra/live/hub/platform/cloudtrail.tf), which lets only
# arn:aws:cloudtrail:<home region>:<account>:trail/hp-trail write, and only
# into its own account's folder.

resource "aws_cloudtrail" "this" {
  #checkov:skip=CKV_AWS_35:SSE-S3 on the hub bucket; customer-managed KMS keys are on the never-use list (plan.md, cost guardrails)
  #checkov:skip=CKV_AWS_252:No SNS message per log file; alerts come from the hub reading the bucket (ADR-0006)
  #checkov:skip=CKV2_AWS_10:No CloudWatch Logs copy; it costs per GB, and the hub reads the bucket instead (ADR-0006)

  name           = "hp-trail"
  s3_bucket_name = var.bucket_name

  # Every region, including ones we never use: stolen credentials are most
  # likely used where nobody is looking. Global services (IAM, STS, sign-in)
  # are recorded too.
  is_multi_region_trail         = true
  include_global_service_events = true

  # Hourly signed digest files: `aws cloudtrail validate-logs` can prove a
  # log file wasn't changed or deleted after delivery.
  enable_log_file_validation = true

  # Management events only (the first copy is free). Data events, such as
  # every S3 GetObject, cost per event and are left out.
  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }
}
