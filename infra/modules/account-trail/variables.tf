variable "bucket_name" {
  description = "The hub's CloudTrail bucket (infra/live/hub/platform output cloudtrail_bucket_name). Its policy must already let this account's hp-trail write there."
  type        = string

  validation {
    condition     = can(regex("^hp-cloudtrail-[a-z0-9]+$", var.bucket_name))
    error_message = "bucket_name must be the hub's CloudTrail bucket (hp-cloudtrail-<suffix>)."
  }
}
