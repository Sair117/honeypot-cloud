variable "region" {
  description = "Region for the topic. Null (the default) means the provider's region. CloudWatch alarms can only notify a topic in their own region, so a region with alarms needs its own hp-ops."
  type        = string
  default     = null
}
