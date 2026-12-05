variable "limit_usd" {
  description = "Monthly cost (USD, credits and refunds excluded) at which the instances are stopped. plan.md: 40 in B and C, 60 in the hub."
  type        = number

  validation {
    condition     = var.limit_usd >= 1 && var.limit_usd <= 200
    error_message = "limit_usd must be between 1 and 200."
  }
}

variable "instances" {
  description = "Region => the instance IDs to stop there. One budget action per region."
  type        = map(list(string))

  validation {
    condition = length(var.instances) > 0 && alltrue([
      for region, ids in var.instances :
      contains(["us-east-1", "eu-west-1", "ap-south-1"], region) && length(ids) >= 1 && length(ids) <= 100
    ])
    error_message = "instances must map the project's regions (us-east-1, eu-west-1, ap-south-1) to 1-100 instance IDs each."
  }

  validation {
    condition = alltrue(flatten([
      for ids in values(var.instances) : [for id in ids : can(regex("^i-[0-9a-f]{8,17}$", id))]
    ]))
    error_message = "Every instance ID must look like i-0123456789abcdef0."
  }
}

variable "notify_topic_arn" {
  description = "The account's hp-ops SNS topic (infra/modules/ops-topic), told when the switch fires and at 80 %."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:sns:[a-z0-9-]+:[0-9]{12}:hp-ops$", var.notify_topic_arn))
    error_message = "notify_topic_arn must be an hp-ops SNS topic ARN."
  }
}
