# Set by CI from GitHub secrets (docs/conventions.md, "How changes reach AWS").

variable "hub_account_id" {
  description = "Account A (the hub)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.hub_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}

variable "spoke_b_account_id" {
  description = "Account B: its trail delivers to the CloudTrail bucket (cloudtrail.tf)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.spoke_b_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}

variable "spoke_c_account_id" {
  description = "Account C: its trail delivers to the CloudTrail bucket (cloudtrail.tf)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.spoke_c_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}
