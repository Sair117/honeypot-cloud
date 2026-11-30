# Set by CI from GitHub secrets (docs/conventions.md, "How changes reach AWS").
# Locally: put them in a gitignored *.secret.auto.tfvars file.

variable "hub_account_id" {
  description = "Account A (the hub), where the raw bucket lives."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.hub_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}

variable "spoke_b_account_id" {
  description = "Account B: its sensors use1 and euw1 write raw logs."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.spoke_b_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}

variable "spoke_c_account_id" {
  description = "Account C: its sensor aps1 writes raw logs."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.spoke_c_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}
