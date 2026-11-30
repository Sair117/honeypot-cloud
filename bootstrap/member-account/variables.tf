# Values for these live in accounts.secret.auto.tfvars, which is gitignored
# because this repo is public. Copy accounts.secret.auto.tfvars.example to start.

variable "hub_account_id" {
  description = "12-digit ID of account A (the hub). @Sair117 sends it privately."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.hub_account_id))
    error_message = "hub_account_id must be exactly 12 digits."
  }
}

variable "spoke_account_id" {
  description = "12-digit ID of YOUR account (B or C), the one you are applying this in."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.spoke_account_id))
    error_message = "spoke_account_id must be exactly 12 digits."
  }
}

variable "owner_github" {
  description = "Your GitHub handle, used for the Owner tag."
  type        = string
}

variable "allowed_regions" {
  description = "Regions CI may deploy into in this account. B: us-east-1 + eu-west-1. C: ap-south-1."
  type        = list(string)

  validation {
    condition     = length(var.allowed_regions) > 0
    error_message = "List at least one region."
  }
}
