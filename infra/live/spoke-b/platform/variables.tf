# Set by CI (docs/conventions.md, "How changes reach AWS").

variable "spoke_b_account_id" {
  description = "Account B (sensors use1 and euw1)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.spoke_b_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}

variable "spoke_role_name" {
  description = "The role CI steps into in B: hp-plan for PR checks, hp-deploy when applying."
  type        = string

  validation {
    condition     = contains(["hp-plan", "hp-deploy"], var.spoke_role_name)
    error_message = "spoke_role_name must be hp-plan or hp-deploy."
  }
}
