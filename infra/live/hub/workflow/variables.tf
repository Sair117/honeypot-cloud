# Set by CI from GitHub secrets (docs/conventions.md, "How changes reach AWS").
# Locally: put it in a gitignored *.secret.auto.tfvars file.

variable "hub_account_id" {
  description = "Account A (the hub)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.hub_account_id))
    error_message = "Must be a 12-digit AWS account ID."
  }
}
