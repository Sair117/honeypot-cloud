# Values for these live in accounts.secret.auto.tfvars, which is gitignored
# because this repo is public. Copy accounts.secret.auto.tfvars.example to start.

variable "hub_account_id" {
  description = "12-digit ID of account A (the hub). Terraform refuses to run anywhere else."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.hub_account_id))
    error_message = "hub_account_id must be exactly 12 digits."
  }
}

variable "teammate_account_ids" {
  description = "Spoke accounts whose IAM users may assume hp-team, keyed by teammate name."
  type        = map(string)

  validation {
    condition     = alltrue([for id in values(var.teammate_account_ids) : can(regex("^[0-9]{12}$", id))])
    error_message = "Every teammate account ID must be exactly 12 digits."
  }
}
