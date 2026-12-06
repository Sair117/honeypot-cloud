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

variable "image_tags" {
  description = "Image name => tree-<hash> tag, from CI's TF_VAR_image_tags (ADR-0003). The release uses api and grafana; this stack runs images, so CI skips it when the images weren't pushed."
  type        = map(string)

  validation {
    condition     = alltrue([for tag in values(var.image_tags) : can(regex("^tree-[0-9a-f]{12}$", tag))])
    error_message = "Every tag must be tree-<12 hex characters> (ADR-0003)."
  }
}
