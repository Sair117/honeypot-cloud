variable "release_bucket_name" {
  description = "Bucket holding the release the server installs (written by the stack, only by the approved deploy)."
  type        = string
}

variable "release_bucket_arn" {
  description = "ARN of that bucket."
  type        = string
}

variable "release_key" {
  description = "Object key of the release zip in that bucket."
  type        = string
  default     = "release.zip"
}

variable "table_names" {
  description = "DynamoDB tables the API reads (GetItem and Query, on the table and its indexes)."
  type        = list(string)
}

variable "repository_names" {
  description = "ECR repositories in this account that the nodes pull from."
  type        = list(string)
}

variable "vpc_cidr" {
  description = "The cluster VPC. Must not overlap k3s's own pod (10.42.0.0/16) and service (10.43.0.0/16) networks."
  type        = string
  default     = "10.60.0.0/24"

  validation {
    condition = alltrue([
      can(cidrhost(var.vpc_cidr, 10)),
      startswith(var.vpc_cidr, "10."),
      !startswith(var.vpc_cidr, "10.42."),
      !startswith(var.vpc_cidr, "10.43."),
    ])
    error_message = "Use a private 10.x network outside 10.42.0.0/16 and 10.43.0.0/16, with room for the server at host 10."
  }
}

variable "instance_type" {
  description = "Both nodes. Free-tier eligible and x86_64, since CI builds the images for linux/amd64 only."
  type        = string
  default     = "t3.small"

  validation {
    condition     = contains(["t3.micro", "t3.small"], var.instance_type)
    error_message = "Free-plan accounts can launch only free-tier-eligible types (plan.md); t3.micro or t3.small."
  }
}

variable "root_volume_gb" {
  description = "Root volume of each node (gp3). It's billed while the node is stopped too."
  type        = number
  default     = 16

  validation {
    condition     = var.root_volume_gb >= 12 && var.root_volume_gb <= 30
    error_message = "12 to 30 GB: k3s and the images need about 6 GB; more only costs money."
  }
}

variable "auto_stop_hours" {
  description = "Each node stops itself this many hours after every boot (ADR-0007)."
  type        = number
  default     = 6

  validation {
    condition     = var.auto_stop_hours >= 1 && var.auto_stop_hours <= 24 && floor(var.auto_stop_hours) == var.auto_stop_hours
    error_message = "A whole number of hours, 1 to 24."
  }
}
