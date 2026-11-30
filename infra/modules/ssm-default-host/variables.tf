variable "regions" {
  description = "Regions to turn DHMC on in. The role is account-wide; the setting is per region."
  type        = list(string)

  validation {
    condition = length(var.regions) > 0 && alltrue([
      for r in var.regions : contains(["us-east-1", "eu-west-1", "ap-south-1"], r)
    ])
    error_message = "regions must be one or more of the project's regions: us-east-1, eu-west-1, ap-south-1."
  }
}
