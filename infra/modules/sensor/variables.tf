variable "sensor_code" {
  description = "Region code of this sensor: use1, euw1 or aps1 (docs/conventions.md, Names and tags). Names the role hp-sensor-<code> and the S3 prefix raw/<code>/."
  type        = string

  validation {
    condition     = contains(["use1", "euw1", "aps1"], var.sensor_code)
    error_message = "sensor_code must be use1, euw1 or aps1."
  }
}

variable "raw_bucket_name" {
  description = "The hub's raw log bucket (infra/live/hub/ingestion output raw_bucket_name). Fluent Bit gets it as HP_RAW_BUCKET."
  type        = string
}

variable "raw_bucket_arn" {
  description = "ARN of the raw log bucket (infra/live/hub/ingestion output raw_bucket_arn). The role may only PutObject under <arn>/raw/<sensor_code>/*."
  type        = string
}

variable "repository_urls" {
  description = "Image name => ECR repository URL (infra/live/hub/ecr output repository_urls). Needs cowrie and fluent-bit."
  type        = map(string)

  validation {
    condition     = alltrue([for k in ["cowrie", "fluent-bit"] : contains(keys(var.repository_urls), k)])
    error_message = "repository_urls must contain cowrie and fluent-bit."
  }
}

variable "image_tags" {
  description = "Image name => tag, set by CI as TF_VAR_image_tags (ADR-0003), e.g. {\"cowrie\": \"tree-…\", \"fluent-bit\": \"tree-…\"}."
  type        = map(string)

  validation {
    condition     = alltrue([for k in ["cowrie", "fluent-bit"] : can(regex("^tree-[0-9a-f]{12}$", lookup(var.image_tags, k, "")))])
    error_message = "image_tags must map cowrie and fluent-bit to tree-<12 hex> tags (never latest)."
  }
}

variable "vpc_cidr" {
  description = "CIDR of the sensor's own VPC. Each sensor has its own VPC, so the default is fine everywhere."
  type        = string
  default     = "10.42.0.0/24"
}

variable "root_volume_gb" {
  description = "Root volume size (gp3). Images, swap and a few days of logs fit in 16 GB."
  type        = number
  default     = 16
}
