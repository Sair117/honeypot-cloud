output "repository_urls" {
  description = "Image name => repository URL. Sensors run <url>:<tag>, with the tag CI computes (ADR-0003)."
  value       = { for name, repo in aws_ecr_repository.this : name => repo.repository_url }
}
