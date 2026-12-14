output "instance_ids" {
  description = "The nodes' instance IDs, server first (for the hub's budget kill switch, ADR-0006)."
  value       = module.cluster.instance_ids
}

output "release_bucket" {
  description = "The bucket the server reads its release from. Only gha-apply may write it."
  value       = aws_s3_bucket.release.id
}

output "release_written" {
  description = "Whether this apply wrote a release (false until the hp-api image exists)."
  value       = length(aws_s3_object.release) == 1
}

output "join_token_parameter" {
  description = "Where the server publishes the join token (not managed by Terraform: delete it at teardown)."
  value       = module.cluster.join_token_parameter
}

output "grafana_tunnel_document" {
  description = "The Session Manager document that forwards a local port to Grafana (NodePort 30300) and nothing else; hp-team may use only this one."
  value       = aws_ssm_document.grafana_tunnel.name
}
