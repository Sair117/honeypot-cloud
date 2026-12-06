output "instance_ids" {
  description = "Both nodes' instance IDs, server first (for the hub's budget kill switch, ADR-0006)."
  value       = [aws_instance.server.id, aws_instance.agent.id]
}

output "server_private_ip" {
  description = "The server's fixed private address (the agent joins https://<it>:6443)."
  value       = local.server_ip
}

output "role_names" {
  description = "The nodes' IAM roles."
  value       = { for role, r in aws_iam_role.node : role => r.name }
}

output "security_group_id" {
  description = "The nodes' security group."
  value       = aws_security_group.nodes.id
}

output "join_token_parameter" {
  description = "Parameter Store name of the join token (the server writes it; not managed by Terraform)."
  value       = local.token_param
}
