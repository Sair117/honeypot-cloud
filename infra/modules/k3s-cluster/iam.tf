# The nodes' roles: hp-k3s-server and hp-k3s-agent (plan.md, "k3s node
# role"). The API's pods use them too, through IMDS (hop limit 2); the
# chart's NetworkPolicy lets only the API's pods reach IMDS (ADR-0007).
#
# Deliberately NOT attached: AmazonSSMManagedInstanceCore. Session Manager
# comes from Default Host Management (docs/conventions.md, Terraform). The
# only Parameter Store value they touch is the join token.
data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

locals {
  region      = data.aws_region.current.region
  account_id  = data.aws_caller_identity.current.account_id
  token_param = "/hp/k3s/join-token"
  token_arn   = "arn:aws:ssm:${local.region}:${local.account_id}:parameter${local.token_param}"
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

# Both nodes: pull the cluster's images, and what the API reads.
data "aws_iam_policy_document" "node" {
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # no resource-level permissions for this action
  }

  statement {
    sid       = "PullClusterImages"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = [for name in var.repository_names : "arn:aws:ecr:${local.region}:${local.account_id}:repository/${name}"]
  }

  # Read-only, and only the two calls the API makes: no Scan, no writes.
  statement {
    sid     = "ApiReadsTables"
    actions = ["dynamodb:GetItem", "dynamodb:Query"]
    resources = flatten([
      for name in var.table_names : [
        "arn:aws:dynamodb:${local.region}:${local.account_id}:table/${name}",
        "arn:aws:dynamodb:${local.region}:${local.account_id}:table/${name}/index/*",
      ]
    ])
  }
}

data "aws_iam_policy_document" "server" {
  source_policy_documents = [data.aws_iam_policy_document.node.json]

  # The release the approved deploy wrote (hp-k3s deploy).
  statement {
    sid       = "ReadRelease"
    actions   = ["s3:GetObject"]
    resources = ["${var.release_bucket_arn}/${var.release_key}"]
  }

  # The server makes the join token and publishes it for the agent. The
  # AWS-managed aws/ssm key lets the account encrypt and decrypt through
  # Parameter Store, so no KMS permission is needed.
  statement {
    sid       = "PublishJoinToken"
    actions   = ["ssm:GetParameter", "ssm:PutParameter"]
    resources = [local.token_arn]
  }
}

data "aws_iam_policy_document" "agent" {
  source_policy_documents = [data.aws_iam_policy_document.node.json]

  statement {
    sid       = "ReadJoinToken"
    actions   = ["ssm:GetParameter"]
    resources = [local.token_arn]
  }
}

resource "aws_iam_role" "node" {
  for_each = toset(["server", "agent"])

  name               = "hp-k3s-${each.key}"
  description        = "k3s ${each.key}: pull the cluster images, read the API's tables, join token"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "node" {
  for_each = aws_iam_role.node

  name   = "hp-k3s-${each.key}"
  role   = each.value.id
  policy = each.key == "server" ? data.aws_iam_policy_document.server.json : data.aws_iam_policy_document.agent.json
}

resource "aws_iam_instance_profile" "node" {
  for_each = aws_iam_role.node

  name = each.value.name
  role = each.value.name
}
