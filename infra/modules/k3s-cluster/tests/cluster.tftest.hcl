# Plan with a mocked AWS provider: never touches an account.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a", "us-east-1e"] }
  }
  mock_data "aws_ec2_instance_type_offerings" {
    defaults = { locations = ["us-east-1a"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
  mock_data "aws_ami" {
    defaults = { id = "ami-0123456789abcdef0" }
  }
}

variables {
  release_bucket_name = "hp-k3s-example"
  release_bucket_arn  = "arn:aws:s3:::hp-k3s-example"
  table_names         = ["hp-sessions", "hp-events"]
  repository_names    = ["hp-api", "hp-grafana"]
}

run "nodes_are_locked_down" {
  command = plan

  assert {
    condition = alltrue([for i in [aws_instance.server, aws_instance.agent] :
      i.metadata_options[0].http_tokens == "required" && i.metadata_options[0].http_put_response_hop_limit == 2
    ])
    error_message = "IMDSv2 only, hop limit 2 (the API's pods are one hop further; the chart's NetworkPolicy limits who reaches it)."
  }

  assert {
    condition = alltrue([for i in [aws_instance.server, aws_instance.agent] :
      i.root_block_device[0].encrypted && i.instance_initiated_shutdown_behavior == "stop" && i.credit_specification[0].cpu_credits == "standard"
    ])
    error_message = "Encrypted root volumes; powering off stops (never terminates); no unlimited CPU credits."
  }

  assert {
    condition     = aws_vpc_security_group_ingress_rule.from_nodes.cidr_ipv4 == null && aws_vpc_security_group_ingress_rule.from_nodes.cidr_ipv6 == null
    error_message = "The only inbound rule is from the nodes' own security group: nothing from the internet."
  }

  assert {
    condition     = aws_vpc_security_group_egress_rule.https.from_port == 443 && aws_vpc_security_group_egress_rule.https.to_port == 443
    error_message = "Out to the internet: HTTPS only."
  }
}

run "server_has_a_fixed_address" {
  command = plan

  assert {
    condition     = aws_instance.server.private_ip == "10.60.0.10" && output.server_private_ip == "10.60.0.10"
    error_message = "The agent joins https://<server>:6443, so the server's address must be fixed (host 10 of the VPC)."
  }

  assert {
    condition     = aws_subnet.public.availability_zone == "us-east-1a"
    error_message = "The subnet must be in a zone that offers the instance type (us-east-1e doesn't, in this mock)."
  }
}

run "each_node_gets_only_its_own_setup" {
  command = plan

  assert {
    condition = alltrue([
      strcontains(local.cloud_config["server"], "RELEASE_BUCKET='hp-k3s-example'"),
      strcontains(local.cloud_config["server"], "hp-k3s-deploy.timer"),
      !strcontains(local.cloud_config["agent"], "RELEASE_BUCKET"),
      !strcontains(local.cloud_config["agent"], "hp-k3s-deploy"),
    ])
    error_message = "Only the server installs releases."
  }

  assert {
    condition = alltrue([for role in ["server", "agent"] :
      strcontains(local.cloud_config[role], "K3S_SHA256='${local.pins.K3S_SHA256}'") &&
      strcontains(local.cloud_config[role], "ECR_CP_SHA256='${local.pins.ECR_CP_SHA256}'")
    ])
    error_message = "Both nodes get the pinned checksums."
  }

  assert {
    condition = (
      yamldecode(trimprefix(local.cloud_config["server"], "#cloud-config\n")).runcmd[1] == ["systemctl", "enable", "--now", "--no-block", "k3s.service", "hp-k3s-token.service", "hp-k3s-deploy.timer", "hp-k3s-autostop.timer"] &&
      yamldecode(trimprefix(local.cloud_config["agent"], "#cloud-config\n")).runcmd[1] == ["systemctl", "enable", "--now", "--no-block", "k3s-agent.service", "hp-k3s-autostop.timer"]
    )
    error_message = "cloud-init must parse as YAML and start k3s and the auto-stop timer on both nodes."
  }

  assert {
    condition     = strcontains(local.cloud_config["agent"], "OnBootSec=6h")
    error_message = "Both nodes stop themselves 6 hours after boot by default."
  }
}

run "roles_are_read_only_where_it_matters" {
  command = plan

  assert {
    condition = alltrue([for s in data.aws_iam_policy_document.node.statement :
      length(setsubtract(s.actions, ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "dynamodb:GetItem", "dynamodb:Query"])) == 0
    ])
    error_message = "Both nodes (and so the API's pods) may only pull images and GetItem/Query: no Scan, no writes."
  }

  assert {
    condition = contains(flatten([for s in data.aws_iam_policy_document.node.statement : tolist(s.resources)]),
    "arn:aws:dynamodb:us-east-1:222222222222:table/hp-sessions/index/*")
    error_message = "The API queries the tables' indexes."
  }

  assert {
    condition = (
      contains(flatten([for s in data.aws_iam_policy_document.server.statement : tolist(s.resources)]), "arn:aws:s3:::hp-k3s-example/release.zip") &&
      alltrue([for s in data.aws_iam_policy_document.agent.statement : !contains(tolist(s.actions), "ssm:PutParameter")])
    )
    error_message = "The server reads the release object; the agent can only read the join token."
  }
}

run "rejects_an_overlapping_vpc" {
  command = plan
  variables { vpc_cidr = "10.42.0.0/24" }
  expect_failures = [var.vpc_cidr]
}

run "rejects_a_type_the_free_plan_cant_launch" {
  command = plan
  variables { instance_type = "t3.medium" }
  expect_failures = [var.instance_type]
}

run "rejects_a_zero_hour_auto_stop" {
  command = plan
  variables { auto_stop_hours = 0 }
  expect_failures = [var.auto_stop_hours]
}
