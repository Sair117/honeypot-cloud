# The two nodes: hp-k3s-server and hp-k3s-agent, Amazon Linux 2023 on
# t3.small. cloud-init writes /etc/hp-k3s/env (the settings below), the
# hp-k3s script and the systemd units, then starts them. Everything after
# that runs at every boot (files/hp-k3s.sh), so a node can be stopped at any
# time, even during its first boot.

# Public AMI lookup (owner Amazon), never a /hp/... parameter: Terraform
# never reads our secrets (docs/conventions.md).
data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-*-x86_64"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
}

locals {
  # Pinned downloads, each checked against the SHA-256 its project
  # publishes (README, "Upgrading"). Change a version and its SHA-256
  # together. A change rebuilds both nodes.
  pins = {
    # The version the chart was tested on (deploy/README.md).
    K3S_VERSION = "v1.36.7+k3s1"
    K3S_SHA256  = "4fb5ac92de0e3a374e84120d2b4b593aa70e2b48a15a5f75fe5b609bf056122f"
    # AWS's kubelet credential provider for ECR (kubernetes/cloud-provider-aws).
    ECR_CP_VERSION = "v1.37.0"
    ECR_CP_SHA256  = "842e0fd8159f5ed8df2f38e6521e1e4f0a1ee80cf1e1ac119bbf20bf9c20681c"
    # The same Helm as CI's chart checks (.github/workflows/checks.yml).
    HELM_VERSION = "v4.3.2"
    HELM_SHA256  = "d1c0278d46beab79582d7e50f5b3dc206944ba8e577cde618513fd07daa53983"
  }

  # Fixed, so the agent always knows where the server is.
  server_ip = cidrhost(var.vpc_cidr, 10)

  common_env = merge(local.pins, {
    REGION      = local.region
    SERVER_IP   = local.server_ip
    TOKEN_PARAM = local.token_param
  })
  env = {
    server = merge(local.common_env, {
      ROLE           = "server"
      NODE_NAME      = "hp-k3s-server"
      RELEASE_BUCKET = var.release_bucket_name
      RELEASE_KEY    = var.release_key
    })
    agent = merge(local.common_env, {
      ROLE      = "agent"
      NODE_NAME = "hp-k3s-agent"
    })
  }

  # Unit files per node, and which of them to enable.
  units = {
    server = ["k3s.service", "hp-k3s-token.service", "hp-k3s-deploy.service", "hp-k3s-deploy.timer"]
    agent  = ["k3s-agent.service"]
  }
  enable = {
    server = ["k3s.service", "hp-k3s-token.service", "hp-k3s-deploy.timer", "hp-k3s-autostop.timer"]
    agent  = ["k3s-agent.service", "hp-k3s-autostop.timer"]
  }

  cloud_config = {
    for role in ["server", "agent"] : role => join("\n", ["#cloud-config", yamlencode({
      write_files = concat(
        [
          {
            path        = "/etc/hp-k3s/env"
            permissions = "0600"
            content     = join("", [for key in sort(keys(local.env[role])) : "${key}='${local.env[role][key]}'\n"])
          },
          {
            path        = "/usr/local/sbin/hp-k3s"
            permissions = "0755"
            encoding    = "b64"
            content     = filebase64("${path.module}/files/hp-k3s.sh")
          },
          {
            path        = "/etc/systemd/system/hp-k3s-autostop.service"
            permissions = "0644"
            content     = file("${path.module}/files/hp-k3s-autostop.service")
          },
          {
            path        = "/etc/systemd/system/hp-k3s-autostop.timer"
            permissions = "0644"
            content     = templatefile("${path.module}/files/hp-k3s-autostop.timer.tftpl", { hours = var.auto_stop_hours })
          },
        ],
        [for unit in local.units[role] : {
          path        = "/etc/systemd/system/${unit}"
          permissions = "0644"
          content     = file("${path.module}/files/${unit}")
        }],
      )
      runcmd = [
        ["systemctl", "daemon-reload"],
        concat(["systemctl", "enable", "--now", "--no-block"], local.enable[role]),
      ]
    })])
  }

}

resource "aws_instance" "server" {
  #checkov:skip=CKV_AWS_126:Detailed monitoring costs extra; the node is up only while someone uses the cluster
  #checkov:skip=CKV_AWS_135:t3 instances are EBS-optimized by default
  ami                    = data.aws_ami.al2023.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  private_ip             = local.server_ip
  vpc_security_group_ids = [aws_security_group.nodes.id]
  iam_instance_profile   = aws_iam_instance_profile.node["server"].name
  monitoring             = false

  # Powering off (the auto-stop timer, or shutdown) stops the instance; it
  # doesn't terminate it.
  instance_initiated_shutdown_behavior = "stop"

  # cloud-init runs this once per instance. A changed script, unit or pin
  # only reaches a fresh instance, so replace it.
  user_data_base64            = base64gzip(local.cloud_config["server"])
  user_data_replace_on_change = true

  # "standard": the CPU slows down when credits run out, instead of
  # "unlimited" billing for extra CPU.
  credit_specification {
    cpu_credits = "standard"
  }

  # IMDSv2 only. Hop limit 2, so the API's pods (one hop past the node) can
  # get the node role's credentials; the chart's NetworkPolicy keeps every
  # other pod away from IMDS.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    encrypted             = true
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    delete_on_termination = true
  }

  tags = { Name = "hp-k3s-server" }

  lifecycle {
    # A newer AMI must not rebuild the cluster; dnf updates the packages.
    ignore_changes = [ami]
  }

  depends_on = [aws_route_table_association.public, aws_iam_role_policy.node]
}

resource "aws_instance" "agent" {
  #checkov:skip=CKV_AWS_126:Detailed monitoring costs extra; the node is up only while someone uses the cluster
  #checkov:skip=CKV_AWS_135:t3 instances are EBS-optimized by default
  ami                                  = data.aws_ami.al2023.id
  instance_type                        = var.instance_type
  subnet_id                            = aws_subnet.public.id
  vpc_security_group_ids               = [aws_security_group.nodes.id]
  iam_instance_profile                 = aws_iam_instance_profile.node["agent"].name
  monitoring                           = false
  instance_initiated_shutdown_behavior = "stop"
  user_data_base64                     = base64gzip(local.cloud_config["agent"])
  user_data_replace_on_change          = true

  credit_specification {
    cpu_credits = "standard"
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    encrypted             = true
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    delete_on_termination = true
  }

  tags = { Name = "hp-k3s-agent" }

  lifecycle {
    ignore_changes = [ami]
    # A rebuilt server is a new cluster with a new CA: the agent's
    # registration with the old one is useless, so rebuild it too.
    replace_triggered_by = [aws_instance.server.id]
  }

  depends_on = [aws_instance.server, aws_iam_role_policy.node]
}
