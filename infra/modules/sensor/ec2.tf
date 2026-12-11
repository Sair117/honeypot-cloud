# The sensor itself: Amazon Linux 2023 on a t3.micro, running Cowrie and
# Fluent Bit in Docker, set up by boot.sh.tftpl on first boot. The boot script
# holds no secrets: the sensor fetches its persona and login rules from
# Parameter Store at every start (ADR-0004).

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
  images = { for name in ["cowrie", "fluent-bit"] : name => "${var.repository_urls[name]}:${var.image_tags[name]}" }

  user_data = templatefile("${path.module}/boot.sh.tftpl", {
    sensor_code      = var.sensor_code
    region           = data.aws_region.current.region
    raw_bucket_name  = var.raw_bucket_name
    ecr_registry     = split("/", var.repository_urls["cowrie"])[0]
    cowrie_image     = local.images["cowrie"]
    fluent_bit_image = local.images["fluent-bit"]
    vpc_dns          = cidrhost(var.vpc_cidr, 2) # the Amazon DNS resolver
    prune_days       = 3                         # rotated Cowrie logs kept on disk
    cap_per_dst      = 3                         # new web connections per minute, per destination
    cap_overall      = 20                        # new web connections per minute, all destinations
  })
}

resource "aws_instance" "this" {
  #checkov:skip=CKV_AWS_126:Detailed monitoring costs extra; the heartbeat alarm watches each sensor's heartbeat object instead (plan.md)
  #checkov:skip=CKV_AWS_135:t3 instances are EBS-optimized by default
  ami                  = data.aws_ami.al2023.id
  instance_type        = "t3.micro" # free-tier eligible (plan.md, cost guardrails)
  iam_instance_profile = aws_iam_instance_profile.this.name
  monitoring           = false

  # The boot script runs once, on first boot. A changed script (or a new
  # image tag) only takes effect on a fresh instance, so replace it.
  user_data                   = local.user_data
  user_data_replace_on_change = true

  primary_network_interface {
    network_interface_id = aws_network_interface.this.id
  }

  # "standard": the CPU slows down when credits run out, instead of
  # "unlimited" billing for extra CPU (plan.md, Member 1 Day 3).
  credit_specification {
    cpu_credits = "standard"
  }

  # IMDSv2 only, hop limit 1: the host can reach IMDS, containers on the
  # Docker bridge (one hop further) can't. That keeps the role's credentials
  # away from Cowrie. Fluent Bit uses host networking to reach them.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    encrypted             = true
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    delete_on_termination = true
  }

  tags = { Name = "hp-sensor-${var.sensor_code}" }

  lifecycle {
    # A newer AMI must not replace a live sensor.
    ignore_changes = [ami]
  }

  # The Elastic IP is attached to the network card first, and the role's
  # policy (which names that IP) exists, before the instance boots.
  depends_on = [aws_eip.this, aws_route_table_association.public, aws_iam_role_policy.sensor]
}
