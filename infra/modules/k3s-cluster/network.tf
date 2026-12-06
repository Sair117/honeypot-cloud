# The cluster's own small VPC: one public subnet, an internet gateway, no NAT
# Gateway and no VPC endpoints (plan.md, never-use list). The nodes take no
# inbound traffic from outside their own security group; people reach them
# through Session Manager (Default Host Management, infra/live/hub/platform).
data "aws_availability_zones" "available" {
  #checkov:skip=CKV_AWS_394:A zone AWS adds later could become the subnet's sort-first zone, but that shows in the PR plan as a subnet replacement and needs an approved apply, so it can't happen unseen
  state = "available"
}

# Not every zone offers every instance type: pick one that has ours.
data "aws_ec2_instance_type_offerings" "this" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [var.instance_type]
  }
}

resource "aws_vpc" "this" {
  #checkov:skip=CKV2_AWS_11:VPC flow logs cost CloudWatch money, and the nodes accept nothing from outside their own security group
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = false

  tags = { Name = "hp-k3s" }
}

# The VPC's default security group: no rules, so nothing uses it by accident.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "hp-k3s" }
}

resource "aws_subnet" "public" {
  #checkov:skip=CKV_AWS_130:A public IPv4 address is the nodes' only way out (no NAT Gateway, never-use list); the security group accepts nothing from the internet
  vpc_id     = aws_vpc.this.id
  cidr_block = var.vpc_cidr
  availability_zone = sort(setintersection(
    data.aws_availability_zones.available.names,
    data.aws_ec2_instance_type_offerings.this.locations,
  ))[0]

  # Auto-assigned public IPv4: free while the nodes are stopped, unlike an
  # Elastic IP. Outbound only.
  map_public_ip_on_launch = true

  tags = { Name = "hp-k3s-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  tags = { Name = "hp-k3s-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# Between the two nodes: everything k3s needs (API 6443, kubelet 10250,
# flannel VXLAN 8472/udp, ...). From anywhere else: nothing. Out: HTTPS only
# (AWS APIs, ECR, the pinned downloads, OS updates).
#
# Security groups don't filter Amazon's link-local services: the VPC DNS
# resolver, Amazon Time Sync and IMDS keep working.
resource "aws_security_group" "nodes" {
  name        = "hp-k3s-nodes"
  description = "k3s nodes: each other only; HTTPS out"
  vpc_id      = aws_vpc.this.id

  tags = { Name = "hp-k3s-nodes" }
}

resource "aws_vpc_security_group_ingress_rule" "from_nodes" {
  security_group_id            = aws_security_group.nodes.id
  description                  = "Node to node: k3s API, kubelet, flannel VXLAN"
  ip_protocol                  = "-1"
  referenced_security_group_id = aws_security_group.nodes.id
}

resource "aws_vpc_security_group_egress_rule" "to_nodes" {
  security_group_id            = aws_security_group.nodes.id
  description                  = "Node to node: k3s API, kubelet, flannel VXLAN"
  ip_protocol                  = "-1"
  referenced_security_group_id = aws_security_group.nodes.id
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.nodes.id
  description       = "HTTPS out: AWS APIs, ECR, pinned downloads, OS updates"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}
