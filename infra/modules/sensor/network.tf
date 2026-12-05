# One small VPC per sensor: a public subnet, an internet gateway, a route to
# it. No NAT Gateway and no VPC endpoints (plan.md, never-use list).

data "aws_availability_zones" "available" {
  #checkov:skip=CKV_AWS_394:A zone AWS adds later could become the subnet's sort-first zone, but that shows in the PR plan as a subnet replacement and needs an approved apply, so it can't happen unseen
  state = "available"
}

# Not every zone offers every instance type, and zone names map differently
# in each account: pick a zone that has t3.micro here.
data "aws_ec2_instance_type_offerings" "t3_micro" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = ["t3.micro"]
  }
}

resource "aws_vpc" "this" {
  #checkov:skip=CKV2_AWS_11:VPC flow logs cost CloudWatch money; the sensor records every connection itself (Cowrie) and the SG allows only 22 in, 80/443 out
  cidr_block = var.vpc_cidr
  # The Amazon DNS resolver (VPC base + 2) must work: Docker points the
  # Cowrie container at it, and the firewall allows only that DNS server.
  enable_dns_support   = true
  enable_dns_hostnames = false

  tags = { Name = "hp-sensor-${var.sensor_code}" }
}

# The VPC's default security group: no rules at all, so nothing can use it
# by accident.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "hp-sensor-${var.sensor_code}" }
}

resource "aws_subnet" "public" {
  vpc_id     = aws_vpc.this.id
  cidr_block = var.vpc_cidr
  availability_zone = sort(setintersection(
    data.aws_availability_zones.available.names,
    data.aws_ec2_instance_type_offerings.t3_micro.locations,
  ))[0]
  # The sensor's only public address is its Elastic IP.
  map_public_ip_on_launch = false

  tags = { Name = "hp-sensor-${var.sensor_code}-public" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  tags = { Name = "hp-sensor-${var.sensor_code}-public" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# The trap is open to the world on 22; out, only web traffic. There is NO
# admin SSH port: admins use SSM (Default Host Management Configuration).
#
# Security groups don't filter Amazon's link-local services: the VPC DNS
# resolver (base + 2 and 169.254.169.253), Amazon Time Sync (NTP,
# 169.254.169.123) and IMDS. So DNS and NTP keep working with egress
# limited to 80/443. Cowrie's access to them is decided by the host firewall
# (DOCKER-USER, boot script), not by this group.
resource "aws_security_group" "this" {
  #checkov:skip=CKV_AWS_24:Port 22 open to the internet is the honeypot itself; Cowrie answers it, the host's sshd is off
  name        = "hp-sensor-${var.sensor_code}"
  description = "Honeypot sensor: SSH in (Cowrie), web out only"
  vpc_id      = aws_vpc.this.id

  tags = { Name = "hp-sensor-${var.sensor_code}" }
}

resource "aws_vpc_security_group_ingress_rule" "ssh_trap" {
  #checkov:skip=CKV_AWS_24:This is the honeypot: port 22 open to the internet is the point. It reaches only Cowrie (container port 2222); the host's sshd is off
  security_group_id = aws_security_group.this.id
  description       = "SSH honeypot: host port 22 to Cowrie 2222"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "web" {
  for_each = toset(["80", "443"])

  security_group_id = aws_security_group.this.id
  description       = "Web out: images, S3 uploads, OS updates, attacker downloads (capped on the host)"
  ip_protocol       = "tcp"
  from_port         = tonumber(each.value)
  to_port           = tonumber(each.value)
  cidr_ipv4         = "0.0.0.0/0"
}

# The network card exists before the instance, so the Elastic IP is
# attached before it boots: the boot script has internet from the start, and
# every AWS call comes from the one address the role's policy allows.
resource "aws_network_interface" "this" {
  subnet_id       = aws_subnet.public.id
  security_groups = [aws_security_group.this.id]

  tags = { Name = "hp-sensor-${var.sensor_code}" }
}

resource "aws_eip" "this" {
  domain            = "vpc"
  network_interface = aws_network_interface.this.id

  tags = { Name = "hp-sensor-${var.sensor_code}" }

  depends_on = [aws_internet_gateway.this]
}
