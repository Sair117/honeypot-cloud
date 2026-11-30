# SSM Default Host Management Configuration (DHMC) for one account, in the
# given regions. With it, the SSM agent on every EC2 instance there (IMDSv2,
# agent >= 3.2.582) registers with Systems Manager using THIS role's
# credentials, not the instance's own role. So admins get a shell through
# Session Manager without any SSH port, and the instance roles don't need
# AmazonSSMManagedInstanceCore, which can read all of Parameter Store
# (plan.md, Security controls: Credentials).
#
# The agent tries the instance's own role first. It moves on to DHMC only if
# that role is NOT allowed ssm:UpdateInstanceInformation. So no instance role
# in the project may allow that action (README.md).

data "aws_caller_identity" "current" {}

locals {
  # Our own name, so it can't collide with the console's default role
  # (AWSSystemsManagerDefaultEC2InstanceManagementRole) if someone made one.
  role_name = "hp-ssm-default-host"
}

data "aws_iam_policy_document" "trust" {
  # The trust AWS documents for a DHMC role: Systems Manager, nothing else.
  statement {
    sid     = "SystemsManagerOnly"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ssm.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "this" {
  name               = local.role_name
  description        = "SSM Default Host Management: the SSM agent on EC2 instances here registers with this role, not the instance's own"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

# AWS's policy made for DHMC: register, Session Manager, patching and
# inventory. It can't read Parameter Store or S3.
resource "aws_iam_role_policy_attachment" "this" {
  role       = aws_iam_role.this.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedEC2InstanceDefaultPolicy"
}

# The switch itself: one per region. Deleting it turns DHMC off again.
resource "aws_ssm_service_setting" "this" {
  for_each = toset(var.regions)

  region        = each.key
  setting_id    = "arn:aws:ssm:${each.key}:${data.aws_caller_identity.current.account_id}:servicesetting/ssm/managed-instance/default-ec2-instance-management-role"
  setting_value = aws_iam_role.this.name

  # The role must be able to do its job before instances start using it.
  depends_on = [aws_iam_role_policy_attachment.this]
}
