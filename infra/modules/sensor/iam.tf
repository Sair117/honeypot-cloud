# The sensor's instance role. Its name is a contract with the hub:
# hp-sensor-<code> is what the ECR repository policy and the raw bucket policy
# accept. Any other name and both refuse.
#
# Every statement works only from this sensor's Elastic IP (plan.md,
# Credentials): credentials copied off the host are useless anywhere else
# (Day-3 proof test 2).
#
# Deliberately NOT attached: AmazonSSMManagedInstanceCore. SSM access comes
# from the account's Default Host Management Configuration (M3), so this role
# can't read Parameter Store, except this sensor's own /hp/sensor/<code>/
# values (ADR-0004).

data "aws_region" "current" {}

data "aws_caller_identity" "current" {}

locals {
  role_name = "hp-sensor-${var.sensor_code}"

  # <hub account>.dkr.ecr.us-east-1.amazonaws.com/hp-cowrie -> <hub account>
  hub_account_id = split(".", var.repository_urls["cowrie"])[0]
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

resource "aws_iam_role" "this" {
  name               = local.role_name
  description        = "Honeypot sensor ${var.sensor_code}: upload own raw logs, pull sensor images"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_instance_profile" "this" {
  name = local.role_name
  role = aws_iam_role.this.name
}

data "aws_iam_policy_document" "sensor" {
  # Upload raw logs, only into its own folder. The bucket policy in the hub
  # must say yes too (infra/live/hub/ingestion).
  statement {
    sid       = "PutOwnRawLogs"
    actions   = ["s3:PutObject"]
    resources = ["${var.raw_bucket_arn}/raw/${var.sensor_code}/*"]

    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = ["${aws_eip.this.public_ip}/32"]
    }
  }

  # Exactly what infra/live/hub/ecr/README.md ("For the sensor module") lists.
  statement {
    sid       = "EcrLogin"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # no resource-level permissions for this action

    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = ["${aws_eip.this.public_ip}/32"]
    }
  }

  statement {
    sid = "PullSensorImages"
    actions = [
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchCheckLayerAvailability",
    ]
    resources = ["arn:aws:ecr:us-east-1:${local.hub_account_id}:repository/hp-*"]

    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = ["${aws_eip.this.public_ip}/32"]
    }
  }

  # Its own persona and login rules, written by the approved deploy
  # (ADR-0004). Names only: Terraform never reads the values. No KMS
  # permission needed: the AWS-managed aws/ssm key lets the account decrypt.
  statement {
    sid       = "ReadOwnSecrets"
    actions   = ["ssm:GetParameters"]
    resources = ["arn:aws:ssm:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:parameter/hp/sensor/${var.sensor_code}/*"]

    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = ["${aws_eip.this.public_ip}/32"]
    }
  }
}

resource "aws_iam_role_policy" "sensor" {
  name   = "sensor"
  role   = aws_iam_role.this.id
  policy = data.aws_iam_policy_document.sensor.json
}
