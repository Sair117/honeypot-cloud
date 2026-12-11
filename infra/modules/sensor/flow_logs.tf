# VPC flow logs, and two alarms on them that ask "did something get out of
# Cowrie onto the host?" (plan.md, Security controls, Detection).
#
# Why they work: everything Cowrie sends goes through the host firewall
# (DOCKER-USER, boot.sh.tftpl), which drops all but DNS and capped 80/443
# before the security group sees it. The host's own services use only 443
# (S3, ECR, SSM, OS updates) and Amazon's link-local DNS and NTP, which flow
# logs don't record. So an outbound connection the security group refuses
# came from the host itself, and normally there are none.
#
# The sensor's own role has no CloudWatch Logs or EC2 permissions, so an
# intruder with its credentials can't stop or erase any of this.

locals {
  ops_topic_arn = "arn:aws:sns:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:hp-ops"

  # The default (version 2) fields, plus flow-direction (version 5). The log
  # format and both filter patterns are built from this one list, so they
  # always name the same fields in the same order.
  flow_log_fields = [
    "version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport",
    "dstport", "protocol", "packets", "bytes", "start", "end", "action",
    "log-status", "flow-direction",
  ]

  # A filter pattern names every field in order (with _ for -), and puts a
  # condition on some.
  #  - srcport != 22: replies to attackers are Cowrie's, never "started here".
  #  - dstport != 123: in case the OS also asks public NTP servers.
  #  - TCP or UDP only: no ICMP error messages.
  blocked_conditions = {
    srcport        = "srcport != 22"
    dstport        = "dstport != 123"
    protocol       = "protocol = 6 || protocol = 17"
    action         = "action = REJECT"
    flow_direction = "flow_direction = egress"
  }
  volume_conditions = {
    srcport        = "srcport != 22"
    action         = "action = ACCEPT"
    flow_direction = "flow_direction = egress"
  }

  filter_fields  = [for field in local.flow_log_fields : replace(field, "-", "_")]
  blocked_filter = "[${join(", ", [for field in local.filter_fields : lookup(local.blocked_conditions, field, field)])}]"
  volume_filter  = "[${join(", ", [for field in local.filter_fields : lookup(local.volume_conditions, field, field)])}]"

  metric_namespace = "HP/Sensor/${var.sensor_code}"
  runbook          = "Runbook: infra/modules/sensor/README.md, \"Flow logs and break-out alarms\"."
}

resource "aws_cloudwatch_log_group" "flow_logs" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption; customer-managed KMS keys are on the never-use list
  #checkov:skip=CKV_AWS_338:7-day retention on purpose (plan.md, cost guardrails); the alarms act within minutes
  name              = "/hp/sensor/${var.sensor_code}/flow-logs"
  retention_in_days = 7
}

# The role VPC Flow Logs uses to write into that log group, and nothing else.
data "aws_iam_policy_document" "flow_logs_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }

    # Only for this account's flow logs (AWS's confused-deputy advice).
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:ec2:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:vpc-flow-log/*"]
    }
  }
}

resource "aws_iam_role" "flow_logs" {
  name               = "hp-flow-logs-${var.sensor_code}"
  description        = "VPC Flow Logs writes sensor ${var.sensor_code}'s flow logs to CloudWatch Logs"
  assume_role_policy = data.aws_iam_policy_document.flow_logs_assume.json
}

# AWS's documented policy allows these on "*". Here they're limited to this
# sensor's log group (it already exists, so no CreateLogGroup).
data "aws_iam_policy_document" "flow_logs" {
  statement {
    sid       = "WriteOwnFlowLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = ["${aws_cloudwatch_log_group.flow_logs.arn}:*"]
  }

  statement {
    sid       = "FindLogGroups"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["arn:aws:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:log-group:*"]
  }
}

resource "aws_iam_role_policy" "flow_logs" {
  name   = "write-flow-logs"
  role   = aws_iam_role.flow_logs.id
  policy = data.aws_iam_policy_document.flow_logs.json
}

# Every connection in and out of the VPC, accepted or refused, in 1-minute
# windows (the default is 10) so the alarms act sooner.
resource "aws_flow_log" "this" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn             = aws_iam_role.flow_logs.arn
  max_aggregation_interval = 60
  log_format               = join(" ", [for field in local.flow_log_fields : "$${${field}}"])

  tags = { Name = "hp-sensor-${var.sensor_code}" }

  depends_on = [aws_iam_role_policy.flow_logs]
}

# 1. The host tried a connection the security group refused.
resource "aws_cloudwatch_log_metric_filter" "outbound_blocked" {
  name           = "hp-sensor-${var.sensor_code}-outbound-blocked"
  log_group_name = aws_cloudwatch_log_group.flow_logs.name
  pattern        = local.blocked_filter

  metric_transformation {
    namespace = local.metric_namespace
    name      = "OutboundBlocked"
    value     = "1"
    unit      = "Count"
  }
}

resource "aws_cloudwatch_metric_alarm" "outbound_blocked" {
  alarm_name        = "hp-sensor-${var.sensor_code}-outbound-blocked"
  alarm_description = "Sensor ${var.sensor_code} tried to open a connection that its security group refused (not 80/443). Cowrie can't do that, because the host firewall drops its traffic first, so something on the host itself did. Treat it as a possible break-out. ${local.runbook}"

  namespace   = local.metric_namespace
  metric_name = "OutboundBlocked"

  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  treat_missing_data  = "notBreaching"

  alarm_actions = [local.ops_topic_arn]
  ok_actions    = [local.ops_topic_arn]
}

# 2. The host sent a lot on connections it opened itself. Normal is a few MB
#    of log uploads in 15 minutes (Fluent Bit uploads at most 5 MB at a time),
#    so 100 MiB means it's being used to flood someone or to send data out.
resource "aws_cloudwatch_log_metric_filter" "outbound_volume" {
  name           = "hp-sensor-${var.sensor_code}-outbound-volume"
  log_group_name = aws_cloudwatch_log_group.flow_logs.name
  pattern        = local.volume_filter

  metric_transformation {
    namespace = local.metric_namespace
    name      = "OutboundBytes"
    value     = "$bytes"
    unit      = "Bytes"
  }
}

resource "aws_cloudwatch_metric_alarm" "outbound_volume" {
  alarm_name        = "hp-sensor-${var.sensor_code}-outbound-volume"
  alarm_description = "Sensor ${var.sensor_code} sent over 100 MiB in 15 minutes on connections it opened (normal: a few MB of log uploads). Something on the host may be flooding someone or sending data out. ${local.runbook}"

  namespace   = local.metric_namespace
  metric_name = "OutboundBytes"

  statistic           = "Sum"
  period              = 900
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 104857600
  treat_missing_data  = "notBreaching"

  alarm_actions = [local.ops_topic_arn]
  ok_actions    = [local.ops_topic_arn]
}
