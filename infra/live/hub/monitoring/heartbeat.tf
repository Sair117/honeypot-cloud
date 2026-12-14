# The sensor heartbeat alarm (plan.md step 11, Done means 7). Every minute,
# attacks or not, each sensor's Fluent Bit overwrites raw/<sensor>/heartbeat
# in the raw bucket (sensor/README.md). The bucket sends its object events to
# EventBridge (hub/ingestion, which sorts first), one rule per sensor matches
# that sensor's key, and an alarm fires when its rule has matched nothing for
# 10 minutes.
#
# Why not "no logs for 15 minutes": each sensor goes that long without an
# attack 15 to 35 times a day, so quiet and stopped look the same (#52, #55).
#
# The rules have no target. EventBridge still counts each rule's matches
# (AWS/Events MatchedEvents), and that count is all the alarm needs.

locals {
  # Sensor code => where it runs, for the alarm's text.
  sensors = {
    use1 = "account B, us-east-1"
    euw1 = "account B, eu-west-1"
    aps1 = "account C, ap-south-1"
  }

  # 10, not 15: CloudWatch gets the count a minute or two late, and Done
  # means 7 wants the alarm within 15 minutes of Fluent Bit stopping.
  heartbeat_minutes = 10
}

resource "aws_cloudwatch_event_rule" "heartbeat" {
  for_each = local.sensors

  name        = "hp-heartbeat-${each.key}"
  description = "Sensor ${each.key} wrote its heartbeat to the raw bucket. No target: hp-sensor-${each.key}-heartbeat counts the matches"

  # The raw bucket's name ends in a random suffix kept out of git, so match
  # its prefix. No other bucket in the hub sends events to EventBridge.
  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["Object Created"]
    detail = {
      bucket = { name = [{ prefix = "hp-raw-logs-" }] }
      object = { key = ["raw/${each.key}/heartbeat"] }
    }
  })
}

resource "aws_cloudwatch_metric_alarm" "heartbeat" {
  for_each = local.sensors

  alarm_name        = "hp-sensor-${each.key}-heartbeat"
  alarm_description = "Sensor ${each.key} (${each.value}) hasn't written raw/${each.key}/heartbeat for ${local.heartbeat_minutes} minutes: Fluent Bit stopped or can't reach S3, or the instance is down (a deploy that replaces sensors also fires it until the new one's first heartbeat). Its account owner checks in a Session Manager shell: systemctl status hp-fluent-bit (sensor/README.md)."

  namespace   = "AWS/Events"
  metric_name = "MatchedEvents"
  dimensions  = { RuleName = aws_cloudwatch_event_rule.heartbeat[each.key].name }

  # One-minute periods, all 10 of the last 10 empty. One late heartbeat
  # can't fire it, and the first heartbeat back clears it.
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = local.heartbeat_minutes
  datapoints_to_alarm = local.heartbeat_minutes
  comparison_operator = "LessThanThreshold"
  threshold           = 1

  # EventBridge publishes nothing for a minute with no match, so a missing
  # datapoint IS the missed heartbeat.
  treat_missing_data = "breaching"

  alarm_actions = [local.ops_topic_arn]
  ok_actions    = [local.ops_topic_arn]
}
