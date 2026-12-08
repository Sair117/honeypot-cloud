# A message in the dead-letter queue means the parser gave up on a raw log
# object (plan.md, "Security controls", Detection). It tells the hub's hp-ops
# topic (infra/live/hub/alerts, ADR-0006), which emails whoever subscribed.
#
# The ARN is built from the name, not read from that stack's state, so a plan
# works before the topic exists. hub/alerts sorts first, so it's applied
# first.
locals {
  ops_topic_arn = "arn:aws:sns:us-east-1:${var.hub_account_id}:hp-ops"
}

resource "aws_cloudwatch_metric_alarm" "raw_events_dlq" {
  alarm_name        = "hp-raw-events-dlq-depth"
  alarm_description = "Messages in ${aws_sqs_queue.raw_events_dlq.name}: the parser failed 5 times on a raw log object."

  namespace   = "AWS/SQS"
  metric_name = "ApproximateNumberOfMessagesVisible"
  dimensions  = { QueueName = aws_sqs_queue.raw_events_dlq.name }

  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0

  # SQS stops publishing metrics for a queue that has been idle for hours,
  # which for a dead-letter queue is the healthy state.
  treat_missing_data = "notBreaching"

  # Emailed when it fires, and again when the queue is empty, so nobody has
  # to check whether a problem cleared.
  alarm_actions = [local.ops_topic_arn]
  ok_actions    = [local.ops_topic_arn]
}
