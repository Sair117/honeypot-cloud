# A message in the dead-letter queue means the parser gave up on a raw log
# object (plan.md, "Security controls", Detection).
#
# No action yet: the hub has no SNS topic for platform alerts (hp-ops,
# ADR-0006). The alarm still shows its state in the console. Add
# alarm_actions here once the hub's topic exists.
resource "aws_cloudwatch_metric_alarm" "raw_events_dlq" {
  alarm_name        = "hp-raw-events-dlq-depth"
  alarm_description = "Messages in ${aws_sqs_queue.raw_events_dlq.name}: the parser failed 3 times on a raw log object."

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
}
