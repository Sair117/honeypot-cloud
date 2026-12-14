output "alarm_names" {
  description = "Every alarm this stack makes. Each one emails the hub's hp-ops topic when it fires and when it clears."
  value = concat(
    [for alarm in aws_cloudwatch_metric_alarm.lambda_errors : alarm.alarm_name],
    [aws_cloudwatch_metric_alarm.workflow_failed.alarm_name, aws_cloudwatch_metric_alarm.raw_events_stuck.alarm_name],
    [for alarm in aws_cloudwatch_metric_alarm.heartbeat : alarm.alarm_name],
  )
}
