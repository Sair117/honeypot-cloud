# The hub's health alarms (plan.md, "Security controls", Detection): every
# Lambda's errors, failed workflow runs, and a parser that stopped draining
# its queue. Each sensor's heartbeat alarm is in heartbeat.tf. They tell the hub's hp-ops topic (infra/live/hub/alerts,
# ADR-0006), which emails whoever subscribed. The dead-letter queue's alarm
# stays next to its queue, in infra/live/hub/ingestion.
#
# Alarms watch metrics by name, so none of this needs the functions, the
# workflow or the queue to exist yet: this stack can apply before the stacks
# that make them. A new Lambda only needs its name added to `functions`.

locals {
  ops_topic_arn = "arn:aws:sns:us-east-1:${var.hub_account_id}:hp-ops"

  # Every Lambda in the hub, and what an error means for it.
  functions = {
    "hp-parser"               = "A raw log object failed to parse. The message is retried, then goes to the dead-letter queue."
    "hp-attack-rules"         = "A step of hp-workflow failed. Unless a retry then worked, the run failed too and hp-workflow-failed fires."
    "hp-scorer"               = "A step of hp-workflow failed. Unless a retry then worked, the run failed too and hp-workflow-failed fires."
    "hp-reputation"           = "A step of hp-workflow failed. Unless a retry then worked, the run failed too and hp-workflow-failed fires."
    "hp-decide"               = "A step of hp-workflow failed. Unless a retry then worked, the run failed too and hp-workflow-failed fires."
    "hp-reputation-blacklist" = "The daily AbuseIPDB blacklist download failed. hp-reputation still checks IPs one at a time."
    "hp-geoip-update"         = "The weekly GeoLite2 update failed. Lookups keep using last week's database."
    "hp-sweeper"              = "A sweeper run failed on at least one session (it tries the rest first). Those stay in the open index, and the next run, 10 minutes later, tries again."
    "hp-alerter"              = "An attack alert email failed (bad request, or SNS or DynamoDB failed). Lambda retries it twice; the attacker is still analysed, blocklisted and in Grafana."
    "hp-summarize"            = "An AI session summary failed (Bedrock refused or throttled, or a bad event). Lambda retries it twice; the analysis is unaffected, only Grafana's AI summary row stays empty."
    "hp-trail-watcher"        = "A CloudTrail file couldn't be checked (unreadable, too big, or the email failed). S3 retries it twice; the file stays in the CloudTrail bucket for 90 days, so check it by hand (infra/live/hub/platform/README.md)."
  }

  workflow_arn = "arn:aws:states:us-east-1:${var.hub_account_id}:stateMachine:hp-workflow"
}

# Errors counts a run that raised or timed out. A parser run that reports
# some messages as failed (ReportBatchItemFailures) isn't an error.
resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  for_each = local.functions

  alarm_name        = "${each.key}-errors"
  alarm_description = "${each.key} failed. ${each.value} Its log group /aws/lambda/${each.key} has the error."

  namespace   = "AWS/Lambda"
  metric_name = "Errors"
  dimensions  = { FunctionName = each.key }

  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0

  # No runs, no datapoints: that's healthy, not a problem.
  treat_missing_data = "notBreaching"

  # Emailed when it fires, and again when it clears, like the DLQ alarm.
  alarm_actions = [local.ops_topic_arn]
  ok_actions    = [local.ops_topic_arn]
}

# A run that ended as failed or timed out: the workflow's own retries gave
# up, so that session has no analysis.
resource "aws_cloudwatch_metric_alarm" "workflow_failed" {
  alarm_name        = "hp-workflow-failed"
  alarm_description = "An hp-workflow run failed or timed out, so its session wasn't analysed. Step Functions > hp-workflow > Executions, filter by Failed, shows which step and why."

  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  evaluation_periods  = 1
  treat_missing_data  = "notBreaching"

  # SUM adds whichever of the two has a datapoint in each period.
  metric_query {
    id          = "failed_or_timed_out"
    expression  = "SUM([failed, timed_out])"
    label       = "Failed or timed-out runs"
    return_data = true
  }

  dynamic "metric_query" {
    for_each = { failed = "ExecutionsFailed", timed_out = "ExecutionsTimedOut" }

    content {
      id = metric_query.key

      metric {
        namespace   = "AWS/States"
        metric_name = metric_query.value
        dimensions  = { StateMachineArn = local.workflow_arn }
        stat        = "Sum"
        period      = 300
      }
    }
  }

  alarm_actions = [local.ops_topic_arn]
  ok_actions    = [local.ops_topic_arn]
}

# The parser stopped taking messages at all: its trigger is off, or it's
# throttled. Neither raises an error, and nothing reaches the dead-letter
# queue, so the other alarms stay quiet while logs pile up. A message the
# parser keeps failing reaches the dead-letter queue within about 90 minutes
# (5 tries x 1080 s), so 2 hours means stuck, not retrying.
resource "aws_cloudwatch_metric_alarm" "raw_events_stuck" {
  alarm_name        = "hp-raw-events-stuck"
  alarm_description = "A message has waited in hp-raw-events for over 2 hours: hp-parser isn't taking messages. Check its trigger (Lambda > hp-parser > Configuration > Triggers) and its throttles."

  namespace   = "AWS/SQS"
  metric_name = "ApproximateAgeOfOldestMessage"
  dimensions  = { QueueName = "hp-raw-events" }

  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 7200

  # SQS stops publishing for a queue that's been empty for hours.
  treat_missing_data = "notBreaching"

  alarm_actions = [local.ops_topic_arn]
  ok_actions    = [local.ops_topic_arn]
}
