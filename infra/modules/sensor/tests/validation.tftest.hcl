# Input validation only: plan with mocked AWS, never touches an account.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a", "us-east-1e"] }
  }
  mock_data "aws_ec2_instance_type_offerings" {
    defaults = { locations = ["us-east-1a"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "222222222222" }
  }
}

variables {
  sensor_code     = "use1"
  raw_bucket_name = "hp-raw-logs-example"
  raw_bucket_arn  = "arn:aws:s3:::hp-raw-logs-example"
  repository_urls = {
    cowrie       = "111111111111.dkr.ecr.us-east-1.amazonaws.com/hp-cowrie"
    "fluent-bit" = "111111111111.dkr.ecr.us-east-1.amazonaws.com/hp-fluent-bit"
  }
  image_tags = { cowrie = "tree-0123456789ab", "fluent-bit" = "tree-0123456789ab" }
}

run "plans_with_valid_inputs" {
  command = plan
}

run "rejects_unknown_sensor" {
  command = plan
  variables { sensor_code = "usw2" }
  expect_failures = [var.sensor_code]
}

run "rejects_latest_tag" {
  command = plan
  variables { image_tags = { cowrie = "latest", "fluent-bit" = "tree-0123456789ab" } }
  expect_failures = [var.image_tags]
}

run "boot_script_has_no_secrets" {
  command = plan
  assert {
    condition     = strcontains(aws_instance.this.user_data, "/hp/sensor/use1/") && !strcontains(aws_instance.this.user_data, "COWRIE_HONEYPOT_HOSTNAME=")
    error_message = "The boot script must name the sensor's parameters, and contain no persona values."
  }
}

run "subnet_in_a_zone_with_t3_micro" {
  command = plan
  assert {
    condition     = aws_subnet.public.availability_zone == "us-east-1a"
    error_message = "The subnet must be in a zone that offers t3.micro (us-east-1e doesn't, in this mock)."
  }
}

run "user_data_under_16kb" {
  command = plan
  assert {
    condition     = length(aws_instance.this.user_data) < 16384
    error_message = "EC2 user data is limited to 16 KB."
  }
}

run "flow_logs_on_the_vpc" {
  command = plan

  assert {
    condition     = aws_flow_log.this.traffic_type == "ALL" && aws_flow_log.this.max_aggregation_interval == 60 && aws_flow_log.this.log_destination_type == "cloud-watch-logs"
    error_message = "The VPC logs every flow, accepted and refused, in 1-minute windows, to CloudWatch Logs."
  }

  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.retention_in_days == 7
    error_message = "Flow logs are kept 7 days (cost guardrails)."
  }
}

# A pattern with a different number of fields than the log format matches
# nothing, and then the alarm can never fire.
run "filters_name_every_logged_field" {
  command = plan

  assert {
    condition = alltrue([
      for pattern in [aws_cloudwatch_log_metric_filter.outbound_blocked.pattern, aws_cloudwatch_log_metric_filter.outbound_volume.pattern] :
      length(split(", ", trim(pattern, "[]"))) == length(split(" ", aws_flow_log.this.log_format))
    ])
    error_message = "Each filter pattern must name exactly as many fields as the flow log format has."
  }

  assert {
    condition     = endswith(aws_flow_log.this.log_format, "$${action} $${log-status} $${flow-direction}")
    error_message = "The log format must end with action, log-status and flow-direction, which the filters test."
  }
}

# These exact patterns were run through CloudWatch's TestMetricFilter on
# sample records (2026-12-11). Blocked matched only connections the host
# started (to port 6667, DNS to the internet), not Cowrie's replies from
# port 22, inbound scans, NTP, ICMP or NODATA records. Volume matched only
# uploads, not replies from port 22. A change must be tested the same way.
run "filters_match_what_was_tested" {
  command = plan

  assert {
    condition     = aws_cloudwatch_log_metric_filter.outbound_blocked.pattern == "[version, account_id, interface_id, srcaddr, dstaddr, srcport != 22, dstport != 123, protocol = 6 || protocol = 17, packets, bytes, start, end, action = REJECT, log_status, flow_direction = egress]"
    error_message = "The blocked filter changed: test it with TestMetricFilter (README, Flow logs), then update this test."
  }

  assert {
    condition     = aws_cloudwatch_log_metric_filter.outbound_volume.pattern == "[version, account_id, interface_id, srcaddr, dstaddr, srcport != 22, dstport, protocol, packets, bytes, start, end, action = ACCEPT, log_status, flow_direction = egress]"
    error_message = "The volume filter changed: test it with TestMetricFilter (README, Flow logs), then update this test."
  }
}

run "alarms_go_to_hp_ops_in_the_sensors_region" {
  command = plan

  assert {
    condition = alltrue([
      for alarm in [aws_cloudwatch_metric_alarm.outbound_blocked, aws_cloudwatch_metric_alarm.outbound_volume] :
      alarm.alarm_actions == toset(["arn:aws:sns:us-east-1:222222222222:hp-ops"]) && alarm.ok_actions == toset(["arn:aws:sns:us-east-1:222222222222:hp-ops"])
    ])
    error_message = "An alarm can only notify a topic in its own region: hp-ops in the sensor's account and region."
  }
}
