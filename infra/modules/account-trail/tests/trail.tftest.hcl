# Plan with a mocked AWS provider: never touches an account.
mock_provider "aws" {}

variables {
  bucket_name = "hp-cloudtrail-20261205example0000000001"
}

run "records_every_region_with_validation" {
  command = plan

  assert {
    condition     = aws_cloudtrail.this.name == "hp-trail"
    error_message = "The hub bucket's policy only lets a trail named hp-trail write."
  }

  assert {
    condition     = aws_cloudtrail.this.is_multi_region_trail && aws_cloudtrail.this.include_global_service_events
    error_message = "The trail must record every region and the global services."
  }

  assert {
    condition     = aws_cloudtrail.this.enable_log_file_validation
    error_message = "Log file validation must be on."
  }

  assert {
    condition     = aws_cloudtrail.this.event_selector[0].read_write_type == "All" && length(aws_cloudtrail.this.event_selector[0].data_resource) == 0
    error_message = "Management events only (read and write), no data events."
  }
}

run "rejects_another_bucket" {
  command = plan

  variables {
    bucket_name = "hp-raw-logs-20261205example0000000001"
  }

  expect_failures = [var.bucket_name]
}
