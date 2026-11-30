# Account B's account-level platform settings (Member 3). Today: SSM Default
# Host Management in both sensor regions, so admins reach the sensors through
# Session Manager. The sensors have no admin SSH port, and their role
# (infra/modules/sensor, hp-sensor-<code>) has no SSM management permissions
# (it only reads its own secrets, ADR-0004).
# CloudTrail, GuardDuty and the budget kill switch join this stack later on
# Day 3. Applies before infra/live/spoke-b/sensors (alphabetical order).

module "ssm_default_host" {
  source  = "../../../modules/ssm-default-host"
  regions = ["us-east-1", "eu-west-1"]
}
