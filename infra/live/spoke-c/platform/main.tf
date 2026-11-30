# Account C's account-level platform settings (Member 3). Today: SSM Default
# Host Management in ap-south-1, so admins reach the sensor aps1 through
# Session Manager. The sensor has no admin SSH port, and its role
# (infra/modules/sensor, hp-sensor-aps1) has no SSM management permissions
# (it only reads its own secrets, ADR-0004). CloudTrail, GuardDuty and the
# budget kill switch join this stack later. Applies before
# infra/live/spoke-c/sensors (alphabetical order).

module "ssm_default_host" {
  source  = "../../../modules/ssm-default-host"
  regions = ["ap-south-1"]
}
