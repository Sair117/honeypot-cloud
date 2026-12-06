# Account C's account-level platform settings (Member 3). Today: SSM Default
# Host Management in ap-south-1, so admins reach the sensor aps1 through
# Session Manager. The sensor has no admin SSH port, and its role
# (infra/modules/sensor, hp-sensor-aps1) has no SSM management permissions
# (it only reads its own secrets, ADR-0004).
# Also the hp-ops topic, where the budget kill switch reports (ADR-0006). The
# kill switch itself is in infra/live/spoke-c/sensors, next to the instance
# it stops; the trail follows once the hub's CloudTrail bucket exists; no
# GuardDuty (the Free plan doesn't offer it). Applies before
# infra/live/spoke-c/sensors (alphabetical order).

module "ssm_default_host" {
  source  = "../../../modules/ssm-default-host"
  regions = ["ap-south-1"]
}

# ap-south-1 (the provider's region). infra/live/spoke-c/sensors builds its
# ARN from that, so keep it here.
module "ops_topic" {
  source = "../../../modules/ops-topic"
}
