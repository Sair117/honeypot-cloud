# Account B's account-level platform settings (Member 3). Today: SSM Default
# Host Management in both sensor regions, so admins reach the sensors through
# Session Manager. The sensors have no admin SSH port, and their role
# (infra/modules/sensor, hp-sensor-<code>) has no SSM management permissions
# (it only reads its own secrets, ADR-0004).
# Also the hp-ops topic, where the budget kill switch reports (ADR-0006). The
# kill switch itself is in infra/live/spoke-b/sensors, next to the instances
# it stops; the trail follows once the hub's CloudTrail bucket exists; no
# GuardDuty (the Free plan doesn't offer it). Applies before
# infra/live/spoke-b/sensors (alphabetical order).

module "ssm_default_host" {
  source  = "../../../modules/ssm-default-host"
  regions = ["us-east-1", "eu-west-1"]
}

# us-east-1 (the provider's region). infra/live/spoke-b/sensors builds its
# ARN from that, so keep it here.
module "ops_topic" {
  source = "../../../modules/ops-topic"
}
