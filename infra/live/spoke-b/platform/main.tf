# Account B's account-level platform settings (Member 3). Today: SSM Default
# Host Management in both sensor regions, so admins reach the sensors through
# Session Manager. The sensors have no admin SSH port, and their role
# (infra/modules/sensor, hp-sensor-<code>) has no SSM management permissions
# (it only reads its own secrets, ADR-0004).
# Also the hp-ops topics (us-east-1 and eu-west-1), where the budget kill
# switch and the sensors' alarms report, and this account's trail (trail.tf),
# both from ADR-0006. The kill switch itself is in infra/live/spoke-b/sensors,
# next to the instances it stops. No GuardDuty (the Free plan doesn't offer
# it). Applies before infra/live/spoke-b/sensors (alphabetical order).

module "ssm_default_host" {
  source  = "../../../modules/ssm-default-host"
  regions = ["us-east-1", "eu-west-1"]
}

# us-east-1 (the provider's region). infra/live/spoke-b/sensors builds its
# ARN from that, so keep it here.
module "ops_topic" {
  source = "../../../modules/ops-topic"
}

# eu-west-1, for the euw1 sensor's alarms (infra/modules/sensor,
# flow_logs.tf): a CloudWatch alarm can only notify a topic in its own region.
# The sensor builds this ARN from the name too.
module "ops_topic_euw1" {
  source = "../../../modules/ops-topic"
  region = "eu-west-1"
}
