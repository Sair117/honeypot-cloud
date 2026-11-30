# The hub's account-level platform settings (Member 3). Today: SSM Default
# Host Management, so the k3s nodes (Day 4) get Session Manager and
# `kubectl` over an SSM port-forward, with no SSH port and no
# AmazonSSMManagedInstanceCore on their roles. CloudTrail, GuardDuty and the
# budget kill switch join this stack later on Day 3.

module "ssm_default_host" {
  source  = "../../../modules/ssm-default-host"
  regions = ["us-east-1"]
}
