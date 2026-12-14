# The hub's account-level platform settings (Member 3):
# - SSM Default Host Management, so the k3s nodes get Session Manager and
#   `kubectl` over an SSM port-forward, with no SSH port and no
#   AmazonSSMManagedInstanceCore on their roles;
# - the CloudTrail bucket for all three accounts, and the hub's own trail
#   (cloudtrail.tf, ADR-0006);
# - hp-trail-watcher, which emails hp-ops about risky activity in those
#   trails (trail_watcher.tf, ADR-0006).
# No GuardDuty: the Free plan doesn't offer it, so the watcher stands in
# (ADR-0006). The budget kill switch lives with the instances it stops.

module "ssm_default_host" {
  source  = "../../../modules/ssm-default-host"
  regions = ["us-east-1"]
}
