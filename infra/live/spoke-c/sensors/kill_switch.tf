# The budget kill switch (ADR-0006): when account C's actual cost this month
# passes $40 (credits excluded), AWS Budgets stops the sensor. It's here,
# not in the platform stack, because it names the instance ID, and the sensor
# gets a new ID whenever its image changes: this apply updates the action too.
module "kill_switch" {
  source    = "../../../modules/kill-switch"
  providers = { aws = aws.aps1 }

  limit_usd = 40
  instances = {
    "ap-south-1" = [module.aps1.instance_id]
  }

  # Made by infra/live/spoke-c/platform (ap-south-1), which applies first.
  # Built from the name rather than read from that stack's state, so a plan
  # works before the topic exists.
  notify_topic_arn = "arn:aws:sns:ap-south-1:${var.spoke_c_account_id}:hp-ops"
}
