# The budget kill switch (ADR-0006): when account B's actual cost this month
# passes $40 (credits excluded), AWS Budgets stops both sensors. It's here,
# not in the platform stack, because it names instance IDs, and a sensor gets
# a new ID whenever its image changes: this apply updates the action too.
module "kill_switch" {
  source    = "../../../modules/kill-switch"
  providers = { aws = aws.use1 }

  limit_usd = 40
  instances = {
    "us-east-1" = [module.use1.instance_id]
    "eu-west-1" = [module.euw1.instance_id]
  }

  # Made by infra/live/spoke-b/platform (us-east-1), which applies first.
  # Built from the name rather than read from that stack's state, so a plan
  # works before the topic exists.
  notify_topic_arn = "arn:aws:sns:us-east-1:${var.spoke_b_account_id}:hp-ops"
}
