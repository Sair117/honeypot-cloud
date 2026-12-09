# The budget kill switch (ADR-0006): when the hub's actual cost this month
# passes $60 (credits excluded), AWS Budgets stops both k3s nodes. It's here,
# next to the nodes, because it names their instance IDs, and rebuilding the
# cluster gives them new ones: the same apply updates the action.
#
# The nodes already stop themselves 6 hours after each boot (ADR-0007). This
# is the backstop for a month that goes wrong anyway. It stops only these
# instances: the hub's Lambdas, workflow and tables keep running.
module "kill_switch" {
  source = "../../../modules/kill-switch"

  limit_usd = 60
  instances = {
    "us-east-1" = module.cluster.instance_ids
  }

  # Made by infra/live/hub/alerts, which sorts (and so applies) first. Built
  # from the name rather than read from that stack's state, so a plan works
  # before the topic exists.
  notify_topic_arn = "arn:aws:sns:us-east-1:${var.hub_account_id}:hp-ops"
}
