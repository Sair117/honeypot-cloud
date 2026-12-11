# Where the hub's alerts go (Member 3): the hp-ops topic, for platform alerts
# (ADR-0006): the budget kill switch (infra/live/hub/k3s), the dead-letter
# queue alarm (infra/live/hub/ingestion) and the health alarms
# (infra/live/hub/monitoring). The attack alerts, hp-alerter and its
# hp-attack-alerts topic, are in alerter.tf.
#
# Its own stack because it must apply before every stack that alerts into it.
# Stacks apply in alphabetical order (docs/conventions.md, "Order"), and
# "alerts" sorts before every other hub stack, so the topic exists before
# anything points at it, even in the first apply. Those stacks build the ARN
# from the name (arn:aws:sns:us-east-1:<hub>:hp-ops) rather than reading this
# state, so their plans work before it exists.

module "ops_topic" {
  source = "../../../modules/ops-topic"
}
