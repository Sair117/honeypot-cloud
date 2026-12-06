# The hub's k3s cluster: hp-k3s-server and hp-k3s-agent (ADR-0007). They run
# only when someone needs them: start both from the EC2 console, and each
# stops itself 6 hours after boot (README).
module "cluster" {
  source = "../../../modules/k3s-cluster"

  release_bucket_name = aws_s3_bucket.release.id
  release_bucket_arn  = aws_s3_bucket.release.arn
  release_key         = local.release_key

  # What hp-api reads (docs/data-contract.md section 9; deploy/honeypot/values.yaml).
  table_names      = ["hp-sessions", "hp-events", "hp-attackers", "hp-unmatched"]
  repository_names = ["hp-api", "hp-grafana"]
}
