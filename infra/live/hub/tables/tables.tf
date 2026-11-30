# The five DynamoDB tables from docs/data-contract.md, section 5.
#
# All on-demand (pay per request): we pay nothing while the system is idle,
# and a burst of attacks can't hit a provisioned-capacity limit.
#
# Nothing in the system uses Scan. Every read is a GetItem or a Query on the
# keys and indexes below, so if you need a new access pattern, add an index
# here (and to the data contract) instead of scanning.
#
# Index projections are kept as small as their readers allow:
#   ALL      the reader needs (nearly) the whole item;
#   INCLUDE  only the listed attributes are copied into the index;
#   (keys)   the table's and the index's keys are always included.

locals {
  tables = {
    # One item per Cowrie event. Written by the parser (M1), read by the
    # workflow (M2) and the API's /sessions/{id} (M3). The sort key is built
    # only from the event itself, so writing an event twice overwrites the
    # same item.
    events = {
      hash_key  = "session_id"
      range_key = "event_key"
      ttl       = "expires_at" # 30 days, set by the parser

      attributes = {
        session_id = "S"
        event_key  = "S"
      }
      indexes = {}
    }

    # One item per session. The parser writes the summary and geo; the
    # workflow adds `analysis` to gated sessions.
    sessions = {
      hash_key  = "session_id"
      range_key = null
      ttl       = null

      attributes = {
        session_id    = "S"
        day           = "S"
        start_ts      = "S"
        src_ip        = "S"
        open_shard    = "S"
        last_event_ts = "S"
      }
      indexes = {
        # /sessions and /stats (M3): a day's sessions, in start order.
        "by-day" = {
          hash_key  = "day"
          range_key = "start_ts"
          include   = null # ALL: /sessions returns the whole item
        }
        # Scorer (M2): the worst session score from this IP in the last 7 days.
        "by-ip" = {
          hash_key  = "src_ip"
          range_key = "start_ts"
          include   = ["sensor", "gated", "verified", "analysis"]
        }
        # Sweeper (M1): sessions still open, oldest activity first. Sparse:
        # only items with open_shard = "open" appear, so the parser removes
        # the attribute when a session closes. The included fields are
        # enough to run the gate and start the workflow.
        "open" = {
          hash_key  = "open_shard"
          range_key = "last_event_ts"
          include   = ["sensor", "src_ip", "login_success", "commands_count"]
        }
      }
    }

    # One item per source IP, for gated sessions only. Written by the scorer
    # and decide steps (M2); alerted_at by hp-alerter (M3).
    attackers = {
      hash_key  = "ip"
      range_key = null
      ttl       = null

      attributes = {
        ip               = "S"
        kind             = "S"
        attacker_score   = "N"
        block_status     = "S"
        block_expires_at = "S"
      }
      indexes = {
        # Top attackers (M3). kind is always "attacker".
        "by-score" = {
          hash_key  = "kind"
          range_key = "attacker_score"
          include   = null # ALL
        }
        # /blocklist (M3). Sparse: only IPs with block_status = "active".
        "blocked" = {
          hash_key  = "block_status"
          range_key = "block_expires_at"
          include   = ["attacker_score", "block_reason", "block_added_at", "country"]
        }
      }
    }

    # AbuseIPDB cache, used only by the reputation Lambda (M2).
    reputation = {
      hash_key  = "ip"
      range_key = null
      ttl       = "expires_at" # 7 days

      attributes = {
        ip = "S"
      }
      indexes = {}
    }

    # Commands no ATT&CK rule matched (M2), read by /unmatched (M3).
    # item = "summary" for the counts, or "ip#<ip>" markers for counting
    # distinct IPs. pattern_hash = "_coverage" holds the coverage totals.
    unmatched = {
      hash_key  = "pattern_hash"
      range_key = "item"
      ttl       = null

      attributes = {
        pattern_hash = "S"
        item         = "S"
        kind         = "S"
        count        = "N"
      }
      indexes = {
        # Top unmatched patterns. Sparse: only summary items carry kind =
        # "pattern". Note: `count` is a DynamoDB reserved word, so code must
        # use ExpressionAttributeNames (#count) when it names it.
        "by-count" = {
          hash_key  = "kind"
          range_key = "count"
          include   = ["pattern", "ip_count", "first_seen", "last_seen"]
        }
      }
    }
  }
}

resource "aws_dynamodb_table" "this" {
  #checkov:skip=CKV_AWS_119:Default AWS-owned encryption; customer-managed KMS keys are on the never-use list (plan.md, cost guardrails)
  #checkov:skip=CKV_AWS_28:Derived data: it can be rebuilt by replaying the versioned raw logs in S3, so point-in-time recovery isn't worth paying for
  #checkov:skip=CKV2_AWS_16:On-demand capacity scales by itself; auto scaling applies only to provisioned tables
  for_each = local.tables

  name         = "hp-${each.key}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = each.value.hash_key
  range_key    = each.value.range_key

  # Teardown (Day 10) must leave nothing billable, and everything here can be
  # rebuilt from the raw logs, so no deletion protection or prevent_destroy.
  deletion_protection_enabled = false

  dynamic "attribute" {
    for_each = each.value.attributes
    content {
      name = attribute.key
      type = attribute.value
    }
  }

  dynamic "ttl" {
    for_each = each.value.ttl == null ? [] : [each.value.ttl]
    content {
      attribute_name = ttl.value
      enabled        = true
    }
  }

  dynamic "global_secondary_index" {
    for_each = each.value.indexes
    content {
      name               = global_secondary_index.key
      projection_type    = global_secondary_index.value.include == null ? "ALL" : "INCLUDE"
      non_key_attributes = global_secondary_index.value.include

      # key_schema replaces the index's hash_key/range_key, which AWS
      # provider 6.x deprecates. Every index here has both keys.
      key_schema {
        attribute_name = global_secondary_index.value.hash_key
        key_type       = "HASH"
      }
      key_schema {
        attribute_name = global_secondary_index.value.range_key
        key_type       = "RANGE"
      }
    }
  }

  # No server_side_encryption block: tables are then encrypted with the
  # default AWS-owned key, at no cost (see the Checkov skip above).
}
