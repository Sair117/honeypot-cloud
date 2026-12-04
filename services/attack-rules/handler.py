"""hp-attack-rules: the workflow's ATT&CK tagging step (plan.md, step 7).

Input (from Step Functions; data contract section 4):
    {"session_id": "euw1-3f9a1c2b7d4e", "src_ip": "203.0.113.45", "sensor": "euw1", ...}

It reads the session's events from hp-events itself, so it also sees events
that arrived late, tags them with rules.py, and records commands no rule
matched in hp-unmatched. It returns:

    {"techniques": [{"id", "name", "tactic", "evidence"}, ...],
     "technique_points": 0-25,
     "commands_total": n, "commands_matched": n, "unmatched_count": n}

The workflow's save step writes the techniques into the session's
`analysis`; this function writes only hp-unmatched.

Every write here is safe to repeat (Step Functions retries a failed step):
a session or an IP is counted for a pattern only if a marker item for it
didn't exist yet, in the same transaction as the count.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from datetime import UTC, datetime

import boto3
import rules
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

EVENTS_TABLE = os.environ.get("EVENTS_TABLE", "hp-events")
UNMATCHED_TABLE = os.environ.get("UNMATCHED_TABLE", "hp-unmatched")

# Limits, so one hostile session can't cost much.
MAX_EVENTS = 5000  # events read per session
MAX_PATTERNS = 50  # unmatched patterns recorded per session

SCHEMA_VERSION = 1
COVERAGE = "_coverage"
_SESSION_ID = re.compile(r"^(?:use1|euw1|aps1)-[0-9a-f]{1,32}$")

_dynamodb = None


def handler(event, context):
    session_id = str(event.get("session_id", ""))
    if not _SESSION_ID.match(session_id):
        raise ValueError("Invalid session_id")
    src_ip = _valid_ip(event.get("src_ip"))

    events = load_events(session_id)
    result = rules.analyse(events)
    record_unmatched(session_id, src_ip, result)

    log.info(
        "Session %s: %d techniques, %d/%d commands matched",
        session_id,
        len(result["techniques"]),
        result["commands_matched"],
        result["commands_total"],
    )
    return {
        "techniques": result["techniques"],
        "technique_points": result["technique_points"],
        "commands_total": result["commands_total"],
        "commands_matched": result["commands_matched"],
        "unmatched_count": len(result["unmatched"]),
    }


def load_events(session_id: str) -> list[dict]:
    table = _db().Table(EVENTS_TABLE)
    events: list[dict] = []
    kwargs = {"KeyConditionExpression": Key("session_id").eq(session_id)}
    while True:
        page = table.query(**kwargs)
        events.extend(page.get("Items", []))
        if len(events) >= MAX_EVENTS:
            log.warning(
                "Session %s has more than %d events; analysing the first %d",
                session_id,
                MAX_EVENTS,
                MAX_EVENTS,
            )
            return events[:MAX_EVENTS]
        if "LastEvaluatedKey" not in page:
            return events
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def record_unmatched(session_id: str, src_ip: str | None, result: dict) -> None:
    if result["commands_total"] == 0:
        return
    client = _db().meta.client
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    # Coverage totals: matched commands / all commands, over all sessions.
    _counted_once(
        client,
        marker=(COVERAGE, f"session#{session_id}"),
        update={
            "Key": {"pattern_hash": COVERAGE, "item": "summary"},
            "UpdateExpression": "ADD matched_commands :m, total_commands :t SET schema_version = :v, updated_at = :now",
            "ExpressionAttributeValues": {
                ":m": result["commands_matched"],
                ":t": result["commands_total"],
                ":v": SCHEMA_VERSION,
                ":now": now,
            },
        },
    )

    patterns = list(dict.fromkeys(rules.normalize(c) for c in result["unmatched"]))
    patterns = [p for p in patterns if p][:MAX_PATTERNS]
    for pattern in patterns:
        key = rules.pattern_hash(pattern)
        # count: how many sessions sent this pattern.
        _counted_once(
            client,
            marker=(key, f"session#{session_id}"),
            update={
                "Key": {"pattern_hash": key, "item": "summary"},
                "UpdateExpression": (
                    "ADD #count :one SET pattern = :p, kind = :kind, last_seen = :now,"
                    " first_seen = if_not_exists(first_seen, :now), schema_version = :v"
                ),
                "ExpressionAttributeNames": {"#count": "count"},  # a reserved word
                "ExpressionAttributeValues": {
                    ":one": 1,
                    ":p": pattern,
                    ":kind": "pattern",
                    ":now": now,
                    ":v": SCHEMA_VERSION,
                },
            },
        )
        # ip_count: how many distinct IPs sent it.
        if src_ip:
            _counted_once(
                client,
                marker=(key, f"ip#{src_ip}"),
                update={
                    "Key": {"pattern_hash": key, "item": "summary"},
                    "UpdateExpression": "ADD ip_count :one",
                    "ExpressionAttributeValues": {":one": 1},
                },
            )


def _counted_once(client, marker: tuple[str, str], update: dict) -> bool:
    """Write the marker and apply the update together, unless the marker exists.

    Returns False when the marker was already there (a retry, or an IP seen
    before), in which case nothing changes.
    """
    try:
        client.transact_write_items(
            TransactItems=[
                {
                    "Put": {
                        "TableName": UNMATCHED_TABLE,
                        "Item": {
                            "pattern_hash": marker[0],
                            "item": marker[1],
                            "schema_version": SCHEMA_VERSION,
                        },
                        "ConditionExpression": "attribute_not_exists(pattern_hash)",
                    }
                },
                {"Update": {"TableName": UNMATCHED_TABLE, **update}},
            ]
        )
    except ClientError as error:
        if _already_counted(error):
            return False
        raise
    return True


def _already_counted(error: ClientError) -> bool:
    if error.response.get("Error", {}).get("Code") != "TransactionCanceledException":
        return False
    reasons = error.response.get("CancellationReasons") or []
    return bool(reasons) and reasons[0].get("Code") == "ConditionalCheckFailed"


def _valid_ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _db():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb
