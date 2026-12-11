"""hp-sweeper: end the sessions that never got a closed event.

Runs on a schedule. A session with no new event for 30 minutes is marked
swept and goes through the same gate as a closed one (data contract section
4). It finds them in the sparse `open` index, never by scanning.

Logs hold session IDs, counts and error codes: never anything from a log.
"""

from __future__ import annotations

import logging
from collections import Counter
from datetime import UTC, datetime, timedelta

import sessions
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

IDLE = timedelta(minutes=30)
MAX_PER_RUN = 500  # the next run takes the rest
PAGE_SIZE = 100
MIN_TIME_LEFT_MS = 10_000

# Nothing changed since the index was read, which lags the table: no newer
# event, and no older one that changes what the gate says.
_UNCHANGED = (
    "open_shard = :open AND last_event_ts = :seen "
    "AND login_success = :login AND commands_count = :commands"
)


def handler(event, context, now: datetime | None = None):
    cutoff = ((now or datetime.now(UTC)) - IDLE).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    found, left = idle_sessions(cutoff)
    done: Counter = Counter()
    for number, item in enumerate(found):
        if context and context.get_remaining_time_in_millis() < MIN_TIME_LEFT_MS:
            left += len(found) - number
            break
        try:
            done[sweep(item)] += 1
        except Exception as error:  # noqa: BLE001 (one session mustn't stop the rest)
            code = sessions.error_code(error)
            log.error("Session %s failed: %s", item["session_id"], code)
            done["failed"] += 1
    log.info(
        "%d swept and analysed, %d swept only, %d skipped, %d failed, %d left",
        done["gated"],
        done["swept"],
        done["skipped"],
        done["failed"],
        left,
    )
    if done["failed"]:
        raise RuntimeError(f"{done['failed']} sessions failed")  # a Lambda error
    return {**done, "left": left}


def idle_sessions(cutoff: str) -> tuple[list[dict], int]:
    """Open sessions with no event since `cutoff`, oldest first: at most
    MAX_PER_RUN of them, and how many more there are."""
    kwargs = {
        "TableName": sessions.SESSIONS_TABLE,
        "IndexName": "open",
        "KeyConditionExpression": "open_shard = :open AND last_event_ts < :cutoff",
        "ExpressionAttributeValues": {":open": "open", ":cutoff": cutoff},
        "Limit": PAGE_SIZE,
    }
    found: list[dict] = []
    more = 0
    while True:
        page = sessions.db().meta.client.query(**kwargs)
        items = page.get("Items", [])
        room = MAX_PER_RUN - len(found)
        found += items[:room]
        more += len(items[room:])
        if "LastEvaluatedKey" not in page:
            return found, more
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def sweep(item: dict) -> str:
    """End one session from its index entry: "gated", "swept" or "skipped".

    A session that passes the gate stays in the index until its workflow has
    started, so a failed start is retried by the next run.
    """
    session_id = item["session_id"]
    gated = sessions.passes_gate(item)
    changed = _update(
        session_id,
        "SET #status = :swept, gated = :gated"
        + ("" if gated else " REMOVE open_shard"),
        _UNCHANGED,
        {
            ":swept": "swept",
            ":gated": gated,
            ":open": "open",
            ":seen": item["last_event_ts"],
            ":login": item["login_success"],
            ":commands": item["commands_count"],
        },
    )
    if not changed:
        return "skipped"  # the parser got there first
    if not gated:
        return "swept"
    sessions.start_workflow(session_id, item)
    _update(session_id, "REMOVE open_shard", "#status = :swept", {":swept": "swept"})
    return "gated"


def _update(session_id: str, expression: str, condition: str, values: dict) -> bool:
    """One conditional UpdateItem; False if the condition refused it."""
    try:
        sessions.db().meta.client.update_item(
            TableName=sessions.SESSIONS_TABLE,
            Key={"session_id": session_id},
            UpdateExpression=expression,
            ConditionExpression=condition,
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues=values,
        )
    except ClientError as error:
        if sessions.error_code(error) != "ConditionalCheckFailedException":
            raise
        return False
    return True
