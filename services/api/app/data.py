"""DynamoDB reads for the API (data contract sections 5 and 9).

Only GetItem and Query on table keys and indexes, never Scan: every read
costs in proportion to what it returns, not to the size of the table.
Every loop over pages has a cap, so one request can't read without end.
"""

from __future__ import annotations

import os
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Attr, Key

SESSIONS_TABLE = os.environ.get("SESSIONS_TABLE", "hp-sessions")
EVENTS_TABLE = os.environ.get("EVENTS_TABLE", "hp-events")
ATTACKERS_TABLE = os.environ.get("ATTACKERS_TABLE", "hp-attackers")
UNMATCHED_TABLE = os.environ.get("UNMATCHED_TABLE", "hp-unmatched")

MAX_EVENTS = 2000  # events returned for one session
MAX_FILTERED_READ = 20_000  # sessions read for one filtered /sessions request
FILTER_PAGE = 1000  # sessions read per DynamoDB page while filtering
MAX_STATS_SESSIONS = 100_000  # sessions read for one /stats window
MAX_BLOCKLIST = 10_000  # active blocklist entries returned
TOP_ATTACKER_PAGES = 10  # pages of the by-score index read for top attackers

_dynamodb = None


def _table(name: str):
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb.Table(name)


def plain(value):
    """DynamoDB's types as plain JSON ones: Decimal to int or float, sets to lists."""
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [plain(v) for v in value]
    if isinstance(value, set | frozenset):
        return sorted(plain(v) for v in value)
    return value


# --- sessions ---------------------------------------------------------------


def sessions_page(
    day: str, sensor: str | None, gated: bool | None, limit: int, start_key: dict | None
) -> tuple[list[dict], dict | None]:
    """Up to `limit` of a day's sessions, newest first (the by-day index), and
    the key to carry on from (None at the end of the day).

    Without a filter that is one DynamoDB page. DynamoDB applies a filter
    after it reads each page, so on its own a filtered page often holds none
    of what was asked for (well under 1 session in 100 passes the gate). So a
    filtered request reads on until `limit` sessions match, the day ends, or
    MAX_FILTERED_READ sessions have been read; the key carries on either way.
    """
    kwargs = {
        "IndexName": "by-day",
        "KeyConditionExpression": Key("day").eq(day),
        "ScanIndexForward": False,
    }
    condition = None
    if sensor is not None:
        condition = Attr("sensor").eq(sensor)
    if gated is not None:
        gate = Attr("gated").eq(gated)
        condition = gate if condition is None else condition & gate
    table = _table(SESSIONS_TABLE)

    if condition is None:
        kwargs["Limit"] = limit
        if start_key:
            kwargs["ExclusiveStartKey"] = start_key
        response = table.query(**kwargs)
        return response.get("Items", []), response.get("LastEvaluatedKey")

    kwargs["FilterExpression"] = condition
    items: list[dict] = []
    read = 0
    key = start_key
    while True:
        if key:
            kwargs["ExclusiveStartKey"] = key
        kwargs["Limit"] = min(FILTER_PAGE, MAX_FILTERED_READ - read)
        response = table.query(**kwargs)
        items += response.get("Items", [])
        read += response.get("ScannedCount", kwargs["Limit"])
        key = response.get("LastEvaluatedKey")
        if key is None or len(items) >= limit or read >= MAX_FILTERED_READ:
            break
    if len(items) > limit:
        # The last page held more than was asked for: carry on right after
        # the last one returned, so the rest come on the next request.
        items = items[:limit]
        key = {name: items[-1][name] for name in ("day", "start_ts", "session_id")}
    return items, key


def session(session_id: str) -> dict | None:
    return _table(SESSIONS_TABLE).get_item(Key={"session_id": session_id}).get("Item")


def events(session_id: str) -> tuple[list[dict], bool]:
    """A session's events in time order, and whether MAX_EVENTS cut them short."""
    table = _table(EVENTS_TABLE)
    kwargs = {"KeyConditionExpression": Key("session_id").eq(session_id)}
    items: list[dict] = []
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        if len(items) >= MAX_EVENTS:
            return items[:MAX_EVENTS], True
        if "LastEvaluatedKey" not in response:
            return items, False
        kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]


# Only what /stats adds up. Names go through placeholders, so a reserved word
# can never break the expression.
_STATS_NAMES = {
    "#sensor": "sensor",
    "#day": "day",
    "#ip": "src_ip",
    "#gated": "gated",
    "#login": "login_success",
    "#commands": "commands_count",
    "#downloads": "downloads_count",
    "#geo": "geo",
    "#country": "country",
    "#analysis": "analysis",
    "#techniques": "techniques",
    "#last": "last_event_ts",
}
_STATS_PROJECTION = (
    "#sensor, #day, #ip, #gated, #login, #commands, #downloads, #geo.#country, "
    "#analysis.#techniques, #last"
)


def day_sessions(day: str, budget: int) -> tuple[list[dict], bool]:
    """Every session of one day (the fields /stats needs), up to `budget` of them."""
    table = _table(SESSIONS_TABLE)
    kwargs = {
        "IndexName": "by-day",
        "KeyConditionExpression": Key("day").eq(day),
        "ProjectionExpression": _STATS_PROJECTION,
        "ExpressionAttributeNames": _STATS_NAMES,
    }
    items: list[dict] = []
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        if len(items) >= budget:
            return items[:budget], True
        if "LastEvaluatedKey" not in response:
            return items, False
        kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]


# --- attackers and the blocklist --------------------------------------------


def top_attackers(since_day: str, count: int) -> list[dict]:
    """The highest attacker scores among IPs seen since `since_day` (by-score index)."""
    table = _table(ATTACKERS_TABLE)
    kwargs = {
        "IndexName": "by-score",
        "KeyConditionExpression": Key("kind").eq("attacker"),
        "FilterExpression": Attr("last_seen").gte(since_day),
        "ScanIndexForward": False,
        "Limit": 100,
    }
    found: list[dict] = []
    for _ in range(TOP_ATTACKER_PAGES):
        response = table.query(**kwargs)
        found.extend(response.get("Items", []))
        if len(found) >= count or "LastEvaluatedKey" not in response:
            break
        kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]
    return found[:count]


def active_blocks(now_iso: str) -> list[dict]:
    """Blocklist entries that haven't expired (the sparse `blocked` index)."""
    table = _table(ATTACKERS_TABLE)
    kwargs = {
        "IndexName": "blocked",
        "KeyConditionExpression": Key("block_status").eq("active")
        & Key("block_expires_at").gt(now_iso),
    }
    items: list[dict] = []
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        if len(items) >= MAX_BLOCKLIST or "LastEvaluatedKey" not in response:
            return items[:MAX_BLOCKLIST]
        kwargs["ExclusiveStartKey"] = response["LastEvaluatedKey"]


# --- unmatched commands ------------------------------------------------------


def coverage() -> dict | None:
    return (
        _table(UNMATCHED_TABLE)
        .get_item(Key={"pattern_hash": "_coverage", "item": "summary"})
        .get("Item")
    )


def top_patterns(limit: int) -> list[dict]:
    """The most-seen unmatched patterns (the by-count index, highest first)."""
    response = _table(UNMATCHED_TABLE).query(
        IndexName="by-count",
        KeyConditionExpression=Key("kind").eq("pattern"),
        ScanIndexForward=False,
        Limit=limit,
    )
    return response.get("Items", [])
