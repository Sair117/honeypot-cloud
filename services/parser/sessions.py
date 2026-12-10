"""The session summary, the gate and the workflow start (sections 4 and 5).

Shared by the parser and the sweeper.

The summary is recomputed from every stored event of the session each time,
never counted up, so an upload that arrives twice or out of order gives the
same result. Only the parser's fields are written: `analysis` belongs to the
workflow.

Uses the DynamoDB resource's client, which threads may share.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError

EVENTS_TABLE = os.environ.get("EVENTS_TABLE", "hp-events")
SESSIONS_TABLE = os.environ.get("SESSIONS_TABLE", "hp-sessions")
STATE_MACHINE_ARN = os.environ.get("STATE_MACHINE_ARN", "")

MAX_EVENTS = 20_000  # events read per session; past it, counts mean "at least"
MAX_ATTEMPTS = 5  # tries when another run wrote a fuller summary first
SCHEMA_VERSION = 1

_dynamodb = None
_stepfunctions = None


def db():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb


def stepfunctions():
    global _stepfunctions
    if _stepfunctions is None:
        _stepfunctions = boto3.client("stepfunctions")
    return _stepfunctions


def refresh(session_id: str, lookup) -> bool:
    """Rewrite one session from its events; start the workflow if it's due.

    `lookup` is hp_geo.lookup. Returns whether the session passed the gate.
    """
    for _ in range(MAX_ATTEMPTS):
        events = load_events(session_id)
        if not events:
            return False
        summary = summarize(events)
        geo = lookup(summary["src_ip"])
        if not try_save(session_id, summary, geo):
            if summary["status"] != "open":
                continue  # another run saw more events: read them and try again
            # Refused: either that, or the sweeper ended this session. A late
            # file doesn't reopen it, so write it as swept, which only works
            # if it was.
            summary = {**summary, "status": "swept", "gated": passes_gate(summary)}
            if not try_save(session_id, summary, geo):
                continue
        if summary["gated"]:
            start_workflow(session_id, summary)
        return summary["gated"]
    raise RuntimeError("the session kept changing while it was being written")


def load_events(session_id: str) -> list[dict]:
    """The session's events, oldest first."""
    kwargs = {
        "TableName": EVENTS_TABLE,
        "KeyConditionExpression": "session_id = :s",
        "ExpressionAttributeValues": {":s": session_id},
        "ProjectionExpression": "event_key, eventid, src_ip, #ts, verified, "
        "#data.#version, #data.hassh, #data.duration_ms",
        "ExpressionAttributeNames": {
            "#ts": "ts",
            "#data": "data",
            "#version": "version",
        },
        "ConsistentRead": True,  # includes everything just written
    }
    client = db().meta.client
    events: dict[str, dict] = {}
    while len(events) < MAX_EVENTS:
        page = client.query(**kwargs)
        events.update({e["event_key"]: e for e in page.get("Items", [])})
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    else:
        # Cut short: add the newest ones, so `closed` isn't missed.
        kwargs.pop("ExclusiveStartKey", None)
        page = client.query(**kwargs, ScanIndexForward=False, Limit=100)
        events.update({e["event_key"]: e for e in page.get("Items", [])})
    return [events[key] for key in sorted(events)]


def summarize(events: list[dict]) -> dict:
    """The parser's fields of an hp-sessions item, from events oldest first."""
    counts = Counter(e["eventid"] for e in events)
    summary = {
        "src_ip": events[0]["src_ip"],
        "start_ts": events[0]["ts"],
        "day": events[0]["ts"][:10],
        "last_event_ts": events[-1]["ts"],
        "status": "open",
        "login_attempts": counts["cowrie.login.failed"]
        + counts["cowrie.login.success"],
        "login_success": counts["cowrie.login.success"] > 0,
        # command.failed repeats a command that command.input already holds.
        "commands_count": counts["cowrie.command.input"],
        "downloads_count": counts["cowrie.session.file_download"],
        "uploads_count": counts["cowrie.session.file_upload"],
        "verified": all(e.get("verified") is True for e in events),
        "events_count": len(events),
    }
    for event in events:
        data = event.get("data") or {}
        if event["eventid"] == "cowrie.client.version" and data.get("version"):
            summary["client_version"] = data["version"]
        elif event["eventid"] == "cowrie.client.kex" and data.get("hassh"):
            summary["hassh"] = data["hassh"]
        elif event["eventid"] == "cowrie.session.closed":
            summary["status"] = "closed"
            summary["end_ts"] = event["ts"]
            duration = data.get("duration_ms")
            if isinstance(duration, int | Decimal) and duration >= 0:
                summary["duration_s"] = Decimal(duration) / 1000
    summary["gated"] = summary["status"] != "open" and passes_gate(summary)
    return summary


def passes_gate(session: dict) -> bool:
    """A successful login or at least one command, once the session is over."""
    return bool(session["login_success"] or session["commands_count"] >= 1)


def try_save(session_id: str, summary: dict, geo: dict) -> bool:
    """save(), or False if its condition refused the write."""
    try:
        save(session_id, summary, geo)
    except ClientError as error:
        if error_code(error) != "ConditionalCheckFailedException":
            raise
        return False
    return True


def save(session_id: str, summary: dict, geo: dict) -> None:
    """Write the summary, unless a run that saw more events got there first.

    An open summary never replaces a swept session, and a swept one is only
    written over a swept session. A closed one replaces either.
    """
    fields = {**summary, "sensor": session_id.split("-")[0]}
    fields["schema_version"] = SCHEMA_VERSION
    if fields["status"] == "open":
        fields["open_shard"] = "open"  # the sparse index of open sessions
    names, values, sets, removes = {}, {}, [], []
    for number, (name, value) in enumerate(fields.items()):
        names[f"#f{number}"] = name
        values[f":f{number}"] = value
        sets.append(f"#f{number} = :f{number}")
    # An empty lookup (no database yet, or a reserved IP) must not erase a
    # location an earlier run found.
    names["#geo"] = "geo"
    values[":geo"] = {
        k: Decimal(f"{v:.6f}") if isinstance(v, float) else v for k, v in geo.items()
    }
    found = any(v is not None for v in geo.values())
    sets.append("#geo = :geo" if found else "#geo = if_not_exists(#geo, :geo)")
    for name in ("open_shard", "end_ts", "duration_s"):
        if name not in fields:
            names[f"#r_{name}"] = name
            removes.append(f"#r_{name}")
    names["#count"] = "events_count"
    values[":count"] = summary["events_count"]
    condition = "(attribute_not_exists(#count) OR #count <= :count)"
    if fields["status"] != "closed":
        names["#status"] = "status"
        values[":swept"] = "swept"
        condition += (
            " AND #status = :swept"
            if fields["status"] == "swept"
            else " AND (attribute_not_exists(#status) OR #status <> :swept)"
        )
    expression = "SET " + ", ".join(sets)
    if removes:
        expression += " REMOVE " + ", ".join(removes)
    db().meta.client.update_item(
        TableName=SESSIONS_TABLE,
        Key={"session_id": session_id},
        UpdateExpression=expression,
        ConditionExpression=condition,
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=values,
    )


def start_workflow(session_id: str, summary: dict) -> None:
    """One execution per session, named after it (section 4)."""
    try:
        stepfunctions().start_execution(
            stateMachineArn=STATE_MACHINE_ARN,
            name=session_id,
            input=json.dumps(
                {
                    "session_id": session_id,
                    "sensor": session_id.split("-")[0],
                    "src_ip": summary["src_ip"],
                    # A swept session never closed: its last event stands in.
                    "closed_at": summary.get("end_ts", summary["last_event_ts"]),
                    "schema_version": SCHEMA_VERSION,
                }
            ),
        )
    except ClientError as error:
        if error_code(error) != "ExecutionAlreadyExists":
            raise


def error_code(error: Exception) -> str:
    response = getattr(error, "response", None) or {}
    return response.get("Error", {}).get("Code") or type(error).__name__
