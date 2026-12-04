"""hp-scorer: the workflow's score-and-save step (plan.md, steps 8-9).

Input, from Step Functions after the parallel enrichment:

    {"session_id": "euw1-3f9a1c2b7d4e", "src_ip": "203.0.113.45", "sensor": "euw1",
     "rules": {<hp-attack-rules output>},
     "reputation": {"abuse_confidence": 100, "status": "ok", "source": "blacklist",
                    "checked_at": "..."}}

It:
  1. reads the session's summary from hp-sessions (written by the parser);
  2. computes the session score (scoring.py);
  3. reads this IP's sessions from the last 7 days (the `by-ip` index) and
     computes the attacker score;
  4. writes the session's `analysis` and the IP's hp-attackers item.

Both writes set values computed from scratch, so running it twice gives the
same result. It returns what the decide step (blocklist and alert) needs.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from datetime import UTC, datetime

import boto3
import scoring
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

SESSIONS_TABLE = os.environ.get("SESSIONS_TABLE", "hp-sessions")
ATTACKERS_TABLE = os.environ.get("ATTACKERS_TABLE", "hp-attackers")

SCHEMA_VERSION = 1
MAX_HISTORY = 1000  # sessions read per IP: the newest ones
MAX_ATTEMPTS = 5  # tries to write hp-attackers when another run got there first
MAX_TECHNIQUES = 40
TEXT_LIMITS = {"id": 16, "name": 128, "tactic": 64, "evidence": 256}
_SESSION_ID = re.compile(r"^(?:use1|euw1|aps1)-[0-9a-f]{1,32}$")

_dynamodb = None


class SessionNotFound(Exception):
    """The parser hasn't written the session yet; Step Functions retries."""


class ConcurrentUpdate(Exception):
    """Other runs kept changing this IP's item; Step Functions retries."""


def handler(event, context, now: datetime | None = None):
    now = now or datetime.now(UTC)
    session_id = str(event.get("session_id", ""))
    if not _SESSION_ID.match(session_id):
        raise ValueError("Invalid session_id")
    src_ip = _valid_ip(event.get("src_ip"))
    if src_ip is None:
        raise ValueError("Invalid src_ip")

    rules = event.get("rules") if isinstance(event.get("rules"), dict) else {}
    techniques = _clean_techniques(rules.get("techniques"))
    reputation = _clean_reputation(event.get("reputation"))

    sessions = _db().Table(SESSIONS_TABLE)
    session = sessions.get_item(
        Key={"session_id": session_id}, ConsistentRead=True
    ).get("Item")
    if not session:
        raise SessionNotFound(session_id)

    session_score, session_breakdown = scoring.session_score(
        session, techniques, rules.get("technique_points", 0)
    )
    reputation_status = reputation["status"] if reputation else "unknown"
    analysed_at = _iso(now)

    try:
        sessions.update_item(
            Key={"session_id": session_id},
            UpdateExpression="SET analysis = :a",
            ConditionExpression="attribute_exists(session_id)",
            ExpressionAttributeValues={
                ":a": {
                    "analysed_at": analysed_at,
                    "session_score": session_score,
                    "score_breakdown": session_breakdown,
                    "techniques": techniques,
                    "reputation_status": reputation_status,
                }
            },
        )
    except ClientError as error:
        if (
            error.response.get("Error", {}).get("Code")
            == "ConditionalCheckFailedException"
        ):
            raise SessionNotFound(session_id) from None
        raise

    # After the session's analysis is saved, so other runs can see it.
    attacker_score, attacker_breakdown, summary = _score_attacker(
        session_id, session_score, session, src_ip, reputation, now, analysed_at
    )

    log.info(
        "Session %s scored %d; attacker score %d",
        session_id,
        session_score,
        attacker_score,
    )
    return {
        "session_id": session_id,
        "src_ip": src_ip,
        "sensor": session.get("sensor"),
        "verified": session.get("verified") is True,
        "session_score": session_score,
        "session_breakdown": session_breakdown,
        "attacker_score": attacker_score,
        "attacker_breakdown": attacker_breakdown,
        "worst_session_id": summary["worst_session_id"],
        "sensors_seen": summary["sensors_seen"],
        "technique_ids": [t["id"] for t in techniques],
        "abuse_confidence": reputation.get("abuse_confidence") if reputation else None,
        "reputation_status": reputation_status,
    }


def _history(src_ip: str, now: datetime) -> list[dict]:
    """This IP's sessions that started in the last 7 days (the by-ip index)."""
    table = _db().Table(SESSIONS_TABLE)
    since = _iso(now - scoring.WINDOW)
    items: list[dict] = []
    kwargs = {
        "IndexName": "by-ip",
        "KeyConditionExpression": Key("src_ip").eq(src_ip) & Key("start_ts").gte(since),
        # Newest first, so the cap drops the oldest sessions. Past the cap,
        # sessions_count means "at least".
        "ScanIndexForward": False,
    }
    while len(items) < MAX_HISTORY:
        page = table.query(**kwargs)
        items.extend(page.get("Items", []))
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    return items[:MAX_HISTORY]


def _score_attacker(
    session_id, session_score, session, ip, reputation, now, analysed_at
):
    """Compute and write the attacker score under an optimistic lock.

    Read the IP's item (ConsistentRead) and its 7-day history, merge the two
    (scoring.fold_stored), and write only if the item's `version` is still the
    one read. If another run wrote in between, start again with its data.
    """
    table = _db().Table(ATTACKERS_TABLE)
    for _ in range(MAX_ATTEMPTS):
        stored = _read_attacker(table, ip)
        summary = scoring.summarize_history(
            session_id, session_score, session, _history(ip, now), now
        )
        summary = scoring.fold_stored(summary, stored, now)
        score, breakdown = scoring.attacker_score(
            summary["worst_session"], reputation, set(summary["sensors_seen"])
        )
        version = stored.get("version") if stored else None
        try:
            _save_attacker(
                ip, score, breakdown, summary, session, reputation, analysed_at, version
            )
            return score, breakdown, summary
        except ClientError as error:
            if (
                error.response.get("Error", {}).get("Code")
                != "ConditionalCheckFailedException"
            ):
                raise
            log.info(
                "The attacker item changed while scoring %s; trying again", session_id
            )
    raise ConcurrentUpdate(session_id)


def _read_attacker(table, ip: str) -> dict | None:
    return table.get_item(Key={"ip": ip}, ConsistentRead=True).get("Item")


def _save_attacker(
    ip, score, breakdown, summary, session, reputation, analysed_at, version
) -> None:
    values = {
        ":kind": "attacker",
        ":score": score,
        ":breakdown": breakdown,
        ":worst": summary["worst_session_id"],
        ":sensors": summary["sensors_seen"],
        ":count": summary["sessions_count"],
        ":first": summary["first_seen"] or analysed_at,
        ":last": summary["last_seen"] or analysed_at,
        ":now": analysed_at,
        ":v": SCHEMA_VERSION,
    }
    parts = [
        "kind = :kind",
        "attacker_score = :score",
        "score_breakdown = :breakdown",
        "worst_session_id = :worst",
        "sensors_seen = :sensors",
        "sessions_count = :count",
        "first_seen = if_not_exists(first_seen, :first)",
        "last_seen = :last",
        "scored_at = :now",
        "schema_version = :v",
        "worst_session_score = :wscore",
        "version = :next",
    ]
    values[":wscore"] = summary["worst_session"]
    if summary.get("worst_session_start_ts"):
        parts.append("worst_session_start_ts = :wstart")
        values[":wstart"] = summary["worst_session_start_ts"]
    # Optimistic lock: only if nobody wrote since we read the item.
    if version is None:
        condition = "attribute_not_exists(version)"
        values[":next"] = 1
    else:
        condition = "version = :expected"
        values[":expected"] = version
        values[":next"] = scoring._int(version) + 1
    country = (
        (session.get("geo") or {}).get("country")
        if isinstance(session.get("geo"), dict)
        else None
    )
    if isinstance(country, str) and country:
        parts.append("country = :country")
        values[":country"] = country[:2]
    if reputation:
        parts.append("reputation = :rep")
        values[":rep"] = reputation
    _db().Table(ATTACKERS_TABLE).update_item(
        Key={"ip": ip},
        UpdateExpression="SET " + ", ".join(parts),
        ConditionExpression=condition,
        ExpressionAttributeValues=values,
    )


def _clean_techniques(value) -> list[dict]:
    """Keep only well-formed techniques, with every field a short string."""
    if not isinstance(value, list):
        return []
    cleaned = []
    for item in value[:MAX_TECHNIQUES]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            continue
        cleaned.append(
            {
                key: str(item.get(key) or "")[:limit]
                for key, limit in TEXT_LIMITS.items()
            }
        )
    return cleaned


def _clean_reputation(value) -> dict | None:
    if not isinstance(value, dict) or value.get("status") not in ("ok", "unknown"):
        return None
    reputation = {"status": value["status"]}
    if value["status"] == "ok":
        reputation["abuse_confidence"] = max(
            0, min(100, scoring._int(value.get("abuse_confidence")))
        )
    for key in ("source", "checked_at"):
        if isinstance(value.get(key), str):
            reputation[key] = value[key][:64]
    return reputation


def _valid_ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _db():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb
