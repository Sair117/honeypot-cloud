"""hp-decide: the workflow's last step (plan.md, steps 9-10).

Input: hp-scorer's output (session_id, src_ip, sensor, verified,
attacker_score, attacker_breakdown, technique_ids, abuse_confidence, ...).

It does three things, each safe to repeat:

1. **Save** the enriched record for Athena (data contract section 6):
   the session's hp-sessions item, including `analysis`, plus
   `attacker_score`, to s3://<raw bucket>/enriched/<day>/<session_id>.json.
2. **Block** the IP (section 8) when the attacker score is >= 70, the session
   is verified, and the IP isn't on the team allowlist: block_status
   "active" for 7 days. A repeat offender's expiry moves forward.
3. **Alert** (section 7) when the score is >= 70 and the IP isn't on the
   allowlist: invoke hp-alerter asynchronously with structured data. It
   deduplicates and formats; until it exists, this step logs and moves on.

Returns {"enriched_key", "blocked", "alerted"} for the execution history.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

SESSIONS_TABLE = os.environ.get("SESSIONS_TABLE", "hp-sessions")
ATTACKERS_TABLE = os.environ.get("ATTACKERS_TABLE", "hp-attackers")
ENRICHED_BUCKET = os.environ.get("ENRICHED_BUCKET", "")
ENRICHED_PREFIX = os.environ.get("ENRICHED_PREFIX", "enriched/")
ALLOWLIST_PARAM = os.environ.get("ALLOWLIST_PARAM", "/hp/allowlist/team-ips")
ALERTER_FUNCTION = os.environ.get("ALERTER_FUNCTION", "hp-alerter")

THRESHOLD = 70  # attacker score for the blocklist and alerts (plan.md)
BLOCK_DAYS = 7
SCHEMA_VERSION = 1
MAX_SAMPLES = 5  # sample commands in an alert
SAMPLE_LIMIT = 200  # characters per sample command
MAX_REASON_TECHNIQUES = 10
_SESSION_ID = re.compile(r"^(?:use1|euw1|aps1)-[0-9a-f]{1,32}$")

_dynamodb = None


class SessionNotFound(Exception):
    """The session item is missing; Step Functions retries."""


def handler(event, context, now: datetime | None = None):
    now = now or datetime.now(UTC)
    session_id = str(event.get("session_id", ""))
    if not _SESSION_ID.match(session_id):
        raise ValueError("Invalid session_id")
    ip = _valid_ip(event.get("src_ip"))
    if ip is None:
        raise ValueError("Invalid src_ip")
    score = _int(event.get("attacker_score"))

    session = (
        _db()
        .Table(SESSIONS_TABLE)
        .get_item(Key={"session_id": session_id}, ConsistentRead=True)
        .get("Item")
    )
    if not session:
        raise SessionNotFound(session_id)

    enriched_key = save_enriched(session, score)

    result = {"enriched_key": enriched_key, "blocked": False, "alerted": False}
    if score < THRESHOLD:
        return result
    if _allowlisted(ip):
        log.info(
            "Session %s: attacker score %d, but the IP is on the team allowlist",
            session_id,
            score,
        )
        result["allowlisted"] = True
        return result

    if event.get("verified") is True:
        block(ip, score, event, now)
        result["blocked"] = True
    else:
        log.info("Session %s: not verified, so not blocklisted", session_id)
    result["alerted"] = alert(ip, score, event, session)
    return result


def save_enriched(session: dict, attacker_score: int) -> str:
    """Write the enriched record; the same key each time, so a retry overwrites it."""
    record = dict(session)
    record["attacker_score"] = attacker_score
    day = session.get("day") if isinstance(session.get("day"), str) else "unknown-day"
    key = f"{ENRICHED_PREFIX}{day}/{session['session_id']}.json"
    body = json.dumps(
        record, default=_json_default, ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    boto3.client("s3").put_object(
        Bucket=ENRICHED_BUCKET, Key=key, Body=body, ContentType="application/json"
    )
    return key


def block(ip: str, score: int, event: dict, now: datetime) -> None:
    """Start a 7-day block, or move an active one's expiry forward."""
    table = _db().Table(ATTACKERS_TABLE)
    now_iso = _iso(now)
    values = {
        ":active": "active",
        ":reason": block_reason(score, event),
        ":now": now_iso,
        ":expires": _iso(now + timedelta(days=BLOCK_DAYS)),
    }
    try:
        # A new block (none yet, or the last one expired): set when it began.
        table.update_item(
            Key={"ip": ip},
            UpdateExpression=(
                "SET block_status = :active, block_reason = :reason,"
                " block_added_at = :now, block_expires_at = :expires"
            ),
            ConditionExpression="attribute_not_exists(block_expires_at) OR block_expires_at < :now",
            ExpressionAttributeValues=values,
        )
    except ClientError as error:
        if (
            error.response.get("Error", {}).get("Code")
            != "ConditionalCheckFailedException"
        ):
            raise
        # Already blocked: keep block_added_at, push the expiry forward.
        values.pop(":now")
        table.update_item(
            Key={"ip": ip},
            UpdateExpression="SET block_status = :active, block_reason = :reason, block_expires_at = :expires",
            ExpressionAttributeValues=values,
        )


def block_reason(score: int, event: dict) -> str:
    """For example "attacker_score 85 >= 70: T1105, T1098.004; AbuseIPDB 100"."""
    techniques = [t for t in event.get("technique_ids") or [] if isinstance(t, str)][
        :MAX_REASON_TECHNIQUES
    ]
    reputation = event.get("abuse_confidence")
    if event.get("reputation_status") == "ok" and reputation is not None:
        abuse = f"AbuseIPDB {_int(reputation)}"
    else:
        abuse = "AbuseIPDB unknown"
    parts = [f"attacker_score {score} >= {THRESHOLD}"]
    tail = ", ".join(t[:16] for t in techniques)
    return f"{parts[0]}: {tail}; {abuse}" if tail else f"{parts[0]}; {abuse}"


def alert(ip: str, score: int, event: dict, session: dict) -> bool:
    """Ask hp-alerter (asynchronously) to email the team. False if it isn't there yet."""
    analysis = (
        session.get("analysis") if isinstance(session.get("analysis"), dict) else {}
    )
    samples = []
    for technique in analysis.get("techniques") or []:
        evidence = technique.get("evidence") if isinstance(technique, dict) else None
        if (
            isinstance(evidence, str)
            and evidence
            and evidence[:SAMPLE_LIMIT] not in samples
        ):
            samples.append(evidence[:SAMPLE_LIMIT])
        if len(samples) == MAX_SAMPLES:
            break
    geo = session.get("geo") if isinstance(session.get("geo"), dict) else {}
    payload = {
        "type": "high_risk_attacker",
        "ip": ip,
        "attacker_score": score,
        "score_breakdown": event.get("attacker_breakdown") or {},
        "session_id": event["session_id"],
        "sensor": session.get("sensor"),
        "country": geo.get("country"),
        "techniques": [
            t for t in event.get("technique_ids") or [] if isinstance(t, str)
        ],
        "sample_commands": samples,
        "schema_version": SCHEMA_VERSION,
    }
    try:
        _lambda().invoke(
            FunctionName=ALERTER_FUNCTION,
            InvocationType="Event",
            Payload=json.dumps(payload, default=_json_default).encode("utf-8"),
        )
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            log.warning("%s doesn't exist yet; alert not sent", ALERTER_FUNCTION)
            return False
        raise
    return True


def _allowlisted(ip: str) -> bool:
    """True if the IP is in the team allowlist (comma-separated IPs or CIDRs)."""
    try:
        value = boto3.client("ssm").get_parameter(
            Name=ALLOWLIST_PARAM, WithDecryption=True
        )["Parameter"]["Value"]
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "ParameterNotFound":
            return False  # no allowlist stored: nobody is exempt
        raise
    address = ipaddress.ip_address(ip)
    for entry in value.replace("\n", ",").split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            if address in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            log.warning(
                "Ignoring an invalid allowlist entry"
            )  # never log the entry itself
    return False


def _json_default(value):
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    raise TypeError(f"Can't serialize {type(value).__name__}")


def _valid_ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError:
        return None


def _int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _lambda():
    return boto3.client("lambda")


def _db():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb
