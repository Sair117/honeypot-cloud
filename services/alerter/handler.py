"""hp-alerter: emails the team about a high-risk attacker (data contract, section 7).

hp-decide invokes it asynchronously when an attacker's score reaches 70, with
structured data, never text. For each request it:

1. **Checks** it: the type, `schema_version`, a valid IP and a 0-100 score.
   A bad request raises, so it shows in the `hp-alerter-errors` alarm.
2. **Deduplicates:** one email per IP per 24 hours. One conditional update
   sets `hp-attackers.alerted_at` only if the attacker exists and was last
   alerted over 24 hours ago (or never). If the condition fails, another
   request already alerted, and this one stops.
3. **Builds** the email: a fixed subject that never holds attacker text, and
   a plain-text body in which every attacker-controlled string is cleaned,
   truncated and defanged.
4. **Publishes** it to the `hp-attack-alerts` topic. If that fails, it puts
   `alerted_at` back as it was and raises, so Lambda's retry can send it.

It writes only `alerted_at` and leaves the scorer's `version` alone. Its logs
hold session IDs and outcomes, never the IP or attacker text.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from datetime import UTC, datetime, timedelta

import boto3
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

ATTACKERS_TABLE = os.environ.get("ATTACKERS_TABLE", "hp-attackers")
TOPIC_ARN = os.environ.get("TOPIC_ARN", "")

SUBJECT = "[honeypot] High-risk attacker"  # fixed: never attacker text
REQUEST_TYPE = "high_risk_attacker"
SCHEMA_VERSION = 1
DEDUPE = timedelta(hours=24)
MAX_SAMPLES = 5
SAMPLE_LIMIT = 200  # characters per sample command, before defanging
MAX_TECHNIQUES = 20

_SESSION_ID = re.compile(r"^(?:use1|euw1|aps1)-[0-9a-f]{1,32}$")
_SENSORS = {"use1", "euw1", "aps1"}
_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_COUNTRY = re.compile(r"^[A-Z]{2}$")
_BREAKDOWN = (
    ("worst_session", "worst session"),
    ("reputation", "reputation"),
    ("multi_sensor", "multi-sensor"),
)

# Characters that change how text looks rather than what it says: C0 and C1
# controls (newlines included, so a sample stays on its own line), zero-width
# characters, and the bidi overrides that reorder text on screen
# (CVE-2021-42574, "Trojan Source").
_INVISIBLE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)
_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "ftps": "fxps"}
_SCHEME = re.compile(r"\b(https?|ftps?)://", re.IGNORECASE)
_URL_HOST = re.compile(r"\b((?:hxxps?|fxps?)://)([^/\s:?#]+)")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d])")
# A bare host name such as evil.example.com, which mail clients turn into a
# link. Not inside a path (after / or .), and not when the last label is a
# common file extension: `chmod +x x.sh` keeps its x.sh.
_BARE_HOST = re.compile(
    r"(?<![\w./\[-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24}))(?![\w-])",
    re.IGNORECASE,
)
_FILE_EXTENSIONS = {
    "sh", "py", "pl", "rb", "php", "js", "txt", "log", "conf", "cfg", "ini",
    "json", "xml", "yml", "yaml", "tar", "gz", "tgz", "bz2", "xz", "zip",
    "rar", "so", "bin", "elf", "exe", "dll", "out", "jar", "deb", "rpm",
    "apk", "img", "iso", "pem", "key", "pub", "crt", "csv", "sql", "db",
    "md", "html", "htm", "bak", "tmp", "old", "swp", "pid", "sock",
    "service", "mips", "arm", "arm7", "x86", "ppc", "sparc", "lock",
}  # fmt: skip

_dynamodb = None
_sns = None


class BadRequest(ValueError):
    """The request doesn't follow the data contract: hp-decide has a bug."""


def handler(event, context, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    request = parse(event)
    session_id = request["session_id"] or "unknown"

    previous, attacker = claim(request["ip"], now)
    if attacker is None:
        log.info("Session %s: this IP was already alerted in the last 24 h", session_id)
        return {"sent": False, "reason": "already_alerted"}

    body = build_body(request, attacker, now)
    try:
        _sns_client().publish(TopicArn=TOPIC_ARN, Subject=SUBJECT, Message=body)
    except Exception:
        release(request["ip"], now, previous)
        log.error("Session %s: publishing the alert failed; it will retry", session_id)
        raise
    log.info("Session %s: alert sent", session_id)
    return {"sent": True}


# --- The request -------------------------------------------------------------


def parse(event: object) -> dict:
    """The fields the email uses, each checked; raises BadRequest if unusable."""
    if not isinstance(event, dict):
        raise BadRequest("The request isn't a JSON object")
    if event.get("type") != REQUEST_TYPE:
        raise BadRequest("Unknown request type")
    if event.get("schema_version") != SCHEMA_VERSION:
        raise BadRequest("Unknown schema_version")
    ip = _ip(event.get("ip"))
    if ip is None:
        raise BadRequest("Invalid ip")
    score = event.get("attacker_score")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise BadRequest("Invalid attacker_score")

    breakdown = event.get("score_breakdown")
    breakdown = breakdown if isinstance(breakdown, dict) else {}
    parts = {}
    for key, _label in _BREAKDOWN:
        value = breakdown.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            parts[key] = value

    session_id = event.get("session_id")
    sensor = event.get("sensor")
    country = event.get("country")
    techniques = event.get("techniques")
    samples = event.get("sample_commands")
    return {
        "ip": ip,
        "attacker_score": score,
        "breakdown": parts if len(parts) == len(_BREAKDOWN) else None,
        "session_id": session_id
        if isinstance(session_id, str) and _SESSION_ID.match(session_id)
        else None,
        "sensor": sensor if sensor in _SENSORS else None,
        "country": country
        if isinstance(country, str) and _COUNTRY.match(country)
        else None,
        "techniques": [
            t for t in techniques if isinstance(t, str) and _TECHNIQUE.match(t)
        ][:MAX_TECHNIQUES]
        if isinstance(techniques, list)
        else [],
        "samples": [s for s in (clean(x) for x in samples) if s][:MAX_SAMPLES]
        if isinstance(samples, list)
        else [],
    }


def _ip(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


# --- Once per IP per 24 hours ------------------------------------------------


def claim(ip: str, now: datetime) -> tuple[str | None, dict | None]:
    """Set alerted_at if this IP wasn't alerted in the last 24 hours.

    Returns (the alerted_at it replaced, the attacker item before the
    update), or (None, None) if another request already alerted. Raises if
    the attacker isn't in hp-attackers: hp-decide only asks after the scorer
    wrote it, so a missing item is a bug, and creating one here would leave a
    half-empty attacker in the table.
    """
    try:
        response = (
            _db()
            .Table(ATTACKERS_TABLE)
            .update_item(
                Key={"ip": ip},
                UpdateExpression="SET alerted_at = :now",
                ConditionExpression=(
                    "attribute_exists(ip) AND"
                    " (attribute_not_exists(alerted_at) OR alerted_at < :cutoff)"
                ),
                ExpressionAttributeValues={
                    ":now": _iso(now),
                    ":cutoff": _iso(now - DEDUPE),
                },
                ReturnValues="ALL_OLD",
                ReturnValuesOnConditionCheckFailure="ALL_OLD",
            )
        )
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != (
            "ConditionalCheckFailedException"
        ):
            raise
        if not error.response.get("Item"):
            raise LookupError("The attacker isn't in hp-attackers") from error
        return None, None
    attacker = response.get("Attributes") or {}
    previous = attacker.get("alerted_at")
    return (previous if isinstance(previous, str) else None), attacker


def release(ip: str, now: datetime, previous: str | None) -> None:
    """Undo claim() after a failed publish, unless another request moved on."""
    table = _db().Table(ATTACKERS_TABLE)
    try:
        if previous is None:
            table.update_item(
                Key={"ip": ip},
                UpdateExpression="REMOVE alerted_at",
                ConditionExpression="alerted_at = :now",
                ExpressionAttributeValues={":now": _iso(now)},
            )
        else:
            table.update_item(
                Key={"ip": ip},
                UpdateExpression="SET alerted_at = :previous",
                ConditionExpression="alerted_at = :now",
                ExpressionAttributeValues={":now": _iso(now), ":previous": previous},
            )
    except ClientError:
        # The retry will then be skipped as a duplicate; the error alarm on the
        # publish failure still fires, so the team hears about it.
        log.exception("Couldn't undo alerted_at after a failed publish")


# --- The email ---------------------------------------------------------------


def build_body(request: dict, attacker: dict, now: datetime) -> str:
    """The plain-text body (data contract, section 7)."""
    ip = defang(request["ip"])
    if request["country"]:
        ip = f"{ip} ({request['country']})"
    score = f"{request['attacker_score']}/100"
    if request["breakdown"]:
        parts = " + ".join(
            f"{label} {request['breakdown'][key]}" for key, label in _BREAKDOWN
        )
        score = f"{score}  ({parts})"

    lines = [
        "High-risk attacker detected",
        "",
        f"IP:         {ip}",
        f"Score:      {score}",
        f"Sensor:     {request['sensor'] or 'unknown'}",
        f"Session:    {request['session_id'] or 'unknown'}",
        f"Techniques: {', '.join(request['techniques']) or 'none'}",
        "",
    ]
    if request["samples"]:
        lines.append("Sample commands (attacker-controlled, defanged, do not run):")
        lines.extend(f"  {sample}" for sample in request["samples"])
    else:
        lines.append("No sample commands.")
    lines += ["", blocklist_line(attacker, now), ""]
    lines.append("One email per IP per 24 hours. Details: Grafana, Honeypot: sessions.")
    return "\n".join(lines) + "\n"


def blocklist_line(attacker: dict, now: datetime) -> str:
    expires = attacker.get("block_expires_at")
    if (
        attacker.get("block_status") == "active"
        and isinstance(expires, str)
        and expires > _iso(now)
    ):
        return f"Blocklisted until {expires[:10]} {expires[11:16]} UTC."
    return "Not blocklisted: the session isn't verified."


def clean(text: object, limit: int = SAMPLE_LIMIT) -> str:
    """Attacker text made safe to read in an email.

    One line, without invisible or reordering characters, at most `limit`
    characters, then defanged.
    """
    if not isinstance(text, str):
        return ""
    text = " ".join(_INVISIBLE.sub(" ", text).split())
    if len(text) > limit:
        text = text[:limit] + " [truncated]"
    return defang(text)


def defang(text: str) -> str:
    """http becomes hxxp, and the dots of URL hosts, IPs and host names [.]."""
    text = _SCHEME.sub(lambda m: _SCHEMES[m.group(1).lower()] + "://", text)
    text = _URL_HOST.sub(lambda m: m.group(1) + m.group(2).replace(".", "[.]"), text)
    text = _IPV4.sub(lambda m: "[.]".join(m.groups()), text)
    return _BARE_HOST.sub(_defang_host, text)


def _defang_host(match: re.Match) -> str:
    host, last = match.group(1), match.group(2)
    if last.lower() in _FILE_EXTENSIONS:
        return host
    return host.replace(".", "[.]")


# --- Helpers -----------------------------------------------------------------


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _db():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb


def _sns_client():
    global _sns
    if _sns is None:
        _sns = boto3.client("sns")
    return _sns
