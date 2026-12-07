"""Raw log objects into hp-events items (data contract sections 3 and 5).

Pure Python, no AWS. Everything in a line was typed by an attacker, or sent by
a sensor that may have been taken over: each field is checked, cut to size,
and never logged.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import json
import math
import re
import zlib
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal

# Fluent Bit uploads at most 5M a file and skips lines over 64 KB
# (sensor/fluent-bit/fluent-bit.yaml). These leave plenty of room above that,
# including JSON escaping, and keep one run inside its memory and time.
MAX_OBJECT_BYTES = 10 * 1024 * 1024  # compressed
MAX_UNPACKED_BYTES = 20 * 1024 * 1024
MAX_LINES = 50_000
MAX_LINE_BYTES = 512 * 1024

MAX_STRING = 2048  # characters stored per attacker string
MAX_FIELDS = 32  # fields kept from an event we don't know
MAX_FIELD_NAME = 64
EVENT_TTL = timedelta(days=30)
SCHEMA_VERSION = 1

_KEY = re.compile(
    r"raw/(use1|euw1|aps1)/[0-9]{4}-[0-9]{2}-[0-9]{2}/"
    r"[0-9]{6}-[A-Za-z0-9]{8}\.jsonl\.gz"
)
_EVENTID = re.compile(r"cowrie\.[a-z0-9_.-]{1,80}")
_SESSION = re.compile(r"[0-9a-f]{1,32}")
_TIMESTAMP = re.compile(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(\.[0-9]{1,6})?Z")

# The fields stored for each event the parser knows (section 3).
FIELDS = {
    "cowrie.session.connect": ("src_port", "dst_port", "protocol"),
    "cowrie.client.version": ("version",),
    "cowrie.client.kex": ("hassh",),
    "cowrie.login.failed": ("username", "password"),
    "cowrie.login.success": ("username", "password"),
    "cowrie.command.input": ("input",),
    "cowrie.command.failed": ("input",),
    "cowrie.session.file_download": ("url", "shasum", "outfile"),
    "cowrie.session.file_download.failed": ("url", "shasum", "outfile"),
    "cowrie.session.file_upload": ("filename", "shasum", "outfile"),
    "cowrie.direct-tcpip.request": ("dst_ip", "dst_port"),
    "cowrie.session.closed": ("duration_ms",),
}
# Stored as attributes of their own, so left out of `data`.
_ENVELOPE = {"eventid", "session", "src_ip", "sensor", "timestamp"}


def sensor_of(key: str) -> str | None:
    """The sensor a raw log key belongs to, or None if it isn't one.

    The sensor comes from here and never from the log: IAM enforces the key
    prefix, nothing enforces the content.
    """
    match = _KEY.fullmatch(key)
    return match.group(1) if match else None


def key_shape(key: str) -> str:
    """A rejected key with its letters and digits masked, safe to log."""
    shape = re.sub(r"[A-Za-z]", "a", key[:80])
    shape = re.sub(r"[0-9]", "9", shape)
    return re.sub(r"[^a9/._-]", "?", shape)


def read_events(body: bytes, sensor: str, stats: Counter) -> Iterator[dict]:
    """The events in one object. A bad line is counted and skipped.

    A corrupt or oversized object stops early; what was read before that is
    kept, and `stats` says why it stopped.
    """
    unpacked = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
            while line := stream.readline(MAX_LINE_BYTES + 1):
                if stats["lines"] >= MAX_LINES:
                    stats["line_limit"] = 1
                    return
                stats["lines"] += 1
                unpacked += len(line)
                too_long = len(line) > MAX_LINE_BYTES
                while len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
                    line = stream.readline(MAX_LINE_BYTES + 1)
                    unpacked += len(line)
                    if unpacked > MAX_UNPACKED_BYTES:
                        break
                if unpacked > MAX_UNPACKED_BYTES:
                    stats["size_limit"] = 1
                    return
                item = None if too_long else parse_line(line, sensor)
                if item is None:
                    stats["bad_lines"] += 1
                else:
                    stats["events"] += 1
                    yield item
    except (OSError, EOFError, zlib.error):  # not gzip, or cut off
        stats["corrupt"] = 1


def parse_line(line: bytes, sensor: str) -> dict | None:
    """One `{"log": "<Cowrie line>"}` line as an hp-events item, or None."""
    try:
        raw = json.loads(line)["log"]
        event = json.loads(raw)
        eventid, session = event["eventid"], event["session"]
        src_ip, timestamp = event["src_ip"], event["timestamp"]
        if not (
            _EVENTID.fullmatch(eventid)
            and _SESSION.fullmatch(session)
            and _TIMESTAMP.fullmatch(timestamp)
            and isinstance(src_ip, str)
            and "%" not in src_ip
        ):
            return None
        src_ip = str(ipaddress.ip_address(src_ip))
        moment = datetime.fromisoformat(timestamp).astimezone(UTC)
        data, truncated = _data(eventid, event)
        digest = hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()
    except Exception:  # noqa: BLE001 (any malformed line, whatever its shape)
        return None
    ts = moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return {
        "session_id": f"{sensor}-{session}",
        # Built only from the event, so writing it twice changes nothing.
        "event_key": f"{ts}#{eventid}#{digest[:8]}",
        "sensor": sensor,
        "src_ip": src_ip,
        "eventid": eventid,
        "ts": ts,
        "data": data,
        "truncated": truncated,
        "verified": event.get("sensor") == sensor,
        "expires_at": int((moment + EVENT_TTL).timestamp()),
        "schema_version": SCHEMA_VERSION,
    }


def _data(eventid: str, event: dict) -> tuple[dict, bool]:
    names = FIELDS.get(eventid)
    truncated = False
    if names is None:  # unknown event: kept as it is, within limits
        names = [n for n in event if n not in _ENVELOPE and n]
        truncated = len(names) > MAX_FIELDS
        names = names[:MAX_FIELDS]
    data = {}
    for name in names:
        if name in event:
            value, cut = _value(event[name])
            data[_text(name[:MAX_FIELD_NAME])[0]] = value
            truncated = truncated or cut
    return data, truncated


def _value(value):
    """A value DynamoDB accepts, and whether it had to be cut."""
    if value is None or isinstance(value, bool):
        return value, False
    if isinstance(value, int) and abs(value) < 10**18:
        return value, False
    if isinstance(value, float) and math.isfinite(value) and abs(value) < 1e18:
        return Decimal(f"{value:.6f}"), False
    if isinstance(value, str):
        return _text(value)
    return _text(json.dumps(value, ensure_ascii=False))


def _text(value: str) -> tuple[str, bool]:
    cut = len(value) > MAX_STRING
    # A lone surrogate ("\ud800") can't be sent to DynamoDB.
    return value[:MAX_STRING].encode("utf-8", "replace").decode("utf-8"), cut
