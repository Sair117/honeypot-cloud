"""The raw log format (docs/data-contract.md section 3), shared by the scripts.

Standard library only, and no AWS calls.
"""

from __future__ import annotations

import gzip
import json
import re
from datetime import UTC, datetime
from urllib.parse import quote_plus

SENSORS = ("use1", "euw1", "aps1")
REGION = "us-east-1"  # the hub, where the bucket and the queue are
QUEUE_NAME = "hp-raw-events"  # infra/live/hub/ingestion/queue.tf

# A synthetic file's 8-character uuid starts with this. Fluent Bit's uuids are
# random, so a real file can start with it by chance: the proof that a record
# is synthetic is its documentation-range source IP.
SYNTHETIC_MARK = "SYN"

_KEY = re.compile(
    r"raw/(?P<sensor>use1|euw1|aps1)/(?P<day>[0-9]{4}-[0-9]{2}-[0-9]{2})/"
    r"(?P<time>[0-9]{6})-(?P<uuid>[A-Za-z0-9]{8})\.jsonl\.gz"
)


def parse_key(key: str) -> dict | None:
    """{sensor, day, time, uuid} for a raw log object's key, else None."""
    match = _KEY.fullmatch(key)
    return match.groupdict() if match else None


def is_synthetic_key(key: str) -> bool:
    parts = parse_key(key)
    return parts is not None and parts["uuid"].startswith(SYNTHETIC_MARK)


def build_key(sensor: str, first_line_time: datetime, uuid: str) -> str:
    """raw/<sensor>/<day>/<HHMMSS>-<uuid>.jsonl.gz, from the FIRST line's UTC time."""
    first = first_line_time.astimezone(UTC)
    return f"raw/{sensor}/{first:%Y-%m-%d}/{first:%H%M%S}-{uuid}.jsonl.gz"


def pack(log_lines: list[str]) -> bytes:
    """The object's body: gzip JSON Lines, each {"log": "<Cowrie line>"}."""
    text = "".join(
        json.dumps({"log": line}, separators=(",", ":")) + "\n" for line in log_lines
    )
    return gzip.compress(text.encode("utf-8"), mtime=0)


def unpack(body: bytes) -> list[str]:
    """The Cowrie lines in a body made by pack()."""
    text = gzip.decompress(body).decode("utf-8")
    return [json.loads(line)["log"] for line in text.split("\n") if line]


def s3_event_message(bucket: str, key: str, size: int | None, when: datetime) -> str:
    """The SQS message body S3 would send for one new object.

    Shape: AWS "Event message structure". As in a real one, the key is
    URL-encoded the way a form is (decode with urllib.parse.unquote_plus).
    configurationId says it came from these scripts, not from S3.
    """
    obj: dict = {"key": quote_plus(key, safe="/")}
    if size is not None:
        obj["size"] = size
    record = {
        "eventVersion": "2.7",
        "eventSource": "aws:s3",
        "awsRegion": REGION,
        "eventTime": when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "eventName": "ObjectCreated:Put",
        "s3": {
            "s3SchemaVersion": "1.0",
            "configurationId": "hp-replay",
            "bucket": {"name": bucket, "arn": f"arn:aws:s3:::{bucket}"},
            "object": obj,
        },
    }
    return json.dumps({"Records": [record]}, separators=(",", ":"))
