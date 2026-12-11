"""hp-parser: raw log objects into hp-events and hp-sessions.

Triggered by the queue hp-raw-events with S3 event messages (data contract
section 3). A message it can't process is returned in batchItemFailures, so
only that one is retried (and moves to the dead-letter queue after 5 tries).
A message that can never work (not an S3 event, not a raw log key, a corrupt
object) is logged and dropped; the object stays in the bucket.

Logs hold keys, counts and error codes: never anything from inside a log.
"""

from __future__ import annotations

import json
import logging
import os
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote_plus

import boto3
import hp_geo  # the hp-geo layer
import lines
import sessions

log = logging.getLogger()
log.setLevel(logging.INFO)

RAW_BUCKET = os.environ.get("RAW_BUCKET", "")
WORKERS = 8  # sessions updated at once
# Below this, leave a message for the next run. The trigger sends one message
# per run (batch_size = 1), so a run starts with the full timeout and this
# never fires in practice; it stays as a guard if the batch size is raised.
MIN_TIME_LEFT_MS = 20_000

_s3 = None


def handler(event, context):
    failures = []
    for record in event.get("Records", []):
        message_id = record["messageId"]
        if context and context.get_remaining_time_in_millis() < MIN_TIME_LEFT_MS:
            failures.append(message_id)
            continue
        try:
            process_message(record.get("body", ""))
        except Exception as error:  # noqa: BLE001 (one message must not fail the batch)
            # The code and the line, not the text: it can name the account.
            where = traceback.extract_tb(error.__traceback__)[-1]
            log.error(
                "Message %s failed: %s at %s:%s",
                message_id,
                sessions.error_code(error),
                os.path.basename(where.filename),
                where.lineno,
            )
            failures.append(message_id)
    return {"batchItemFailures": [{"itemIdentifier": i} for i in failures]}


def process_message(body: str) -> None:
    """Every new object an S3 event message names."""
    try:
        records = json.loads(body)["Records"]
        keys = [
            unquote_plus(r["s3"]["object"]["key"])
            for r in records
            if r["eventSource"] == "aws:s3"
            and r["eventName"].startswith("ObjectCreated:")
        ]
    except (ValueError, KeyError, TypeError, AttributeError):
        # Includes the s3:TestEvent S3 sends once, which has no Records.
        log.info("Ignored a message that isn't an S3 object event")
        return
    for key in keys:
        sensor = lines.sensor_of(key)
        if sensor is None:
            log.warning("Ignored a key of the wrong shape: %s", lines.key_shape(key))
            continue
        process_object(key, sensor)


def process_object(key: str, sensor: str) -> None:
    # Always our own bucket, never the one the message names.
    response = _client().get_object(Bucket=RAW_BUCKET, Key=key)
    if response["ContentLength"] > lines.MAX_OBJECT_BYTES:
        response["Body"].close()
        log.error("Skipped %s: larger than %d bytes", key, lines.MAX_OBJECT_BYTES)
        return
    body = response["Body"].read()

    stats: Counter = Counter()
    touched: set[str] = set()
    table = sessions.db().Table(sessions.EVENTS_TABLE)
    with table.batch_writer(overwrite_by_pkeys=["session_id", "event_key"]) as batch:
        for item in lines.read_events(body, sensor, stats):
            batch.put_item(Item=item)
            touched.add(item["session_id"])

    # After the events are written, so each summary sees all of them.
    sessions.stepfunctions()  # create the clients before the threads start
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        gated = sum(pool.map(lambda s: sessions.refresh(s, hp_geo.lookup), touched))

    problems = [p for p in ("corrupt", "size_limit", "line_limit") if stats[p]]
    log.log(
        logging.ERROR if problems else logging.INFO,
        "%s: %d events, %d bad lines, %d sessions, %d gated%s",
        key,
        stats["events"],
        stats["bad_lines"],
        len(touched),
        gated,
        f"; stopped early: {', '.join(problems)}" if problems else "",
    )


def _client():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3")
    return _s3
