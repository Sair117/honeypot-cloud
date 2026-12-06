"""Point the parser at raw log objects again. Usage: scripts/README.md.

Where the keys come from (pick one):
    --keys-file F    keys, or `aws s3 ls --recursive` lines ("-" for stdin)
    --from-folder D  the files synthetic_attack.py wrote
    --list           ask S3 for a sensor and day (names and sizes only)

What happens to them (default: count them, nothing else):
    --out D          write one S3-event message per key to a folder
    --send           send those messages to the queue (objects already in S3)
    --upload         upload synthetic files (--from-folder only); S3 then
                     queues them itself

It never downloads or opens an object, and never prints log content.
--list, --send and --upload need boto3 and AWS credentials for the hub.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rawlog

EXIT_FAILED = 1
EXIT_NO_PERMISSION = 3

# "2026-12-05 10:00:00       1234 raw/use1/2026-12-05/100000-AbC12345.jsonl.gz"
_LS_LINE = re.compile(r"\s*[0-9-]{10} [0-9:]{8}\s+([0-9]+)\s+(\S+)\s*")
_DENIED = {"AccessDenied", "AccessDeniedException", "AllAccessDisabled"}


class Item(NamedTuple):
    key: str
    size: int | None = None
    path: Path | None = None  # the local file, with --from-folder


class Failure(Exception):
    def __init__(self, message: str, exit_code: int = EXIT_FAILED):
        super().__init__(message)
        self.exit_code = exit_code


# --- Where the keys come from ----------------------------------------------


def read_text(data: bytes) -> str:
    """Text from a keys file. PowerShell 5's `>` writes UTF-16 with a BOM."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def from_lines(text: str) -> tuple[list[Item], int]:
    """Items from the lines, and how many lines weren't raw log keys."""
    items, skipped = [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ls = _LS_LINE.fullmatch(line)
        item = Item(ls.group(2), int(ls.group(1))) if ls else Item(line)
        if rawlog.parse_key(item.key):
            items.append(item)
        else:
            skipped += 1
    return items, skipped


def from_folder(folder: Path) -> tuple[list[Item], int]:
    """The raw files under a folder, in the manifest's send order if it has one."""
    manifest = folder / "manifest.json"
    if manifest.is_file():
        files = json.loads(manifest.read_text(encoding="utf-8"))["files"]
        keys = [entry["key"] for entry in files]
    else:
        keys = sorted(
            path.relative_to(folder).as_posix()
            for path in folder.glob("raw/**/*")
            if path.is_file()
        )
    items, skipped = [], 0
    for key in keys:
        path = folder / key if rawlog.parse_key(key) else None
        if path and path.is_file():
            items.append(Item(key, path.stat().st_size, path))
        else:
            skipped += 1
    return items, skipped


def from_s3(s3, bucket: str, sensors: list[str], day: str) -> list[Item]:
    """Keys and sizes for the sensors' day. Lists only: no object is read."""
    items = []
    for sensor in sensors:
        pages = s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=f"raw/{sensor}/{day}/"
        )
        for page in pages:
            items.extend(
                Item(entry["Key"], entry["Size"])
                for entry in page.get("Contents", [])
                if rawlog.parse_key(entry["Key"])
            )
    return items


def select(items: list[Item], sensors: list[str] | None, day: str | None) -> list[Item]:
    chosen = []
    for item in items:
        parts = rawlog.parse_key(item.key)
        if (not sensors or parts["sensor"] in sensors) and (
            not day or parts["day"] == day
        ):
            chosen.append(item)
    return chosen


# --- What happens to them ---------------------------------------------------


def messages(items: list[Item], bucket: str, when: datetime) -> list[str]:
    return [rawlog.s3_event_message(bucket, i.key, i.size, when) for i in items]


def write_messages(folder: Path, bodies: list[str]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if any(folder.iterdir()):
        raise Failure("--out needs an empty or new folder.")
    for number, body in enumerate(bodies, 1):
        (folder / f"{number:06d}.json").write_text(body + "\n", encoding="utf-8")


def send(sqs, queue_url: str, bodies: list[str]) -> int:
    """Send in batches of 10; returns how many were accepted."""
    sent = 0
    for start in range(0, len(bodies), 10):
        entries = [
            {"Id": str(number), "MessageBody": body}
            for number, body in enumerate(bodies[start : start + 10])
        ]
        answer = sqs.send_message_batch(QueueUrl=queue_url, Entries=entries)
        failed = answer.get("Failed", [])
        sent += len(entries) - len(failed)
        if failed:
            raise Failure(f"SQS refused {len(failed)} messages after {sent} were sent.")
    return sent


def upload(s3, bucket: str, items: list[Item]) -> int:
    """Upload synthetic files only, so this can never touch a real object's key."""
    if any(i.path is None or not rawlog.is_synthetic_key(i.key) for i in items):
        raise Failure("--upload takes only synthetic files (uuid starting SYN).")
    for item in items:
        s3.put_object(Bucket=bucket, Key=item.key, Body=item.path.read_bytes())
    return len(items)


def explain(error: Exception, action: str) -> Failure:
    """A message without the AWS error text: it names accounts and buckets."""
    response = getattr(error, "response", None)
    code = (response or {}).get("Error", {}).get("Code") or type(error).__name__
    if code in _DENIED:
        return Failure(
            f"Permission missing: these credentials may not {action}.\n"
            "hp-team is read-only, so this needs another write path. See\n"
            '"Writing to AWS" in scripts/README.md.',
            EXIT_NO_PERMISSION,
        )
    return Failure(f"AWS call failed ({code}) while trying to {action}.")


def aws_client(service: str):
    try:
        import boto3  # optional: only --list, --send and --upload need it
    except ImportError:
        raise Failure(
            "boto3 isn't installed: --list, --send and --upload need it."
        ) from None
    return boto3.client(service, region_name=rawlog.REGION)


def aws(action: str, call):
    try:
        return call()
    except Failure:
        raise
    except Exception as error:  # noqa: BLE001 (boto3 is optional; explain() hides the text)
        raise explain(error, action) from None


# --- Command line -------------------------------------------------------------


def arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Point the parser at raw log objects again (scripts/README.md)."
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--keys-file", help='keys or `aws s3 ls` lines; "-" for stdin')
    source.add_argument("--from-folder", type=Path, help="synthetic_attack.py's folder")
    source.add_argument("--list", action="store_true", help="list keys from S3 (AWS)")
    parser.add_argument("--sensor", action="append", choices=rawlog.SENSORS)
    parser.add_argument("--day", help="YYYY-MM-DD (UTC, as in the key)")
    parser.add_argument("--show-keys", action="store_true", help="print each key")
    parser.add_argument("--out", type=Path, help="write the messages to this folder")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--send", action="store_true", help="send to the queue (AWS)")
    action.add_argument("--upload", action="store_true", help="upload (AWS)")
    parser.add_argument(
        "--bucket",
        default=os.environ.get("HP_RAW_BUCKET"),
        help="raw bucket name (default: env HP_RAW_BUCKET); never printed",
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return args
    if not (args.keys_file or args.from_folder or args.list):
        parser.error("give --keys-file, --from-folder or --list")
    if args.day and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", args.day):
        parser.error("--day must be YYYY-MM-DD")
    if args.list and not args.day:
        parser.error("--list needs --day")
    if args.upload and not args.from_folder:
        parser.error("--upload works only with --from-folder")
    if (args.list or args.send or args.upload) and not args.bucket:
        parser.error("this needs --bucket or the HP_RAW_BUCKET environment variable")
    return args


def run(args: argparse.Namespace) -> None:
    skipped = 0
    if args.from_folder:
        items, skipped = from_folder(args.from_folder)
    elif args.keys_file:
        data = (
            sys.stdin.buffer.read()
            if args.keys_file == "-"
            else Path(args.keys_file).read_bytes()
        )
        items, skipped = from_lines(read_text(data))
    else:
        sensors = args.sensor or list(rawlog.SENSORS)
        items = aws(
            "list the raw bucket",
            lambda: from_s3(aws_client("s3"), args.bucket, sensors, args.day),
        )
    items = select(items, args.sensor, args.day)

    counts = Counter(
        (p["sensor"], p["day"]) for p in (rawlog.parse_key(i.key) for i in items)
    )
    for (sensor, day), count in sorted(counts.items()):
        print(f"{sensor}  {day}  {count} objects")
    synthetic = sum(rawlog.is_synthetic_key(i.key) for i in items)
    print(f"Total: {len(items)} objects ({synthetic} marked synthetic)")
    if skipped:
        print(f"Skipped {skipped} entries that aren't raw log keys or files.")
    if args.show_keys:
        for item in items:
            print(item.key)
    if not items:
        return

    bodies = messages(items, args.bucket or "hp-raw-logs-local", datetime.now(UTC))
    if args.out:
        write_messages(args.out, bodies)
        print(f"Wrote {len(bodies)} messages to {args.out}")
    if args.upload:
        count = aws(
            "upload to the raw bucket (s3:PutObject)",
            lambda: upload(aws_client("s3"), args.bucket, items),
        )
        print(f"Uploaded {count} objects; S3 queues them itself.")
    if args.send:

        def deliver() -> int:
            sqs = aws_client("sqs")
            url = sqs.get_queue_url(QueueName=rawlog.QUEUE_NAME)["QueueUrl"]
            return send(sqs, url, bodies)

        count = aws("send to the queue (sqs:SendMessage)", deliver)
        print(f"Sent {count} messages to {rawlog.QUEUE_NAME}.")


# --- Self-test ----------------------------------------------------------------


def self_test() -> None:
    """Offline: no AWS, no boto3."""
    from urllib.parse import unquote_plus

    good = "raw/use1/2026-12-05/100000-AbC12345.jsonl.gz"
    synthetic = "raw/euw1/2026-12-06/000001-SYNab123.jsonl.gz"
    text = (
        f"2026-12-05 10:00:07       1234 {good}\r\n"
        f"{synthetic}\r\n"
        "# a comment\r\n\r\n"
        "enriched/2026-12-05/use1-0123456789ab.json\r\n"
        "raw/xxx1/2026-12-05/100000-AbC12345.jsonl.gz\r\n"
    )
    items, skipped = from_lines(read_text(text.encode("utf-16")))
    assert [i.key for i in items] == [good, synthetic] and skipped == 2
    assert items[0].size == 1234 and items[1].size is None
    assert read_text(b"\xef\xbb\xbfabc") == "abc"
    assert [i.key for i in select(items, ["euw1"], None)] == [synthetic]
    assert [i.key for i in select(items, None, "2026-12-05")] == [good]
    assert not rawlog.is_synthetic_key(good) and rawlog.is_synthetic_key(synthetic)

    bodies = messages(items, "bucket", datetime(2026, 12, 6, tzinfo=UTC))
    record = json.loads(bodies[0])["Records"][0]
    assert record["s3"]["bucket"]["name"] == "bucket"
    assert unquote_plus(record["s3"]["object"]["key"]) == good
    assert record["s3"]["object"]["size"] == 1234
    assert "size" not in json.loads(bodies[1])["Records"][0]["s3"]["object"]

    class FakeAws:
        def __init__(self):
            self.batches, self.puts = [], []

        def send_message_batch(self, QueueUrl, Entries):
            self.batches.append(len(Entries))
            return {}

        def put_object(self, **kwargs):
            self.puts.append(kwargs["Key"])

    class Denied(Exception):
        def __init__(self):
            super().__init__()
            self.response = {
                "Error": {"Code": "AccessDenied", "Message": "secret-name"}
            }

    def refuse():
        raise Denied

    fake = FakeAws()
    assert send(fake, "url", ["{}"] * 23) == 23 and fake.batches == [10, 10, 3]
    try:
        aws("do it", refuse)
        raise AssertionError("expected a Failure")
    except Failure as failure:
        assert failure.exit_code == EXIT_NO_PERMISSION
        assert "secret-name" not in str(failure)

    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        for key in (good, synthetic):
            (folder / key).parent.mkdir(parents=True, exist_ok=True)
            (folder / key).write_bytes(rawlog.pack(["{}"]))
        found, _ = from_folder(folder)
        assert sorted(i.key for i in found) == sorted([good, synthetic])
        try:
            upload(fake, "bucket", found)
            raise AssertionError("a real-looking key must be refused")
        except Failure:
            assert fake.puts == []
        assert upload(fake, "bucket", select(found, ["euw1"], None)) == 1
        assert fake.puts == [synthetic]
        # A manifest sets the order.
        manifest = {"files": [{"key": synthetic}, {"key": good}]}
        (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        assert [i.key for i in from_folder(folder)[0]] == [synthetic, good]
        write_messages(folder / "messages", bodies)
        assert len(list((folder / "messages").iterdir())) == 2
    print("replay.py self-test: OK")


def main(argv: list[str] | None = None) -> int:
    args = arguments(argv)
    try:
        if args.self_test:
            self_test()
        else:
            run(args)
    except Failure as failure:
        print(failure, file=sys.stderr)
        return failure.exit_code
    return 0


if __name__ == "__main__":
    sys.exit(main())
