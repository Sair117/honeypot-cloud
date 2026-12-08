"""lines.py: keys, lines, limits. No AWS."""

from __future__ import annotations

import gzip
import json
from collections import Counter
from decimal import Decimal

import lines
import pytest
import rawlog


def cowrie(eventid="cowrie.command.input", **fields) -> str:
    return json.dumps(
        {
            "eventid": eventid,
            "session": "3f9a1c2b7d4e",
            "src_ip": "203.0.113.45",
            "sensor": "euw1",
            "timestamp": "2026-12-01T08:15:11.004211Z",
            **fields,
        }
    )


def parse(raw: str, sensor="euw1"):
    return lines.parse_line(json.dumps({"log": raw}).encode(), sensor)


def read(body: bytes):
    stats: Counter = Counter()
    return list(lines.read_events(body, "euw1", stats)), stats


@pytest.mark.parametrize(
    "key",
    [
        "enriched/2026-12-01/euw1-3f9a1c2b7d4e.json",
        "raw/xxx1/2026-12-01/081402-AbC12345.jsonl.gz",
        "raw/euw1/2026-12-01/081402-AbC1234.jsonl.gz",
        "raw/euw1/2026-12-01/081402-AbC1234_.jsonl.gz",
        "raw/euw1/2026-12-01/081402-AbC12345.jsonl",
        "other/raw/euw1/2026-12-01/081402-AbC12345.jsonl.gz",
        "raw/euw1/2026-12-01/081402-AbC12345.jsonl.gz\n",
    ],
)
def test_wrong_keys_are_refused(key):
    assert lines.sensor_of(key) is None


def test_a_raw_key_gives_its_sensor():
    assert lines.sensor_of("raw/aps1/2026-12-01/081402-AbC12345.jsonl.gz") == "aps1"


def test_a_rejected_key_is_logged_only_as_a_shape():
    assert lines.key_shape("zz/Secret-42 \x1b[31m") == "aa/aaaaaa-99???99a"
    assert len(lines.key_shape("x" * 500)) == 80


def test_an_event_becomes_the_contract_item():
    raw = cowrie(input="uname -a", message="CMD: uname -a")
    item = parse(raw)
    assert item["session_id"] == "euw1-3f9a1c2b7d4e"
    assert item["data"] == {"input": "uname -a"}  # only the listed fields
    assert item["ts"] == "2026-12-01T08:15:11.004211Z"
    assert item["event_key"].startswith(f"{item['ts']}#cowrie.command.input#")
    assert len(item["event_key"].rsplit("#", 1)[1]) == 8
    assert item["expires_at"] == 1798704911  # the contract's example
    assert item["verified"] is True and item["truncated"] is False
    assert parse(raw) == item


def test_the_sensor_is_the_keys_not_the_logs():
    item = parse(cowrie(input="id"), sensor="use1")
    assert item["sensor"] == "use1" and item["verified"] is False
    assert item["session_id"].startswith("use1-")


def test_long_strings_are_cut_to_2048():
    item = parse(cowrie(input="A" * 5000))
    assert len(item["data"]["input"]) == 2048 and item["truncated"] is True
    assert parse(cowrie(input="A" * 2048))["truncated"] is False


def test_an_unknown_event_is_kept_within_limits():
    extra = {f"f{n}": n for n in range(50)}
    item = parse(
        cowrie("cowrie.client.size", width=80.5, size=[1, 2], big=10**30, **extra)
    )
    assert item["data"]["width"] == Decimal("80.500000")
    assert item["data"]["size"] == "[1, 2]"
    assert item["data"]["big"] == str(10**30)
    assert len(item["data"]) == lines.MAX_FIELDS and item["truncated"] is True


def test_a_lone_surrogate_is_replaced():
    item = parse(cowrie(input="x\ud800y"))
    item["data"]["input"].encode()  # must not raise


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        '["valid", "but", "a", "list"]',
        '{"eventid": "cowrie.command.input"',
        cowrie(src_ip="not-an-ip"),
        cowrie(src_ip=42),
        cowrie(session="ZZ; rm -rf /"),
        cowrie(timestamp="yesterday"),
        cowrie(timestamp="2026-13-01T00:00:00Z"),
        cowrie(eventid="other.thing"),
        "[" * 100_000,
    ],
)
def test_a_malformed_line_is_skipped(raw):
    assert parse(raw) is None


def test_one_bad_line_does_not_stop_the_object():
    good = cowrie(input="id")
    events, stats = read(rawlog.pack([good, "broken", good]))
    assert len(events) == 2 and stats["bad_lines"] == 1


def test_a_line_over_the_limit_is_skipped(monkeypatch):
    monkeypatch.setattr(lines, "MAX_LINE_BYTES", 400)
    good = cowrie(input="id")
    events, stats = read(rawlog.pack([cowrie(input="A" * 2000), good]))
    assert [e["data"]["input"] for e in events] == ["id"]
    assert stats["bad_lines"] == 1


@pytest.mark.parametrize("limit", ["MAX_LINES", "MAX_UNPACKED_BYTES"])
def test_an_oversized_object_stops_early(monkeypatch, limit):
    monkeypatch.setattr(lines, limit, 2 if limit == "MAX_LINES" else 600)
    events, stats = read(rawlog.pack([cowrie(input=str(n)) for n in range(10)]))
    assert 0 < len(events) < 10
    assert stats["line_limit"] or stats["size_limit"]


def test_corrupt_gzip_keeps_what_was_read():
    assert read(b"not gzip at all")[1]["corrupt"] == 1
    whole = gzip.compress(
        (json.dumps({"log": cowrie(input="id")}) + "\n").encode() * 5000
    )
    events, stats = read(whole[:-20])
    assert events and stats["corrupt"] == 1
