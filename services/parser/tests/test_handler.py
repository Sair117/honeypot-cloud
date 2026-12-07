"""hp-parser's handler against fake S3, DynamoDB and Step Functions."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from urllib.parse import quote_plus

import handler
import rawlog
import sessions

KEY = "raw/euw1/2026-12-01/081402-AbC12345.jsonl.gz"
SESSION = "euw1-3f9a1c2b7d4e"
START = datetime(2026, 12, 1, 8, 14, 2, tzinfo=UTC)


def event(eventid, second=0, **fields) -> str:
    moment = START + timedelta(seconds=second)
    return json.dumps(
        {
            "eventid": eventid,
            "session": "3f9a1c2b7d4e",
            "src_ip": "203.0.113.45",
            "sensor": "euw1",
            "timestamp": moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            **fields,
        }
    )


CONNECT = event("cowrie.session.connect", 0, src_port=4000, protocol="ssh")
VERSION = event("cowrie.client.version", 1, version="SSH-2.0-Go")
LOGIN = event("cowrie.login.success", 2, username="root", password="x")
COMMAND = event("cowrie.command.input", 3, input="uname -a")
CLOSED = event("cowrie.session.closed", 9, duration_ms=157500)


def message(key=KEY, message_id="m1") -> dict:
    return {
        "messageId": message_id,
        "body": rawlog.s3_event_message("someone-elses-bucket", key, None, START),
    }


def run(*records) -> list[str]:
    result = handler.handler({"Records": list(records)}, None)
    return [f["itemIdentifier"] for f in result["batchItemFailures"]]


def test_a_closed_session_is_written_and_started(hub):
    hub.put(KEY, [CONNECT, VERSION, LOGIN, COMMAND, CLOSED])
    assert run(message()) == []  # the message's bucket name is ignored

    item = hub.session(SESSION)
    assert item["status"] == "closed" and item["gated"] is True
    assert item["day"] == "2026-12-01" and item["sensor"] == "euw1"
    assert item["start_ts"] == "2026-12-01T08:14:02.000000Z"
    assert item["end_ts"] == item["last_event_ts"] == "2026-12-01T08:14:11.000000Z"
    assert item["duration_s"] == Decimal("157.5")
    assert item["client_version"] == "SSH-2.0-Go"
    assert (item["login_attempts"], item["commands_count"]) == (1, 1)
    assert item["geo"]["country"] is None  # a documentation IP
    assert "open_shard" not in item
    assert hub.executions() == {
        SESSION: {
            "session_id": SESSION,
            "sensor": "euw1",
            "src_ip": "203.0.113.45",
            "closed_at": item["end_ts"],
            "schema_version": 1,
        }
    }


def test_an_open_session_is_indexed_and_not_started(hub):
    hub.put(KEY, [CONNECT, LOGIN])
    run(message())
    item = hub.session(SESSION)
    assert item["status"] == "open" and item["open_shard"] == "open"
    assert item["gated"] is False and "end_ts" not in item
    assert hub.executions() == {}


def test_failed_logins_do_not_pass_the_gate(hub):
    failed = event("cowrie.login.failed", 2, username="a", password="b")
    hub.put(KEY, [CONNECT, failed, CLOSED])
    run(message())
    item = hub.session(SESSION)
    assert item["status"] == "closed" and item["gated"] is False
    assert item["login_success"] is False and hub.executions() == {}


def test_a_command_alone_passes_the_gate(hub):
    hub.put(KEY, [CONNECT, COMMAND, CLOSED])
    run(message())
    assert list(hub.executions()) == [SESSION]


def test_closed_arriving_first_passes_the_gate_later(hub):
    later = "raw/euw1/2026-12-01/081411-AbC12346.jsonl.gz"
    hub.put(later, [CLOSED])
    run(message(later))
    assert hub.session(SESSION)["gated"] is False and hub.executions() == {}

    hub.put(KEY, [CONNECT, LOGIN, COMMAND])
    run(message())
    item = hub.session(SESSION)
    assert item["status"] == "closed" and item["gated"] is True
    assert item["start_ts"] == "2026-12-01T08:14:02.000000Z"
    assert "open_shard" not in item and list(hub.executions()) == [SESSION]


def test_the_same_object_twice_changes_nothing(hub):
    hub.put(KEY, [CONNECT, LOGIN, COMMAND, CLOSED])
    run(message())
    before = hub.session(SESSION)
    assert run(message()) == []  # ExecutionAlreadyExists is swallowed
    assert hub.session(SESSION) == before
    assert len(hub.all(hub.events)) == 4 and len(hub.executions()) == 1


def test_a_repeated_line_in_one_object_is_one_event(hub):
    hub.put(KEY, [CONNECT, COMMAND, COMMAND])
    assert run(message()) == []
    assert hub.session(SESSION)["commands_count"] == 1


def test_the_workflows_analysis_survives(hub):
    hub.sessions.put_item(
        Item={"session_id": SESSION, "analysis": {"session_score": 17}}
    )
    hub.put(KEY, [CONNECT, LOGIN, CLOSED])
    run(message())
    item = hub.session(SESSION)
    assert item["analysis"] == {"session_score": 17} and item["gated"] is True


def test_a_partial_view_never_replaces_a_fuller_one(hub, monkeypatch):
    hub.put(KEY, [CONNECT, LOGIN, COMMAND, CLOSED])
    run(message())
    full = sessions.load_events(SESSION)
    # The first read is stale, as if another run wrote more in between.
    reads = iter([full[:1], full])
    monkeypatch.setattr(sessions, "load_events", lambda _: next(reads))
    assert sessions.refresh(SESSION, handler.hp_geo.lookup) is True
    assert hub.session(SESSION)["events_count"] == 4


def test_one_sensor_mismatch_makes_the_session_unverified(hub):
    other = event("cowrie.command.input", 4, input="id", sensor="use1")
    hub.put(KEY, [CONNECT, LOGIN, other, CLOSED])
    run(message())
    assert hub.session(SESSION)["verified"] is False


def test_geo_is_stored_and_an_empty_lookup_keeps_it(hub, monkeypatch):
    found = {"country": "NL", "lat": 52.37, "lon": 4.89, "asn": 64496}
    monkeypatch.setattr(handler.hp_geo, "lookup", lambda ip: found)
    hub.put(KEY, [CONNECT])
    run(message())
    assert hub.session(SESSION)["geo"]["lat"] == Decimal("52.37")
    monkeypatch.setattr(handler.hp_geo, "lookup", lambda ip: {"country": None})
    run(message())
    assert hub.session(SESSION)["geo"]["country"] == "NL"


def test_a_url_encoded_key_is_decoded(hub):
    hub.put(KEY, [CONNECT])
    body = json.loads(message()["body"])
    body["Records"][0]["s3"]["object"]["key"] = quote_plus(KEY, safe="")
    assert run({"messageId": "m1", "body": json.dumps(body)}) == []
    assert hub.session(SESSION)


def test_messages_that_can_never_work_are_dropped(hub):
    test_event = json.dumps({"Service": "Amazon S3", "Event": "s3:TestEvent"})
    records = [
        {"messageId": "a", "body": test_event},
        {"messageId": "b", "body": "not json"},
        {"messageId": "c", "body": "[]"},
        message("enriched/2026-12-01/euw1-3f9a1c2b7d4e.json", "d"),
    ]
    assert run(*records) == []
    assert hub.all(hub.events) == []


def test_corrupt_and_oversized_objects_are_dropped(hub, monkeypatch):
    hub.put(KEY, [], body=b"not gzip")
    assert run(message()) == []
    monkeypatch.setattr(handler.lines, "MAX_OBJECT_BYTES", 10)
    hub.put(KEY, [CONNECT])
    assert run(message()) == []
    assert hub.all(hub.events) == []


def test_only_the_failed_message_is_retried(hub):
    hub.put(KEY, [CONNECT])
    missing = "raw/euw1/2026-12-01/090000-Missing1.jsonl.gz"
    assert run(message(missing, "bad"), message(KEY, "good")) == ["bad"]
    assert hub.session(SESSION)


def test_a_failed_start_is_retried(hub, monkeypatch):
    hub.put(KEY, [CONNECT, COMMAND, CLOSED])
    monkeypatch.setattr(sessions, "STATE_MACHINE_ARN", hub.machine + "-gone")
    assert run(message()) == ["m1"]
    monkeypatch.setattr(sessions, "STATE_MACHINE_ARN", hub.machine)
    assert run(message()) == [] and list(hub.executions()) == [SESSION]


def test_a_message_is_left_when_time_is_short(hub):
    class Context:
        def get_remaining_time_in_millis(self):
            return 1000

    result = handler.handler({"Records": [message()]}, Context())
    assert result == {"batchItemFailures": [{"itemIdentifier": "m1"}]}


def test_logs_hold_no_attacker_text(hub, caplog):
    hub.put(KEY, [CONNECT, event("cowrie.command.input", 3, input="EVIL"), "EVIL"])
    run(message(), message("raw/EVIL", "m2"))
    assert "EVIL" not in caplog.text
