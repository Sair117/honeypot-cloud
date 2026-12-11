"""hp-sweeper, and what a late file does to a session it ended."""

from __future__ import annotations

from datetime import timedelta

import pytest
import sessions
import sweeper
from test_handler import (
    CLOSED,
    COMMAND,
    CONNECT,
    KEY,
    LOGIN,
    SESSION,
    START,
    event,
    message,
    run,
)

LATER = "raw/euw1/2026-12-01/081500-AbC12346.jsonl.gz"
LAST = "2026-12-01T08:14:05.000000Z"  # COMMAND's time


def parse(hub, lines, key=KEY):
    hub.put(key, lines)
    assert run(message(key)) == []


def sweep(minutes=31):
    return sweeper.handler({}, None, now=START + timedelta(minutes=minutes))


def test_an_idle_session_is_swept_and_analysed(hub):
    parse(hub, [CONNECT, LOGIN, COMMAND])
    assert sweep() == {"gated": 1, "left": 0}

    item = hub.session(SESSION)
    assert item["status"] == "swept" and item["gated"] is True
    assert "open_shard" not in item
    assert "end_ts" not in item and "duration_s" not in item
    assert item["events_count"] == 3
    assert hub.executions()[SESSION]["closed_at"] == item["last_event_ts"] == LAST


def test_a_recent_session_is_left_alone(hub):
    parse(hub, [CONNECT, LOGIN, COMMAND])
    assert sweep(minutes=29) == {"left": 0}
    assert hub.session(SESSION)["status"] == "open" and hub.executions() == {}


def test_a_session_with_no_login_or_command_is_only_swept(hub):
    parse(hub, [CONNECT])
    assert sweep() == {"swept": 1, "left": 0}
    item = hub.session(SESSION)
    assert item["status"] == "swept" and item["gated"] is False
    assert "open_shard" not in item and hub.executions() == {}


@pytest.mark.parametrize(
    "late",
    [
        # A newer event, and an older one that changes what the gate says.
        event("cowrie.client.version", 600, version="SSH-2.0-Go"),
        event("cowrie.login.success", 0, username="root", password="x"),
    ],
)
def test_a_session_that_changed_since_the_index_was_read_is_skipped(
    hub, monkeypatch, late
):
    parse(hub, [CONNECT, event("cowrie.login.failed", 5, username="a", password="b")])
    stale = sweeper.idle_sessions("2027")
    parse(hub, [late], LATER)
    monkeypatch.setattr(sweeper, "idle_sessions", lambda _: stale)

    assert sweep() == {"skipped": 1, "left": 0}
    item = hub.session(SESSION)
    assert item["status"] == "open" and item["open_shard"] == "open"
    assert hub.executions() == {}


def test_a_workflow_that_already_exists_is_fine(hub):
    parse(hub, [CONNECT, COMMAND])
    sessions.start_workflow(SESSION, hub.session(SESSION))
    assert sweep() == {"gated": 1, "left": 0}
    assert "open_shard" not in hub.session(SESSION) and len(hub.executions()) == 1


def test_a_failed_start_is_retried_by_the_next_run(hub, monkeypatch):
    parse(hub, [CONNECT, COMMAND])
    monkeypatch.setattr(sessions, "STATE_MACHINE_ARN", hub.machine + "-gone")
    with pytest.raises(RuntimeError):
        sweep()
    assert hub.session(SESSION)["open_shard"] == "open"  # still in the index

    monkeypatch.setattr(sessions, "STATE_MACHINE_ARN", hub.machine)
    assert sweep() == {"gated": 1, "left": 0}
    assert "open_shard" not in hub.session(SESSION)
    assert list(hub.executions()) == [SESSION]


def test_a_run_takes_the_oldest_up_to_its_cap(hub, monkeypatch):
    monkeypatch.setattr(sweeper, "MAX_PER_RUN", 3)
    monkeypatch.setattr(sweeper, "PAGE_SIZE", 2)
    for number in range(5):
        hub.sessions.put_item(
            Item={
                "session_id": f"euw1-{number}",
                "src_ip": "203.0.113.45",
                "open_shard": "open",
                "last_event_ts": f"2026-12-01T08:0{number}:00.000000Z",
                "login_success": False,
                "commands_count": 0,
            }
        )
    assert sweep() == {"swept": 3, "left": 2}
    still_open = {s["session_id"] for s in hub.all(hub.sessions) if "open_shard" in s}
    assert still_open == {"euw1-3", "euw1-4"}
    assert sweep() == {"swept": 2, "left": 0}


def swept_and_analysed(hub, lines):
    parse(hub, lines)
    sweep()
    hub.sessions.update_item(
        Key={"session_id": SESSION},
        UpdateExpression="SET analysis = :a",
        ExpressionAttributeValues={":a": {"session_score": 17}},
    )


def test_a_late_file_does_not_reopen_a_swept_session(hub):
    swept_and_analysed(hub, [CONNECT, LOGIN])
    parse(hub, [COMMAND], LATER)
    item = hub.session(SESSION)
    assert item["status"] == "swept" and item["gated"] is True
    assert "open_shard" not in item and "end_ts" not in item
    assert (item["commands_count"], item["events_count"]) == (1, 3)
    assert item["analysis"] == {"session_score": 17}


def test_a_late_closed_event_closes_a_swept_session(hub):
    swept_and_analysed(hub, [CONNECT, LOGIN])
    parse(hub, [CLOSED], LATER)
    item = hub.session(SESSION)
    assert item["status"] == "closed" and item["end_ts"] == item["last_event_ts"]
    assert "open_shard" not in item
    assert item["analysis"] == {"session_score": 17}


def test_a_late_file_can_pass_the_gate_after_the_sweep(hub):
    parse(hub, [CONNECT])
    sweep()
    assert hub.executions() == {}
    parse(hub, [COMMAND], LATER)
    item = hub.session(SESSION)
    assert item["status"] == "swept" and item["gated"] is True
    assert hub.executions()[SESSION]["closed_at"] == LAST
