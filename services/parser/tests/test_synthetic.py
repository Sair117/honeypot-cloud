"""The synthetic attacks through the parser, checked against their manifest.

The stored items are then scored with the real ATT&CK rules and scorer, so a
field the workflow reads differently would show up here.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta

import handler
import sweeper
import synthetic_attack
from conftest import REPO

START = datetime(2026, 12, 6, 10, 0, tzinfo=UTC)


def test_every_synthetic_case(hub, tmp_path):
    built = synthetic_attack.build(7, START, list(synthetic_attack.CASES))
    manifest = synthetic_attack.write(built, tmp_path, 7, "hp-raw-logs-local")
    for entry in manifest["files"]:
        hub.put(entry["key"], [], body=(tmp_path / entry["key"]).read_bytes())
    # One message at a time, in send order (`out_of_order` depends on it).
    for number in range(1, len(manifest["files"]) + 1):
        body = (tmp_path / "messages" / f"{number:06d}.json").read_text("utf-8")
        record = {"messageId": str(number), "body": body}
        result = handler.handler({"Records": [record]}, None)
        assert result == {"batchItemFailures": []}
    # Only `no_closed` is still open: the sweeper ends it.
    swept = sweeper.handler({}, None, now=START + timedelta(hours=3))
    assert swept == {"gated": 1, "left": 0}

    rules = synthetic_attack.load(
        "hp_rules", REPO / "services" / "attack-rules" / "rules.py"
    )
    scoring = synthetic_attack.load(
        "hp_scoring", REPO / "services" / "scorer" / "scoring.py"
    )
    events: dict[str, list] = {}
    for item in hub.all(hub.events):
        events.setdefault(item["session_id"], []).append(item)
    assert len(hub.all(hub.sessions)) == manifest["totals"]["sessions"]

    started = set()
    for expected in manifest["sessions"]:
        session_id, case = expected["session_id"], expected["case"]
        item = hub.session(session_id)
        counts = Counter(e["eventid"] for e in events[session_id])
        assert dict(sorted(counts.items())) == expected["events"], case
        assert item["verified"] == expected["verified"], case
        assert item["login_success"] == expected["login_success"], case
        assert item["commands_count"] == counts["cowrie.command.input"], case
        assert item["downloads_count"] == counts["cowrie.session.file_download"]
        assert item["uploads_count"] == counts["cowrie.session.file_upload"]
        assert item["status"] == expected["status"], case
        assert item["gated"] == expected["gated"], case
        # A swept session has no end time (`closed_at` is None in the manifest).
        assert item.get("end_ts") == expected["closed_at"], case
        if not expected["gated"]:
            continue
        started.add(session_id)
        result = rules.analyse(events[session_id])
        score, breakdown = scoring.session_score(
            item, result["techniques"], result["technique_points"]
        )
        assert (score, breakdown) == (
            expected["session_score"],
            expected["score_breakdown"],
        ), case

    executions = hub.executions()
    assert set(executions) == started
    assert all(i["session_id"] == name for name, i in executions.items())
    midnight = next(s for s in manifest["sessions"] if s["case"] == "midnight")
    assert hub.session(midnight["session_id"])["day"] == "2026-12-05"
