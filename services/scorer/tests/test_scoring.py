"""Tests for scoring.py: the formulas from plan.md, "Scoring"."""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import scoring

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)


def test_maximums_match_the_plan():
    assert scoring.SESSION_MAX == 60
    assert scoring.ATTACKER_MAX == 100


def test_proposal_example():
    """plan.md: guessed root/admin, ran uname -a, downloaded and ran a script,
    added an SSH key. Session 15 + 20 + 20 = 55; attacker 55 + 30 + 0 = 85."""
    session = {"login_success": True, "downloads_count": 1, "uploads_count": 0}
    techniques = [{"id": "T1105"}, {"id": "T1098.004"}]
    score, breakdown = scoring.session_score(session, techniques, 20)
    assert (score, breakdown) == (55, {"login": 15, "techniques": 20, "malware": 20})

    attacker, parts = scoring.attacker_score(
        55, {"status": "ok", "abuse_confidence": 100}, {"euw1"}
    )
    assert (attacker, parts) == (
        85,
        {"worst_session": 55, "reputation": 30, "multi_sensor": 0},
    )


@pytest.mark.parametrize(
    "session, techniques, points, expected",
    [
        ({}, [], 0, (0, {"login": 0, "techniques": 0, "malware": 0})),
        (
            {"login_success": True},
            [],
            0,
            (15, {"login": 15, "techniques": 0, "malware": 0}),
        ),
        (
            {"login_success": "true"},
            [],
            0,
            (0, {"login": 0, "techniques": 0, "malware": 0}),
        ),  # only a real True
        (
            {},
            [{"id": "T1105"}],
            10,
            (30, {"login": 0, "techniques": 10, "malware": 20}),
        ),  # wget alone is malware
        (
            {"uploads_count": Decimal(1)},
            [],
            0,
            (20, {"login": 0, "techniques": 0, "malware": 20}),
        ),
        ({}, [], 999, (25, {"login": 0, "techniques": 25, "malware": 0})),  # capped
        ({}, [], -5, (0, {"login": 0, "techniques": 0, "malware": 0})),
        ({}, [], "junk", (0, {"login": 0, "techniques": 0, "malware": 0})),
        (
            {"login_success": True, "downloads_count": 3},
            [{"id": "T1105"}],
            25,
            (60, {"login": 15, "techniques": 25, "malware": 20}),
        ),
    ],
)
def test_session_score(session, techniques, points, expected):
    assert scoring.session_score(session, techniques, points) == expected


@pytest.mark.parametrize(
    "reputation, points",
    [
        ({"status": "ok", "abuse_confidence": 100}, 30),
        ({"status": "ok", "abuse_confidence": 50}, 15),
        ({"status": "ok", "abuse_confidence": 5}, 2),  # 1.5 rounds to 2
        ({"status": "ok", "abuse_confidence": Decimal(77)}, 23),
        ({"status": "ok", "abuse_confidence": 250}, 30),  # clamped
        ({"status": "unknown", "abuse_confidence": 100}, 0),  # quota ran out: counts 0
        (None, 0),
        ({}, 0),
    ],
)
def test_reputation_points(reputation, points):
    assert scoring.reputation_points(reputation) == points


@pytest.mark.parametrize(
    "sensors, points",
    [(set(), 0), ({"use1"}, 0), ({"use1", "euw1"}, 5), ({"use1", "euw1", "aps1"}, 10)],
)
def test_multi_sensor_points(sensors, points):
    assert scoring.attacker_score(0, None, sensors)[1]["multi_sensor"] == points


def test_attacker_score_is_capped_at_100():
    score, _ = scoring.attacker_score(
        999, {"status": "ok", "abuse_confidence": 100}, {"use1", "euw1", "aps1"}
    )
    assert score == 100


def _hist(session_id, start, sensor, score=None):
    item = {
        "session_id": session_id,
        "start_ts": start,
        "sensor": sensor,
        "src_ip": "203.0.113.45",
    }
    if score is not None:
        item["analysis"] = {"session_score": Decimal(score)}
    return item


def test_history_picks_the_worst_recent_session_and_counts_sensors():
    current = {
        "sensor": "euw1",
        "start_ts": "2026-12-04T11:00:00.000000Z",
        "end_ts": "2026-12-04T11:02:00.000000Z",
    }
    history = [
        _hist("use1-000000000001", "2026-12-03T10:00:00.000000Z", "use1", 50),
        _hist(
            "aps1-000000000002", "2026-12-02T10:00:00.000000Z", "aps1"
        ),  # ungated: no analysis
        _hist(
            "use1-000000000003", "2026-11-20T10:00:00.000000Z", "use1", 60
        ),  # older than 7 days
        _hist(
            "euw1-00000000000c", "2026-12-04T11:00:00.000000Z", "euw1", 5
        ),  # the current one's older copy
    ]
    summary = scoring.summarize_history("euw1-00000000000c", 30, current, history, NOW)
    assert summary == {
        "worst_session": 50,
        "worst_session_id": "use1-000000000001",
        "worst_session_start_ts": "2026-12-03T10:00:00.000000Z",
        "sensors_seen": ["aps1", "euw1", "use1"],
        "sessions_count": 3,
        "first_seen": "2026-12-02T10:00:00.000000Z",
        "last_seen": "2026-12-04T11:02:00.000000Z",
    }


def test_history_keeps_the_current_session_when_it_is_worst():
    current = {"sensor": "use1", "start_ts": "2026-12-04T11:00:00.000000Z"}
    summary = scoring.summarize_history(
        "use1-00000000000a",
        55,
        current,
        [_hist("use1-00000000000b", "2026-12-04T09:00:00.000000Z", "use1", 10)],
        NOW,
    )
    assert (
        summary["worst_session"] == 55
        and summary["worst_session_id"] == "use1-00000000000a"
    )
    assert summary["sensors_seen"] == ["use1"] and summary["sessions_count"] == 2


def test_history_ignores_malformed_items():
    current = {"sensor": "use1", "start_ts": "2026-12-04T11:00:00.000000Z"}
    junk = [
        {},
        {"session_id": "x"},
        {"session_id": "y", "start_ts": 5},
        {"session_id": "z", "start_ts": "2026-12-04T01:00:00Z", "analysis": "bad"},
    ]
    summary = scoring.summarize_history("use1-00000000000a", 10, current, junk, NOW)
    assert summary["worst_session"] == 10 and summary["sessions_count"] == 2


# --- fold_stored: what the hp-attackers item already knows (review of #28) ---


def _stored(**overrides):
    item = {
        "worst_session_id": "use1-00000000000a",
        "worst_session_score": Decimal(55),
        "worst_session_start_ts": "2026-12-04T10:00:00.000000Z",
        "sensors_seen": ["use1"],
        "sessions_count": Decimal(4),
        "last_seen": "2026-12-04T10:05:00.000000Z",
        "version": Decimal(3),
        "scored_at": "2026-12-04T11:59:00.000000Z",  # a minute before NOW: fresh
    }
    item.update(overrides)
    return item


def _fresh_summary():
    current = {"sensor": "euw1", "start_ts": "2026-12-04T11:00:00.000000Z"}
    return scoring.summarize_history("euw1-00000000000b", 15, current, [], NOW)


def test_fold_keeps_a_recent_stored_worst_session():
    merged = scoring.fold_stored(_fresh_summary(), _stored(), NOW)
    assert (
        merged["worst_session"] == 55
        and merged["worst_session_id"] == "use1-00000000000a"
    )
    assert merged["worst_session_start_ts"] == "2026-12-04T10:00:00.000000Z"
    assert merged["sensors_seen"] == ["euw1", "use1"] and merged["sessions_count"] == 4


def test_fold_ignores_a_worst_session_older_than_7_days():
    stored = _stored(
        worst_session_start_ts="2026-11-20T10:00:00.000000Z",
        last_seen="2026-11-20T10:05:00.000000Z",
        scored_at="2026-11-20T10:06:00.000000Z",
    )
    merged = scoring.fold_stored(_fresh_summary(), stored, NOW)
    assert merged == _fresh_summary()


def test_fold_never_lowers_the_fresh_result():
    merged = scoring.fold_stored(
        _fresh_summary(),
        _stored(worst_session_score=Decimal(5), sessions_count=Decimal(0)),
        NOW,
    )
    assert merged["worst_session"] == 15 and merged["sessions_count"] == 1


@pytest.mark.parametrize(
    "stored",
    [None, {}, {"worst_session_score": "junk", "sensors_seen": "use1"}, "not a dict"],
)
def test_fold_tolerates_missing_or_malformed_items(stored):
    assert scoring.fold_stored(_fresh_summary(), stored, NOW)["worst_session"] == 15


def test_fold_ignores_sensors_and_count_from_a_stale_item():
    """Review of #28: the stored sensor list has no per-sensor times, so only
    a freshly scored item may add to it. The worst session still folds in,
    because its start time is stored."""
    stale = _stored(scored_at="2026-12-04T10:00:00.000000Z")  # 2 h before NOW
    merged = scoring.fold_stored(_fresh_summary(), stale, NOW)
    assert merged["sensors_seen"] == ["euw1"] and merged["sessions_count"] == 1
    assert merged["worst_session"] == 55


def test_fold_without_scored_at_adds_no_sensors():
    merged = scoring.fold_stored(_fresh_summary(), _stored(scored_at=None), NOW)
    assert merged["sensors_seen"] == ["euw1"]
