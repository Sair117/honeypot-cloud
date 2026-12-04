"""The two scores (plan.md, "Scoring"). Pure Python, no AWS.

Session score (0-60): how bad one visit was.
    login        15  the attacker got past the login prompt
    techniques   25  ATT&CK severity points from hp-attack-rules, capped at 25
    malware      20  a download or upload, or a wget/curl-style command (T1105)

Attacker score (0-100): how dangerous one IP is. Only this one triggers
alerts and the blocklist.
    worst_session  60  the highest session score from this IP in the last 7 days
    reputation     30  AbuseIPDB confidence (0-100) x 0.3; "unknown" counts 0
    multi_sensor   10  5 points for each of our sensors beyond the first
                       that this IP attacked in the last 7 days

Every number comes from a fixed rule, so each score can be explained by its
breakdown.
"""

from __future__ import annotations

from datetime import datetime, timedelta

LOGIN_POINTS = 15
TECHNIQUES_CAP = 25
MALWARE_POINTS = 20
SESSION_MAX = LOGIN_POINTS + TECHNIQUES_CAP + MALWARE_POINTS  # 60

REPUTATION_WEIGHT = 0.3
REPUTATION_MAX = 30
MULTI_SENSOR_POINTS = 5
MULTI_SENSOR_MAX = 10
ATTACKER_MAX = SESSION_MAX + REPUTATION_MAX + MULTI_SENSOR_MAX  # 100

WINDOW = timedelta(days=7)
INGRESS_TRANSFER = "T1105"


def session_score(
    session: dict, techniques: list[dict], technique_points: int
) -> tuple[int, dict]:
    """Score one session. `session` is its hp-sessions item (the parser's summary)."""
    login = LOGIN_POINTS if session.get("login_success") is True else 0
    techniques_part = max(0, min(TECHNIQUES_CAP, _int(technique_points)))
    transferred = (
        _int(session.get("downloads_count")) > 0
        or _int(session.get("uploads_count")) > 0
    )
    used_transfer_tool = any(t.get("id") == INGRESS_TRANSFER for t in techniques)
    malware = MALWARE_POINTS if transferred or used_transfer_tool else 0
    breakdown = {"login": login, "techniques": techniques_part, "malware": malware}
    return sum(breakdown.values()), breakdown


def reputation_points(reputation: dict | None) -> int:
    """AbuseIPDB confidence x 0.3, rounded; 0 when the lookup was "unknown"."""
    if not reputation or reputation.get("status") != "ok":
        return 0
    confidence = max(0, min(100, _int(reputation.get("abuse_confidence"))))
    return min(REPUTATION_MAX, round(confidence * REPUTATION_WEIGHT))


def attacker_score(
    worst_session: int, reputation: dict | None, sensors: set[str]
) -> tuple[int, dict]:
    worst = max(0, min(SESSION_MAX, _int(worst_session)))
    multi = min(MULTI_SENSOR_MAX, MULTI_SENSOR_POINTS * max(0, len(sensors) - 1))
    breakdown = {
        "worst_session": worst,
        "reputation": reputation_points(reputation),
        "multi_sensor": multi,
    }
    return sum(breakdown.values()), breakdown


def summarize_history(
    current_id: str,
    current_score: int,
    current: dict,
    history: list[dict],
    now: datetime,
) -> dict:
    """Combine this session with the IP's other sessions from the last 7 days.

    `history` holds hp-sessions items from the `by-ip` index: their key
    attributes plus sensor, gated, verified and analysis. Sessions older than
    7 days, and this session's own older copy, are ignored.
    """
    since = _iso(now - WINDOW)
    worst_score, worst_id = current_score, current_id
    sensors = {current["sensor"]} if current.get("sensor") else set()
    starts = [current["start_ts"]] if current.get("start_ts") else []
    ends = [current["end_ts"]] if isinstance(current.get("end_ts"), str) else []
    count = 1
    for item in history:
        if item.get("session_id") == current_id:
            continue
        start = item.get("start_ts")
        if not isinstance(start, str) or start < since:
            continue
        count += 1
        starts.append(start)
        if isinstance(item.get("sensor"), str):
            sensors.add(item["sensor"])
        analysis = (
            item.get("analysis") if isinstance(item.get("analysis"), dict) else {}
        )
        score = _int(analysis.get("session_score"))
        if score > worst_score:
            worst_score, worst_id = score, item["session_id"]
    return {
        "worst_session": worst_score,
        "worst_session_id": worst_id,
        "sensors_seen": sorted(sensors),
        "sessions_count": count,
        "first_seen": min(starts) if starts else None,
        "last_seen": max(starts + ends) if starts or ends else None,
    }


def _int(value) -> int:
    """Whole number from an int, float, Decimal or numeric string; else 0."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
