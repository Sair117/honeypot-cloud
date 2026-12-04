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

# A stored attacker item this recent may hold sessions that the by-ip history
# doesn't show yet (another run scoring at the same moment, or index lag).
# Anything older is already in the history, so only a fresh item's sensors and
# session count are merged (review of #28). The workflow waits 60-90 s and
# index lag is under a second, so 10 minutes is generous.
FRESH = timedelta(minutes=10)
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
    worst_start = (
        current.get("start_ts") if isinstance(current.get("start_ts"), str) else None
    )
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
            worst_score, worst_id, worst_start = score, item["session_id"], start
    return {
        "worst_session": worst_score,
        "worst_session_id": worst_id,
        "worst_session_start_ts": worst_start,
        "sensors_seen": sorted(sensors),
        "sessions_count": count,
        "first_seen": min(starts) if starts else None,
        "last_seen": max(starts + ends) if starts or ends else None,
    }


def fold_stored(summary: dict, stored: dict | None, now: datetime) -> dict:
    """Merge what the IP's hp-attackers item already holds into `summary`.

    Two sessions from one IP can be scored at the same moment, and neither
    sees the other's analysis (the by-ip index is also eventually
    consistent). The item read with ConsistentRead, under the version check
    in handler.py, carries what earlier runs found, so nothing is lost:
    - its worst session, if that session started within the last 7 days
      (its start time is stored, so this is exact);
    - its sensors and session count, only if the item was scored within
      FRESH. The stored list doesn't say when each sensor was hit, so an
      older item would keep sensors past 7 days for an IP that returns
      weekly; and anything older is in the history already.
    """
    if not isinstance(stored, dict):
        return summary
    since = _iso(now - WINDOW)
    merged = dict(summary)

    start = stored.get("worst_session_start_ts")
    score = _int(stored.get("worst_session_score"))
    worst_id = stored.get("worst_session_id")
    if (
        isinstance(start, str)
        and start >= since
        and isinstance(worst_id, str)
        and score > merged["worst_session"]
    ):
        merged["worst_session"] = min(SESSION_MAX, score)
        merged["worst_session_id"] = worst_id
        merged["worst_session_start_ts"] = start

    last = stored.get("last_seen")
    if isinstance(last, str) and last >= since:
        merged["last_seen"] = max(filter(None, [merged["last_seen"], last]))

    scored = stored.get("scored_at")
    if isinstance(scored, str) and scored >= _iso(now - FRESH):
        sensors = stored.get("sensors_seen")
        if isinstance(sensors, (list, set)):
            merged["sensors_seen"] = sorted(
                set(merged["sensors_seen"]) | {s for s in sensors if isinstance(s, str)}
            )
        merged["sessions_count"] = max(
            merged["sessions_count"], _int(stored.get("sessions_count"))
        )
    return merged


def _int(value) -> int:
    """Whole number from an int, float, Decimal or numeric string; else 0."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
