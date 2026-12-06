"""The /stats aggregates (data contract section 9), from plain session dicts.

Pure functions: no AWS, so the numbers can be tested on their own.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime

TOP_TECHNIQUES = 10


def summarize(
    sessions: list[dict], days: list[str], sensors: list[str], now: datetime
) -> dict:
    """Totals and breakdowns for the window `days` (oldest first).

    Every sensor in `sensors` gets a sensor_health row, even with no sessions,
    so a sensor that has gone quiet still shows up on the dashboard.
    """
    by_sensor: dict[str, dict] = defaultdict(lambda: {"sessions": 0, "gated": 0})
    by_day: Counter = Counter()
    by_country: Counter = Counter()
    technique_sessions: Counter = Counter()
    technique_names: dict[str, str] = {}
    last_event: dict[str, str] = {}
    ips: set[str] = set()
    totals = {
        "sessions": 0,
        "gated_sessions": 0,
        "login_success": 0,
        "commands": 0,
        "downloads": 0,
    }

    for item in sessions:
        sensor = str(item.get("sensor") or "unknown")
        gated = item.get("gated") is True
        totals["sessions"] += 1
        totals["gated_sessions"] += gated
        totals["login_success"] += item.get("login_success") is True
        totals["commands"] += _count(item.get("commands_count"))
        totals["downloads"] += _count(item.get("downloads_count"))
        if isinstance(item.get("src_ip"), str):
            ips.add(item["src_ip"])

        by_sensor[sensor]["sessions"] += 1
        by_sensor[sensor]["gated"] += gated
        by_day[(str(item.get("day", "")), sensor)] += 1

        geo = item.get("geo") if isinstance(item.get("geo"), dict) else {}
        if isinstance(geo.get("country"), str) and geo["country"]:
            by_country[geo["country"]] += 1

        analysis = (
            item.get("analysis") if isinstance(item.get("analysis"), dict) else {}
        )
        seen_here: set[str] = set()
        for technique in analysis.get("techniques") or []:
            if isinstance(technique, dict) and isinstance(technique.get("id"), str):
                seen_here.add(technique["id"])
                technique_names.setdefault(
                    technique["id"], str(technique.get("name", ""))
                )
        technique_sessions.update(seen_here)  # once per session

        last = item.get("last_event_ts")
        if isinstance(last, str) and last > last_event.get(sensor, ""):
            last_event[sensor] = last

    totals["unique_ips"] = len(ips)
    return {
        "window": {"from": days[0], "to": days[-1], "days": len(days)},
        "totals": totals,
        "by_sensor": [
            {"sensor": name, **counts} for name, counts in sorted(by_sensor.items())
        ],
        "by_day": [
            {"day": day, "sensor": sensor, "sessions": n}
            for (day, sensor), n in sorted(by_day.items())
        ],
        "by_country": [
            {"country": country, "sessions": n} for country, n in _ranked(by_country)
        ],
        "top_techniques": [
            {"id": tid, "name": technique_names.get(tid, ""), "sessions": n}
            for tid, n in _ranked(technique_sessions)[:TOP_TECHNIQUES]
        ],
        "sensor_health": [
            _health(sensor, last_event.get(sensor), now)
            for sensor in sorted(set(sensors) | set(last_event))
        ],
    }


def _health(sensor: str, last: str | None, now: datetime) -> dict:
    if not last:
        return {"sensor": sensor, "last_event_at": None, "minutes_since": None}
    try:
        moment = datetime.fromisoformat(last)
    except ValueError:
        return {"sensor": sensor, "last_event_at": None, "minutes_since": None}
    minutes = max(0, int((now - moment).total_seconds() // 60))
    return {"sensor": sensor, "last_event_at": last, "minutes_since": minutes}


def _ranked(counter: Counter) -> list[tuple[str, int]]:
    """Highest count first; ties in name order, so the output is stable."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))


def _count(value) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0
