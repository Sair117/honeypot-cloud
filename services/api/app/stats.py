"""The /stats aggregates (data contract section 9), from plain session dicts.

Pure functions: no AWS, so the numbers can be tested on their own.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime

TOP_TECHNIQUES = 10


def summarize(
    sessions: list[dict], days: list[str], sensors: list[str], now: datetime
) -> dict:
    """Totals and breakdowns for the window `days` (oldest first).

    Every sensor in `sensors` gets a sensor_health row, even with no sessions,
    so a sensor that has gone quiet still shows up on the dashboard.
    """
    return combine([day_part(sessions)], days, sensors, now)


def day_part(sessions: list[dict]) -> dict:
    """Some sessions (in practice, one day's) boiled down to counts that add
    up across days, so the API can keep a finished day's part instead of its
    sessions. combine() never changes a part, so a cached one can be shared.
    """
    part = {
        "sessions": 0,
        "totals": Counter(),
        "ips": set(),
        "by_sensor": Counter(),  # (sensor, "sessions" or "gated") -> n
        "by_day": Counter(),  # (day, sensor) -> sessions
        "by_country": Counter(),
        "technique_sessions": Counter(),
        "technique_names": {},
        "last_event": {},  # sensor -> newest last_event_ts
    }
    for item in sessions:
        sensor = str(item.get("sensor") or "unknown")
        gated = item.get("gated") is True
        part["sessions"] += 1
        part["totals"].update(
            {
                "gated_sessions": int(gated),
                "login_success": int(item.get("login_success") is True),
                "commands": _count(item.get("commands_count")),
                "downloads": _count(item.get("downloads_count")),
            }
        )
        if isinstance(item.get("src_ip"), str):
            part["ips"].add(item["src_ip"])

        part["by_sensor"][(sensor, "sessions")] += 1
        part["by_sensor"][(sensor, "gated")] += gated
        part["by_day"][(str(item.get("day", "")), sensor)] += 1

        geo = item.get("geo") if isinstance(item.get("geo"), dict) else {}
        if isinstance(geo.get("country"), str) and geo["country"]:
            part["by_country"][geo["country"]] += 1

        analysis = (
            item.get("analysis") if isinstance(item.get("analysis"), dict) else {}
        )
        seen_here: set[str] = set()
        for technique in analysis.get("techniques") or []:
            if isinstance(technique, dict) and isinstance(technique.get("id"), str):
                seen_here.add(technique["id"])
                part["technique_names"].setdefault(
                    technique["id"], str(technique.get("name", ""))
                )
        part["technique_sessions"].update(seen_here)  # once per session

        last = item.get("last_event_ts")
        if isinstance(last, str) and last > part["last_event"].get(sensor, ""):
            part["last_event"][sensor] = last
    return part


def combine(
    parts: list[dict], days: list[str], sensors: list[str], now: datetime
) -> dict:
    """The /stats aggregates from the parts of the window `days`, oldest
    first. Reads the parts and never changes them."""
    totals: Counter = Counter()
    ips: set[str] = set()
    by_sensor: Counter = Counter()
    by_day: Counter = Counter()
    by_country: Counter = Counter()
    technique_sessions: Counter = Counter()
    technique_names: dict[str, str] = {}
    last_event: dict[str, str] = {}
    sessions = 0
    for part in parts:
        sessions += part["sessions"]
        totals.update(part["totals"])
        ips |= part["ips"]
        by_sensor.update(part["by_sensor"])
        by_day.update(part["by_day"])
        by_country.update(part["by_country"])
        technique_sessions.update(part["technique_sessions"])
        for tid, name in part["technique_names"].items():
            technique_names.setdefault(tid, name)
        for sensor, last in part["last_event"].items():
            if last > last_event.get(sensor, ""):
                last_event[sensor] = last

    sensor_names = sorted({sensor for sensor, _ in by_sensor})
    return {
        "window": {"from": days[0], "to": days[-1], "days": len(days)},
        "totals": {
            "sessions": sessions,
            "gated_sessions": totals["gated_sessions"],
            "login_success": totals["login_success"],
            "commands": totals["commands"],
            "downloads": totals["downloads"],
            "unique_ips": len(ips),
        },
        "by_sensor": [
            {
                "sensor": name,
                "sessions": by_sensor[(name, "sessions")],
                "gated": by_sensor[(name, "gated")],
            }
            for name in sensor_names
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
