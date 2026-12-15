"""hp-api: the read-only API Grafana reads (data contract section 9).

Runs on k3s in the hub and is never public: reachable only inside the
cluster, or through an SSM port-forward. It only reads DynamoDB, with the
node's role, and every response is cached for 60 s (cache.py); /stats also
keeps each day before yesterday for 15 minutes.

Attacker text (commands, patterns, evidence) is returned as JSON strings
and must only ever be shown as plain text (conventions.md).
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import logging
import os
from datetime import UTC, date, datetime, timedelta
from typing import Annotated

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import FastAPI, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from app import cache, data, stats

log = logging.getLogger("hp-api")

SCHEMA_VERSION = 1
SENSORS = [s for s in os.environ.get("SENSORS", "use1,euw1,aps1").split(",") if s]
MAX_STATS_DAYS = 30
# /stats keeps each day before yesterday for this long, so a refresh reads only
# today and yesterday again. Yesterday stays fresh because a session belongs to
# the day it started: one that runs past midnight is still being written, then
# closed and analysed, after it. An older day changes only when a backlog
# replay lands on it.
SETTLED_DAY_SECONDS = 15 * 60

SESSION_ID = r"^[a-z0-9]{2,8}-[0-9a-f]{1,32}$"
DAY = r"^\d{4}-\d{2}-\d{2}$"
SENSOR = r"^[a-z0-9]{2,8}$"
_CURSOR_KEYS = {"day", "start_ts", "session_id"}  # the by-day index's page key

app = FastAPI(
    title="hp-api",
    version="1",
    description="Read-only honeypot data for Grafana. Never public.",
    redoc_url=None,
    # FastAPI's built-in OpenTelemetry, off: nothing here collects it, and
    # with auto_configure off, no OTEL_* variable can start exporting.
    telemetry={
        "auto_configure": False,
        "tracing": False,
        "metrics": False,
        "logs": False,
    },
)


def _now() -> datetime:
    return datetime.now(UTC)


@app.exception_handler(ClientError)
@app.exception_handler(BotoCoreError)
async def _aws_error(request: Request, error: Exception) -> JSONResponse:
    # Log the code only: AWS messages can name accounts and ARNs.
    code = (
        getattr(error, "response", {})
        .get("Error", {})
        .get("Code", type(error).__name__)
    )
    log.error("AWS call failed for %s: %s", request.url.path, code)
    return JSONResponse({"detail": "the data store is unavailable"}, status_code=503)


@app.get("/health")
def health() -> dict:
    """Liveness for Kubernetes. Touches no AWS."""
    return {"status": "ok"}


@app.get("/sessions")
def list_sessions(
    day: Annotated[str | None, Query(pattern=DAY)] = None,
    sensor: Annotated[str | None, Query(pattern=SENSOR)] = None,
    gated: bool | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=1024)] = None,
) -> dict:
    """One day's session summaries (default today, UTC), newest first.

    With `sensor` or `gated`, it reads on until `limit` sessions match (see
    data.sessions_page), so a short page means the day ran out or the read
    cap was reached; `next_cursor` carries on either way.
    """
    day = _valid_day(day) if day else _now().date().isoformat()
    start_key = _decode_cursor(cursor, day) if cursor else None

    def compute() -> dict:
        items, last_key = data.sessions_page(day, sensor, gated, limit, start_key)
        return {
            "day": day,
            "items": [_without_evidence(data.plain(item)) for item in items],
            "next_cursor": _encode_cursor(last_key) if last_key else None,
            "schema_version": SCHEMA_VERSION,
        }

    return cache.get_or_compute(
        ("sessions", day, sensor, gated, limit, cursor), compute
    )


@app.get("/sessions/{session_id}")
def get_session(session_id: Annotated[str, Path(pattern=SESSION_ID)]) -> dict:
    """The session item plus its events, oldest first."""

    def compute() -> dict | None:
        item = data.session(session_id)
        if item is None:
            return None
        events, truncated = data.events(session_id)
        return {
            **data.plain(item),
            "events": data.plain(events),
            "events_truncated": truncated,
        }

    result = cache.get_or_compute(("session", session_id), compute)
    if result is None:
        raise HTTPException(status_code=404, detail="no such session")
    return result


@app.get("/stats")
def get_stats(days: Annotated[int, Query(ge=1, le=MAX_STATS_DAYS)] = 7) -> dict:
    """Dashboard aggregates over the last `days` days, today included."""
    now = _now()
    window = [
        (now.date() - timedelta(days=n)).isoformat() for n in range(days - 1, -1, -1)
    ]

    yesterday = (now.date() - timedelta(days=1)).isoformat()

    def compute() -> dict:
        parts: list[dict] = []
        read = 0
        truncated = False
        for day in window:
            part, cut = _stats_day(
                day, data.MAX_STATS_SESSIONS - read, settled=day < yesterday
            )
            parts.append(part)
            read += part["sessions"]
            if cut:
                truncated = True
                break
        result = stats.combine(parts, window, SENSORS, now)
        result["top_attackers"] = [
            {
                "ip": item.get("ip"),
                "attacker_score": item.get("attacker_score"),
                "country": item.get("country"),
                "sensors_seen": item.get("sensors_seen") or [],
            }
            for item in data.plain(data.top_attackers(window[0], 10))
        ]
        result["truncated"] = truncated
        result["generated_at"] = _iso(now)
        result["schema_version"] = SCHEMA_VERSION
        return result

    return cache.get_or_compute(("stats", days, window[-1]), compute)


def _stats_day(day: str, budget: int, settled: bool) -> tuple[dict, bool]:
    """One day's /stats part and whether the day was cut at `budget`.

    A settled day (before yesterday) is read in full once and kept for
    SETTLED_DAY_SECONDS. If it doesn't fit the window's remaining budget, it is
    read again up to the budget, so the window's cap works as before.
    """
    if settled:
        part, cut = cache.get_or_compute(
            ("stats-day", day),
            lambda: _read_stats_day(day, data.MAX_STATS_SESSIONS),
            ttl=SETTLED_DAY_SECONDS,
        )
        if not cut and part["sessions"] <= budget:
            return part, False
    return _read_stats_day(day, budget)


def _read_stats_day(day: str, budget: int) -> tuple[dict, bool]:
    items, cut = data.day_sessions(day, budget)
    return stats.day_part(data.plain(items)), cut


@app.get("/blocklist", response_model=None)
def get_blocklist(
    format: Annotated[str, Query(pattern=r"^(json|txt)$")] = "json",
) -> dict | PlainTextResponse:
    """Active blocklist entries (expired ones are left out); ?format=txt gives one IP per line."""

    def compute() -> list[dict]:
        entries = []
        for item in data.plain(data.active_blocks(_iso(_now()))):
            if not _is_ip(item.get("ip")):
                continue
            entries.append(
                {
                    "ip": item["ip"],
                    "attacker_score": item.get("attacker_score"),
                    "reason": item.get("block_reason"),
                    "added_at": item.get("block_added_at"),
                    "expires_at": item.get("block_expires_at"),
                }
            )
        entries.sort(key=lambda e: (-(e["attacker_score"] or 0), e["ip"]))
        return entries

    entries = cache.get_or_compute(("blocklist",), compute)
    if format == "txt":
        return PlainTextResponse("".join(f"{e['ip']}\n" for e in entries))
    return {"entries": entries, "schema_version": SCHEMA_VERSION}


@app.get("/unmatched")
def get_unmatched(limit: Annotated[int, Query(ge=1, le=200)] = 50) -> dict:
    """Rule coverage, and the commands no rule matched, most seen first."""

    def compute() -> dict:
        totals = data.plain(data.coverage() or {})
        matched = int(totals.get("matched_commands") or 0)
        total = int(totals.get("total_commands") or 0)
        return {
            "coverage": {
                "matched_commands": matched,
                "total_commands": total,
                "pct": round(100 * matched / total, 1) if total else 0.0,
            },
            "patterns": [
                {
                    "pattern": item.get("pattern"),
                    "count": item.get("count"),
                    "ip_count": item.get("ip_count"),
                    "last_seen": item.get("last_seen"),
                }
                for item in data.plain(data.top_patterns(limit))
            ],
            "schema_version": SCHEMA_VERSION,
        }

    return cache.get_or_compute(("unmatched", limit), compute)


# --- helpers -------------------------------------------------------------------


def _valid_day(value: str) -> str:
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise HTTPException(
            status_code=422, detail="day must be a real date, YYYY-MM-DD"
        ) from None


def _encode_cursor(key: dict) -> str:
    raw = json.dumps(data.plain(key), sort_keys=True, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _decode_cursor(cursor: str, day: str) -> dict:
    """The page key a previous response gave, checked: it's sent back to DynamoDB."""
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        key = json.loads(base64.urlsafe_b64decode(padded.encode()))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="invalid cursor") from None
    if (
        not isinstance(key, dict)
        or set(key) != _CURSOR_KEYS
        or not all(isinstance(v, str) and len(v) <= 128 for v in key.values())
        or key["day"] != day
    ):
        raise HTTPException(status_code=400, detail="invalid cursor")
    return key


def _without_evidence(item: dict) -> dict:
    """/sessions leaves out analysis.techniques[].evidence (data contract section 9)."""
    analysis = item.get("analysis")
    if isinstance(analysis, dict) and isinstance(analysis.get("techniques"), list):
        item["analysis"] = {
            **analysis,
            "techniques": [
                {k: v for k, v in t.items() if k != "evidence"}
                if isinstance(t, dict)
                else t
                for t in analysis["techniques"]
            ],
        }
    return item


def _is_ip(value) -> bool:
    try:
        ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return True


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
