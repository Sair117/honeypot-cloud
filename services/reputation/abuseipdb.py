"""A small AbuseIPDB v2 client (https://docs.abuseipdb.com). Standard library only.

Two calls, both on the free plan:
    check(ip)    one IP's abuse confidence (0-100). 1,000 a day.
    blacklist()  the 10,000 most-reported IPs, with their confidence. 5 a day.

The key goes in a request header, never in a URL, a log line or an error
message.

Errors:
    QuotaExceeded   HTTP 429: the daily quota is used up. Not retried: it
                    resets at midnight UTC, and retrying only wastes time.
    ApiError        anything else that failed after the retries.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = "https://api.abuseipdb.com/api/v2"
# Worst case, every try times out: 3 x 5 s + 1 s + 2 s of backoff = 18 s, well
# inside hp-reputation's 30 s Lambda timeout (a Lambda timeout would fail the
# workflow instead of giving "unknown"). The test suite checks this sum.
TIMEOUT_SECONDS = 5
RETRIES = 2  # extra tries after a 5xx or a network error
BACKOFF_SECONDS = 1.0  # doubled on each retry
MAX_RESPONSE_BYTES = 8 * 1024 * 1024  # the blacklist is about 1 MB


class ApiError(Exception):
    """A call failed. The message holds only a status or reason, never the key."""


class QuotaExceeded(ApiError):
    """HTTP 429: the daily quota for this endpoint is used up."""


class Unauthorized(ApiError):
    """HTTP 401 or 403: AbuseIPDB refused the key (for example, it was rotated)."""


def check(ip: str, key: str, max_age_days: int = 90) -> dict:
    """{"abuse_confidence": 0-100, "total_reports": n} for one IP."""
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": max_age_days})
    data = _get(f"{BASE_URL}/check?{query}", key).get("data") or {}
    return {
        "abuse_confidence": _clamp(data.get("abuseConfidenceScore")),
        "total_reports": max(0, _int(data.get("totalReports"))),
    }


def blacklist(key: str, limit: int = 10000) -> list[dict]:
    """[{"ip", "abuse_confidence"}] for the most-reported IPs."""
    query = urllib.parse.urlencode({"limit": limit})
    entries = _get(f"{BASE_URL}/blacklist?{query}", key).get("data") or []
    result = []
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and isinstance(entry.get("ipAddress"), str):
            result.append(
                {
                    "ip": entry["ipAddress"],
                    "abuse_confidence": _clamp(entry.get("abuseConfidenceScore")),
                }
            )
    return result


def _get(url: str, key: str) -> dict:
    request = urllib.request.Request(url)
    # Unredirected: urllib copies normal headers onto a redirect, even to
    # another host, so a redirect would hand the key to whoever it points at.
    request.add_unredirected_header("Key", key)
    request.add_header("Accept", "application/json")
    delay = BACKOFF_SECONDS
    for attempt in range(RETRIES + 1):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # nosec B310
                body = response.read(MAX_RESPONSE_BYTES + 1)
            if len(body) > MAX_RESPONSE_BYTES:
                raise ApiError("response too large")
            parsed = json.loads(body)
            if not isinstance(parsed, dict):
                raise ApiError("unexpected response")
            return parsed
        except urllib.error.HTTPError as error:
            if error.code == 429:
                raise QuotaExceeded("HTTP 429") from None
            if error.code in (401, 403):
                raise Unauthorized(f"HTTP {error.code}") from None
            if error.code < 500 or attempt == RETRIES:
                raise ApiError(f"HTTP {error.code}") from None
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == RETRIES:
                reason = getattr(error, "reason", type(error).__name__)
                raise ApiError(f"network error ({reason})") from None
        except json.JSONDecodeError:
            raise ApiError("response isn't JSON") from None
        time.sleep(delay)
        delay *= 2
    raise ApiError("no attempts made")  # unreachable


def _int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _clamp(value) -> int:
    return max(0, min(100, _int(value)))
