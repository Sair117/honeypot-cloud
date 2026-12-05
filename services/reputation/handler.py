"""hp-reputation: the workflow's IP-reputation step (plan.md, step 7).

Two entry points, one Lambda:

handler(event)                  from Step Functions, for one session:
    {"session_id": "...", "src_ip": "203.0.113.45", ...}
    returns {"status": "ok" | "unknown", "abuse_confidence": 0-100 (ok only),
             "source": ..., "checked_at": "..."}
    source: "cache:blacklist" | "cache:check" (answered from the table),
            "check" (a fresh AbuseIPDB check), or why it's unknown:
            "quota" | "api-error" (both also "cache:..." within the hour),
            "no key" | "bad key" | "not a public IP" | "error".

refresh_blacklist(event)        from the daily schedule:
    copies AbuseIPDB's free top-10,000 blacklist into hp-reputation, so
    most attackers are answered from the table without spending a check.

Order for one IP (plan.md: "blacklist first, 7-day cache, backoff, unknown
when the quota runs out"):
  1. hp-reputation has a fresh entry (from the blacklist or an earlier
     check): use it. Entries last 7 days.
  2. Otherwise call AbuseIPDB /check (1,000 a day on the free plan) and
     store the answer for 7 days.
  3. Out of quota, no key yet, or AbuseIPDB down: "unknown". The scorer
     counts that as 0 and Grafana flags it. An "unknown" is stored for an
     hour, so a busy IP doesn't burn retries.

This step never fails the workflow: any error becomes "unknown" and is
logged. The key is read from Parameter Store at run time and never logged.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import time
from datetime import UTC, datetime

import abuseipdb
import boto3
from botocore.exceptions import ClientError

log = logging.getLogger()
log.setLevel(logging.INFO)

REPUTATION_TABLE = os.environ.get("REPUTATION_TABLE", "hp-reputation")
KEY_PARAM = os.environ.get("KEY_PARAM", "/hp/reputation/abuseipdb-key")

SCHEMA_VERSION = 1
CACHE_SECONDS = 7 * 24 * 60 * 60  # data contract section 5
UNKNOWN_SECONDS = 60 * 60  # how long an "unknown" is kept
KEY_CACHE_SECONDS = 15 * 60  # re-read the key from Parameter Store this often

_dynamodb = None
_key: str | None = None
_key_read_at = 0.0


def handler(event, context, now: datetime | None = None):
    now = now or datetime.now(UTC)
    ip = _public_ip(event.get("src_ip") if isinstance(event, dict) else None)
    if ip is None:
        return _unknown(now, "not a public IP")
    try:
        return lookup(ip, now)
    except Exception:
        log.exception("Reputation lookup failed; returning unknown")
        return _unknown(now, "error")


def lookup(ip: str, now: datetime) -> dict:
    table = _db().Table(REPUTATION_TABLE)
    cached = table.get_item(Key={"ip": ip}).get("Item")
    # TTL deletes are lazy, so check the expiry ourselves.
    if cached and _int(cached.get("expires_at")) > now.timestamp():
        result = {
            "status": cached.get("status")
            if cached.get("status") in ("ok", "unknown")
            else "unknown",
            "abuse_confidence": _int(cached.get("abuse_confidence")),
            "source": f"cache:{cached.get('source', '?')}",
            "checked_at": str(cached.get("checked_at") or ""),
        }
        if result["status"] == "unknown":
            result.pop("abuse_confidence")
        return result

    key = _api_key()
    if not key:
        return _unknown(
            now, "no key"
        )  # not stored yet; don't cache, so it works once it is
    try:
        found = _with_current_key(abuseipdb.check, ip, key=key)
    except abuseipdb.Unauthorized:
        # Even the key just read from Parameter Store was refused. The IP isn't
        # the problem, so don't cache this "unknown".
        log.warning("AbuseIPDB refused the key, even after re-reading it")
        return _unknown(now, "bad key")
    except abuseipdb.QuotaExceeded:
        log.warning("AbuseIPDB daily quota used up")
        return _store_unknown(table, ip, now, "quota")
    except abuseipdb.ApiError as error:
        log.warning("AbuseIPDB check failed: %s", error)
        return _store_unknown(table, ip, now, "api-error")

    checked_at = _iso(now)
    table.put_item(
        Item={
            "ip": ip,
            "abuse_confidence": found["abuse_confidence"],
            "total_reports": found["total_reports"],
            "status": "ok",
            "source": "check",
            "checked_at": checked_at,
            "expires_at": int(now.timestamp()) + CACHE_SECONDS,
            "schema_version": SCHEMA_VERSION,
        }
    )
    return {
        "status": "ok",
        "abuse_confidence": found["abuse_confidence"],
        "source": "check",
        "checked_at": checked_at,
    }


def refresh_blacklist(event, context, now: datetime | None = None):
    """Daily: store AbuseIPDB's top-10,000 blacklist for 7 days."""
    now = now or datetime.now(UTC)
    key = _api_key()
    if not key:
        log.warning("No AbuseIPDB key in Parameter Store yet; blacklist not refreshed")
        return {"stored": 0, "reason": "no key"}
    # Raises on failure, so the scheduled run shows the error.
    entries = _with_current_key(abuseipdb.blacklist, key=key)
    checked_at = _iso(now)
    expires_at = int(now.timestamp()) + CACHE_SECONDS
    stored = 0
    with _db().Table(REPUTATION_TABLE).batch_writer(overwrite_by_pkeys=["ip"]) as batch:
        for entry in entries:
            ip = _public_ip(entry["ip"])
            if ip is None:
                continue
            batch.put_item(
                Item={
                    "ip": ip,
                    "abuse_confidence": entry["abuse_confidence"],
                    "status": "ok",
                    "source": "blacklist",
                    "checked_at": checked_at,
                    "expires_at": expires_at,
                    "schema_version": SCHEMA_VERSION,
                }
            )
            stored += 1
    log.info("Stored %d blacklist entries", stored)
    return {"stored": stored}


def _store_unknown(table, ip: str, now: datetime, source: str) -> dict:
    table.put_item(
        Item={
            "ip": ip,
            "status": "unknown",
            "source": source,
            "checked_at": _iso(now),
            "expires_at": int(now.timestamp()) + UNKNOWN_SECONDS,
            "schema_version": SCHEMA_VERSION,
        }
    )
    return _unknown(now, source)


def _unknown(now: datetime, source: str) -> dict:
    return {"status": "unknown", "source": source, "checked_at": _iso(now)}


def _with_current_key(call, *args, key: str):
    """call(*args, key), retried once with a fresh key if AbuseIPDB refuses it.

    After a key rotation AbuseIPDB refuses the old key at once, while this
    Lambda may still hold it in memory (up to KEY_CACHE_SECONDS). So on a
    401/403, forget the cached key, re-read Parameter Store, and try once
    more if the stored key is different.
    """
    try:
        return call(*args, key)
    except abuseipdb.Unauthorized:
        _forget_key()
        fresh = _api_key()
        if not fresh or fresh == key:
            raise
        log.info("Retrying AbuseIPDB with the key re-read from Parameter Store")
        return call(*args, fresh)


def _forget_key() -> None:
    global _key, _key_read_at
    _key, _key_read_at = None, 0.0


def _api_key() -> str | None:
    """The AbuseIPDB key from Parameter Store, cached for 15 minutes. None if missing."""
    global _key, _key_read_at
    if _key and time.time() - _key_read_at < KEY_CACHE_SECONDS:
        return _key
    try:
        value = boto3.client("ssm").get_parameter(Name=KEY_PARAM, WithDecryption=True)[
            "Parameter"
        ]["Value"]
    except ClientError as error:
        log.warning(
            "Can't read the AbuseIPDB key (%s)",
            error.response.get("Error", {}).get("Code"),
        )
        return None
    _key = value.strip() or None
    _key_read_at = time.time()
    return _key


def _public_ip(value) -> str | None:
    """The IP as a normalized string, or None if invalid or not public."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return str(address) if _is_public(address) else None


def _is_public(address) -> bool:
    return address.is_global  # tests treat the documentation ranges as public


def _int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _db():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb
