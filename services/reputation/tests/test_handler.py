"""Tests for hp-reputation's handler and blacklist refresh, against moto."""

from __future__ import annotations

import ipaddress
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import abuseipdb
import handler

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
IP = "203.0.113.45"
KEY_PARAM = "/hp/reputation/abuseipdb-key"
DOC_NETS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    # Documentation IPs stand in for public ones (conventions.md).
    monkeypatch.setattr(
        handler, "_is_public", lambda a: a.is_global or any(a in n for n in DOC_NETS)
    )
    with mock_aws():
        handler._dynamodb = None
        handler._key, handler._key_read_at = None, 0.0
        db = boto3.resource("dynamodb")
        db.create_table(
            TableName="hp-reputation",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "ip", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "ip", "AttributeType": "S"}],
        )
        yield db
        handler._dynamodb = None


@pytest.fixture
def key(aws):
    boto3.client("ssm").put_parameter(
        Name=KEY_PARAM, Value="fake-key", Type="SecureString"
    )


class Calls:
    def __init__(self, result=None, error=None):
        self.result, self.error, self.ips = result, error, []

    def __call__(self, ip, key):
        assert key == "fake-key"
        self.ips.append(ip)
        if self.error:
            raise self.error
        return self.result


def _item(db, ip=IP):
    return db.Table("hp-reputation").get_item(Key={"ip": ip}).get("Item")


def _run(ip=IP, now=NOW):
    return handler.handler(
        {"session_id": "euw1-3f9a1c2b7d4e", "src_ip": ip}, None, now=now
    )


def test_a_new_ip_is_checked_and_cached_for_7_days(aws, key, monkeypatch):
    check = Calls({"abuse_confidence": 87, "total_reports": 12})
    monkeypatch.setattr(abuseipdb, "check", check)

    out = _run()
    assert out == {
        "status": "ok",
        "abuse_confidence": 87,
        "source": "check",
        "checked_at": "2026-12-05T12:00:00.000000Z",
    }
    item = _item(aws)
    assert (
        item["abuse_confidence"] == 87
        and item["total_reports"] == 12
        and item["source"] == "check"
    )
    assert item["expires_at"] == int(NOW.timestamp()) + 7 * 24 * 3600

    again = _run(now=NOW + timedelta(days=6))
    assert again["abuse_confidence"] == 87 and again["source"] == "cache:check"
    assert check.ips == [IP]  # the second one came from the cache


def test_an_expired_entry_is_checked_again(aws, key, monkeypatch):
    check = Calls({"abuse_confidence": 10, "total_reports": 1})
    monkeypatch.setattr(abuseipdb, "check", check)
    _run()
    _run(now=NOW + timedelta(days=8))
    assert len(check.ips) == 2


def test_blacklisted_ips_need_no_check(aws, key, monkeypatch):
    monkeypatch.setattr(
        abuseipdb, "blacklist", lambda k: [{"ip": IP, "abuse_confidence": 100}]
    )
    check = Calls()
    monkeypatch.setattr(abuseipdb, "check", check)

    assert handler.refresh_blacklist({}, None, now=NOW) == {"stored": 1}
    out = _run()
    assert (
        out["status"] == "ok"
        and out["abuse_confidence"] == 100
        and out["source"] == "cache:blacklist"
    )
    assert check.ips == []


def test_no_key_yet_is_unknown_and_not_cached(aws, monkeypatch):
    check = Calls()
    monkeypatch.setattr(abuseipdb, "check", check)
    out = _run()
    assert (
        out["status"] == "unknown"
        and out["source"] == "no key"
        and "abuse_confidence" not in out
    )
    assert _item(aws) is None and check.ips == []  # works as soon as the key is stored


def test_quota_gives_unknown_for_an_hour(aws, key, monkeypatch):
    monkeypatch.setattr(
        abuseipdb, "check", Calls(error=abuseipdb.QuotaExceeded("HTTP 429"))
    )
    out = _run()
    assert out["status"] == "unknown" and out["source"] == "quota"
    assert _item(aws)["expires_at"] == int(NOW.timestamp()) + 3600

    # Within the hour: answered from the cache, no new call.
    later = Calls({"abuse_confidence": 50, "total_reports": 1})
    monkeypatch.setattr(abuseipdb, "check", later)
    cached = _run(now=NOW + timedelta(minutes=30))
    assert (
        cached["status"] == "unknown"
        and cached["source"] == "cache:quota"
        and later.ips == []
    )
    # After it: checked again.
    assert _run(now=NOW + timedelta(minutes=61))["abuse_confidence"] == 50


def test_api_errors_give_unknown(aws, key, monkeypatch):
    monkeypatch.setattr(abuseipdb, "check", Calls(error=abuseipdb.ApiError("HTTP 503")))
    assert _run()["status"] == "unknown"


def test_any_other_failure_still_gives_unknown(aws, key, monkeypatch):
    monkeypatch.setattr(handler, "REPUTATION_TABLE", "no-such-table")
    out = _run()
    assert out["status"] == "unknown" and out["source"] == "error"


@pytest.mark.parametrize("ip", ["10.0.0.1", "127.0.0.1", "not-an-ip", None, "", "::1"])
def test_non_public_ips_are_unknown_without_a_call(aws, key, monkeypatch, ip):
    check = Calls()
    monkeypatch.setattr(abuseipdb, "check", check)
    assert handler.handler({"src_ip": ip}, None, now=NOW)["status"] == "unknown"
    assert check.ips == []


def test_output_is_what_the_scorer_accepts(aws, key, monkeypatch):
    monkeypatch.setattr(
        abuseipdb, "check", Calls({"abuse_confidence": 100, "total_reports": 3})
    )
    out = _run()
    assert (
        out["status"] in ("ok", "unknown")
        and isinstance(out["source"], str)
        and len(out["source"]) <= 64
    )
    assert isinstance(out["checked_at"], str) and 0 <= out["abuse_confidence"] <= 100


def test_blacklist_refresh_without_a_key_does_nothing(aws):
    assert handler.refresh_blacklist({}, None, now=NOW) == {
        "stored": 0,
        "reason": "no key",
    }


def test_blacklist_refresh_skips_bad_and_private_ips(aws, key, monkeypatch):
    entries = [
        {"ip": "203.0.113.1", "abuse_confidence": 100},
        {"ip": "10.1.2.3", "abuse_confidence": 100},
        {"ip": "junk", "abuse_confidence": 100},
        {"ip": "198.51.100.2", "abuse_confidence": 90},
    ]
    monkeypatch.setattr(abuseipdb, "blacklist", lambda k: entries)
    assert handler.refresh_blacklist({}, None, now=NOW) == {"stored": 2}
    assert _item(aws, "198.51.100.2")["source"] == "blacklist"


def test_blacklist_failures_surface_on_the_schedule(aws, key, monkeypatch):
    def broken(k):
        raise abuseipdb.ApiError("HTTP 500")

    monkeypatch.setattr(abuseipdb, "blacklist", broken)
    with pytest.raises(abuseipdb.ApiError):
        handler.refresh_blacklist({}, None, now=NOW)


def test_the_key_is_read_once_and_reused(aws, key, monkeypatch):
    monkeypatch.setattr(
        abuseipdb, "check", Calls({"abuse_confidence": 1, "total_reports": 0})
    )
    _run(ip="203.0.113.1")
    boto3.client("ssm").delete_parameter(Name=KEY_PARAM)
    assert _run(ip="203.0.113.2")["status"] == "ok"  # still cached in memory


# --- Key rotation (review of #32) --------------------------------------------


class AcceptsOnly:
    """A fake AbuseIPDB that accepts one key and refuses any other."""

    def __init__(self, good_key):
        self.good_key, self.keys = good_key, []

    def check(self, ip, key):
        self.keys.append(key)
        if key != self.good_key:
            raise abuseipdb.Unauthorized("HTTP 401")
        return {"abuse_confidence": 42, "total_reports": 2}

    def blacklist(self, key):
        self.keys.append(key)
        if key != self.good_key:
            raise abuseipdb.Unauthorized("HTTP 401")
        return [{"ip": IP, "abuse_confidence": 100}]


def _rotate(new_value):
    boto3.client("ssm").put_parameter(
        Name=KEY_PARAM, Value=new_value, Type="SecureString", Overwrite=True
    )


def test_a_rotated_key_is_picked_up_at_once(aws, key, monkeypatch):
    api = AcceptsOnly("fake-key")
    monkeypatch.setattr(abuseipdb, "check", api.check)
    _run(ip="203.0.113.1")  # caches "fake-key" in memory

    _rotate("new-key")  # rotated: AbuseIPDB now accepts only the new key
    api.good_key = "new-key"
    out = _run(ip="203.0.113.2")

    assert out["status"] == "ok" and out["abuse_confidence"] == 42
    assert api.keys == [
        "fake-key",
        "fake-key",
        "new-key",
    ]  # refused once, re-read, retried
    assert handler._key == "new-key"
    assert _item(aws, "203.0.113.2")["status"] == "ok"


def test_a_key_refused_even_after_re_reading_is_unknown_and_not_cached(
    aws, key, monkeypatch
):
    api = AcceptsOnly("some-other-key")
    monkeypatch.setattr(abuseipdb, "check", api.check)
    out = _run()
    assert out["status"] == "unknown" and out["source"] == "bad key"
    assert api.keys == ["fake-key"]  # the stored key is the same, so no pointless retry
    assert _item(aws) is None  # the IP isn't the problem: nothing cached


def test_the_blacklist_refresh_also_picks_up_a_rotated_key(aws, key, monkeypatch):
    api = AcceptsOnly("fake-key")
    monkeypatch.setattr(abuseipdb, "check", api.check)
    monkeypatch.setattr(abuseipdb, "blacklist", api.blacklist)
    _run(ip="203.0.113.1")  # caches "fake-key"
    _rotate("new-key")
    api.good_key = "new-key"
    assert handler.refresh_blacklist({}, None, now=NOW) == {"stored": 1}


def test_a_refused_key_on_the_blacklist_run_surfaces_as_an_error(aws, key, monkeypatch):
    monkeypatch.setattr(abuseipdb, "blacklist", AcceptsOnly("other").blacklist)
    with pytest.raises(abuseipdb.Unauthorized):
        handler.refresh_blacklist({}, None, now=NOW)
