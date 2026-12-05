"""Tests for the AbuseIPDB client. No network: urlopen is faked."""

from __future__ import annotations

import io
import json
import sys
import urllib.error
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import abuseipdb

KEY = "fake-abuseipdb-key-for-tests"


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeApi:
    """Plays back a list of outcomes: a dict (JSON body), bytes, or an int (HTTP error)."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, int):
            raise urllib.error.HTTPError(request.full_url, outcome, "error", {}, None)
        if isinstance(outcome, Exception):
            raise outcome
        return Response(
            outcome if isinstance(outcome, bytes) else json.dumps(outcome).encode()
        )


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(abuseipdb.time, "sleep", lambda seconds: None)


def _install(monkeypatch, *outcomes):
    fake = FakeApi(*outcomes)
    monkeypatch.setattr(abuseipdb.urllib.request, "urlopen", fake)
    return fake


def test_check_returns_confidence_and_reports(monkeypatch):
    fake = _install(
        monkeypatch, {"data": {"abuseConfidenceScore": 87, "totalReports": 12}}
    )
    assert abuseipdb.check("203.0.113.45", KEY) == {
        "abuse_confidence": 87,
        "total_reports": 12,
    }
    request = fake.requests[0]
    assert "ipAddress=203.0.113.45" in request.full_url
    assert KEY not in request.full_url and request.get_header("Key") == KEY


@pytest.mark.parametrize(
    "data, expected",
    [
        (
            {"abuseConfidenceScore": 250, "totalReports": -3},
            {"abuse_confidence": 100, "total_reports": 0},
        ),
        ({"abuseConfidenceScore": "junk"}, {"abuse_confidence": 0, "total_reports": 0}),
        ({}, {"abuse_confidence": 0, "total_reports": 0}),
    ],
)
def test_check_cleans_odd_values(monkeypatch, data, expected):
    _install(monkeypatch, {"data": data})
    assert abuseipdb.check("203.0.113.45", KEY) == expected


def test_quota_is_not_retried(monkeypatch):
    fake = _install(monkeypatch, 429)
    with pytest.raises(abuseipdb.QuotaExceeded):
        abuseipdb.check("203.0.113.45", KEY)
    assert len(fake.requests) == 1


def test_server_errors_are_retried_then_succeed(monkeypatch):
    fake = _install(monkeypatch, 503, 502, {"data": {"abuseConfidenceScore": 5}})
    assert abuseipdb.check("203.0.113.45", KEY)["abuse_confidence"] == 5
    assert len(fake.requests) == 3


def test_server_errors_give_up_after_the_retries(monkeypatch):
    _install(monkeypatch, 500, 500, 500)
    with pytest.raises(abuseipdb.ApiError, match="HTTP 500"):
        abuseipdb.check("203.0.113.45", KEY)


def test_client_errors_are_not_retried_and_never_show_the_key(monkeypatch):
    fake = _install(monkeypatch, 401)
    with pytest.raises(abuseipdb.ApiError) as error:
        abuseipdb.check("203.0.113.45", KEY)
    assert "401" in str(error.value) and KEY not in str(error.value)
    assert len(fake.requests) == 1


def test_network_errors_are_retried(monkeypatch):
    _install(
        monkeypatch,
        urllib.error.URLError("down"),
        TimeoutError(),
        {"data": {"abuseConfidenceScore": 1}},
    )
    assert abuseipdb.check("203.0.113.45", KEY)["abuse_confidence"] == 1


@pytest.mark.parametrize("body", [b"not json", b"[1, 2]"])
def test_bad_responses_are_errors(monkeypatch, body):
    _install(monkeypatch, body)
    with pytest.raises(abuseipdb.ApiError):
        abuseipdb.check("203.0.113.45", KEY)


def test_blacklist_keeps_only_well_formed_entries(monkeypatch):
    data = [
        {"ipAddress": "203.0.113.1", "abuseConfidenceScore": 100},
        {"ipAddress": "203.0.113.2"},
        {"abuseConfidenceScore": 100},
        "junk",
    ]
    fake = _install(monkeypatch, {"data": data})
    assert abuseipdb.blacklist(KEY) == [
        {"ip": "203.0.113.1", "abuse_confidence": 100},
        {"ip": "203.0.113.2", "abuse_confidence": 0},
    ]
    assert "limit=10000" in fake.requests[0].full_url
