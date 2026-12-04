"""Tests for hp_geo. No real GeoLite2 data: the databases are faked.

Run from the repo root:  python -m pytest services/geo
"""

from __future__ import annotations

import ipaddress
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "layer" / "python"))

import hp_geo

# Documentation-range addresses only (docs/conventions.md, "Secrets and private
# values"). hp_geo skips non-global addresses, so the tests patch that check.
IP = "203.0.113.45"

CITY = {
    "country": {"iso_code": "NL"},
    "city": {"names": {"en": "Amsterdam"}},
    "location": {"latitude": 52.37, "longitude": 4.89},
}
ASN = {
    "autonomous_system_number": 64496,
    "autonomous_system_organization": "Example Hosting",
}


class FakeReader:
    def __init__(self, record):
        self.record = record
        self.closed = False

    def get(self, address):
        assert isinstance(address, (ipaddress.IPv4Address, ipaddress.IPv6Address))
        if isinstance(self.record, Exception):
            raise self.record
        return self.record

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    hp_geo.reset()
    monkeypatch.setenv("HP_GEO_DIR", str(tmp_path))
    monkeypatch.delenv("HP_GEO_BUCKET", raising=False)
    # Treat the documentation ranges as public, so the lookup path runs.
    monkeypatch.setattr(hp_geo.ipaddress, "ip_address", _global_ip)
    yield
    hp_geo.reset()


_real_ip = ipaddress.ip_address
_DOC_NET = ipaddress.ip_network("203.0.113.0/24")


class _PublicIPv4(ipaddress.IPv4Address):
    @property
    def is_global(self):
        return True


def _global_ip(value):
    address = _real_ip(value)
    if address in _DOC_NET:
        return _PublicIPv4(str(address))
    return address


def _install(monkeypatch, tmp_path, city=CITY, asn=ASN, editions=hp_geo.EDITIONS):
    """Put fake database files on disk and make open_database return fakes."""
    records = {"GeoLite2-City": city, "GeoLite2-ASN": asn}
    opened = {}
    for edition in editions:
        (tmp_path / f"{edition}.mmdb").write_bytes(b"fake")

    def fake_open(path, mode):
        edition = Path(path).stem
        opened[edition] = FakeReader(records[edition])
        return opened[edition]

    monkeypatch.setattr(hp_geo.maxminddb, "open_database", fake_open)
    return opened


def test_full_lookup_matches_the_data_contract(monkeypatch, tmp_path):
    _install(monkeypatch, tmp_path)
    assert hp_geo.lookup(IP) == {
        "country": "NL",
        "city": "Amsterdam",
        "lat": 52.37,
        "lon": 4.89,
        "asn": 64496,
        "as_org": "Example Hosting",
    }


@pytest.mark.parametrize(
    "ip",
    [
        "not-an-ip",
        "",
        None,
        "10.0.0.1",
        "127.0.0.1",
        "192.168.1.1",
        "::1",
        "1.2.3.4; rm -rf /",
    ],
)
def test_invalid_or_private_ips_return_empty(monkeypatch, tmp_path, ip):
    _install(monkeypatch, tmp_path)
    assert hp_geo.lookup(ip) == hp_geo.empty()


def test_missing_databases_return_empty_without_raising(monkeypatch, tmp_path):
    _install(monkeypatch, tmp_path, editions=())
    assert hp_geo.lookup(IP) == hp_geo.empty()


def test_missing_asn_database_still_fills_city_fields(monkeypatch, tmp_path):
    _install(monkeypatch, tmp_path, editions=("GeoLite2-City",))
    geo = hp_geo.lookup(IP)
    assert geo["country"] == "NL" and geo["asn"] is None and geo["as_org"] is None


def test_registered_country_is_used_when_country_is_missing(monkeypatch, tmp_path):
    _install(monkeypatch, tmp_path, city={"registered_country": {"iso_code": "DE"}})
    geo = hp_geo.lookup(IP)
    assert geo["country"] == "DE" and geo["city"] is None and geo["lat"] is None


def test_unknown_ip_in_database_returns_empty(monkeypatch, tmp_path):
    _install(monkeypatch, tmp_path, city=None, asn=None)
    assert hp_geo.lookup(IP) == hp_geo.empty()


def test_reader_errors_are_contained(monkeypatch, tmp_path):
    _install(monkeypatch, tmp_path, city=RuntimeError("corrupt"), asn=ASN)
    geo = hp_geo.lookup(IP)
    assert geo["country"] is None and geo["asn"] == 64496


def test_wrong_types_and_long_text_are_cleaned(monkeypatch, tmp_path):
    city = {
        "country": {"iso_code": 5},
        "city": {"names": {"en": "x" * 1000}},
        "location": {"latitude": "52"},
    }
    asn = {
        "autonomous_system_number": "64496",
        "autonomous_system_organization": "y" * 1000,
    }
    _install(monkeypatch, tmp_path, city=city, asn=asn)
    geo = hp_geo.lookup(IP)
    assert geo["country"] is None
    assert len(geo["city"]) == hp_geo.MAX_TEXT and len(geo["as_org"]) == hp_geo.MAX_TEXT
    assert geo["lat"] is None and geo["asn"] is None


def test_databases_are_opened_once_while_fresh(monkeypatch, tmp_path):
    opened = _install(monkeypatch, tmp_path)
    hp_geo.lookup(IP)
    first = dict(opened)
    hp_geo.lookup(IP)
    assert opened == first


def test_stale_databases_are_reloaded_and_old_ones_closed(monkeypatch, tmp_path):
    opened = _install(monkeypatch, tmp_path)
    hp_geo.lookup(IP)
    old = opened["GeoLite2-City"]
    monkeypatch.setattr(
        hp_geo, "_loaded_at", hp_geo._loaded_at - hp_geo.MAX_AGE_SECONDS - 1
    )
    hp_geo.lookup(IP)
    assert old.closed and opened["GeoLite2-City"] is not old


@mock_aws
def test_databases_are_fetched_from_s3(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="hp-geoip-test")
    for edition in hp_geo.EDITIONS:
        s3.put_object(
            Bucket="hp-geoip-test",
            Key=f"geoip/{edition}.mmdb",
            Body=b"db:" + edition.encode(),
        )
    monkeypatch.setenv("HP_GEO_BUCKET", "hp-geoip-test")
    opened = _install(monkeypatch, tmp_path, editions=())

    assert hp_geo.lookup(IP)["country"] == "NL"
    assert set(opened) == set(hp_geo.EDITIONS)
    assert (tmp_path / "GeoLite2-City.mmdb").read_bytes() == b"db:GeoLite2-City"
    assert not list(tmp_path.glob("*.part"))


@mock_aws
def test_s3_failure_falls_back_to_the_local_copy(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("HP_GEO_BUCKET", "bucket-that-does-not-exist")
    _install(monkeypatch, tmp_path)  # local copies exist
    assert hp_geo.lookup(IP)["asn"] == 64496


@mock_aws
def test_a_failed_first_load_is_retried_after_minutes_not_a_day(monkeypatch, tmp_path):
    """Review of #26: the parser may start before the updater has run."""
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="hp-geoip-test")
    monkeypatch.setenv("HP_GEO_BUCKET", "hp-geoip-test")
    opened = _install(monkeypatch, tmp_path, editions=())

    # 1. Empty bucket: empty geo, and both readers None.
    assert hp_geo.lookup(IP) == hp_geo.empty()
    assert not opened

    # 2. The updater uploads the files. Within the retry window, still cached.
    for edition in hp_geo.EDITIONS:
        s3.put_object(Bucket="hp-geoip-test", Key=f"geoip/{edition}.mmdb", Body=b"db")
    assert hp_geo.lookup(IP) == hp_geo.empty()

    # 3. After RETRY_SECONDS (far less than a day), the next lookup loads them.
    monkeypatch.setattr(
        hp_geo, "_loaded_at", hp_geo._loaded_at - hp_geo.RETRY_SECONDS - 1
    )
    assert hp_geo.lookup(IP)["country"] == "NL"
    assert set(opened) == set(hp_geo.EDITIONS)


def test_a_complete_load_is_kept_for_a_day(monkeypatch, tmp_path):
    opened = _install(monkeypatch, tmp_path)
    hp_geo.lookup(IP)
    first = opened["GeoLite2-City"]
    monkeypatch.setattr(
        hp_geo, "_loaded_at", hp_geo._loaded_at - hp_geo.RETRY_SECONDS - 1
    )
    hp_geo.lookup(IP)
    assert opened["GeoLite2-City"] is first  # not reloaded before MAX_AGE_SECONDS
