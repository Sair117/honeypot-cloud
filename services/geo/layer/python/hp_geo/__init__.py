"""GeoLite2 lookups for the honeypot pipeline (Lambda layer `hp-geo`).

Usage, from any Lambda that has the layer attached:

    import hp_geo
    geo = hp_geo.lookup("203.0.113.45")
    # {"country": "NL", "city": "Amsterdam", "lat": 52.37, "lon": 4.89,
    #  "asn": 64496, "as_org": "Example Hosting"}

The returned dict is the `geo` field of an `hp-sessions` item
(docs/data-contract.md, section 5). Any value it can't find is None.

Where the databases come from: the weekly `hp-geoip-update` Lambda puts
GeoLite2-City.mmdb and GeoLite2-ASN.mmdb in the hub's GeoIP bucket. On first
use, this module copies them to /tmp and opens them; a warm Lambda reuses
them, and re-fetches them once they are more than a day old. If either one
couldn't be loaded, it tries again after 5 minutes instead.

Configuration (environment variables of the Lambda using the layer):

    HP_GEO_BUCKET   the GeoIP bucket (the geo stack's `geoip_bucket_name` output)
    HP_GEO_PREFIX   key prefix of the databases (default "geoip/")
    HP_GEO_DIR      local directory for the databases (default /tmp/hp-geo)

lookup() never raises. If an IP is invalid or private, or a database is
missing, it returns the fields it has and None for the rest, so a missing
database can never stop the parser.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import threading
import time
from typing import Any

import maxminddb

__all__ = ["EDITIONS", "FIELDS", "empty", "lookup", "reset"]

log = logging.getLogger(__name__)

# The two GeoLite2 databases we use, by MaxMind edition ID.
EDITIONS = ("GeoLite2-City", "GeoLite2-ASN")

# The keys of the returned dict, in the data contract's order.
FIELDS = ("country", "city", "lat", "lon", "asn", "as_org")

# Re-fetch the databases when a warm Lambda's copy is older than this.
# MaxMind publishes GeoLite2 updates twice a week; a day behind is fine.
MAX_AGE_SECONDS = 24 * 60 * 60

# After a load where a database was missing (not uploaded yet, or an S3
# error), try again this much sooner, so a warm Lambda doesn't keep empty geo
# fields for a day.
RETRY_SECONDS = 5 * 60

# Text fields are cut to this length, like every string in the data contract.
MAX_TEXT = 256

_lock = threading.Lock()
_readers: dict[str, Any] = {}  # edition -> open maxminddb reader, or None
_loaded_at = 0.0


def empty() -> dict[str, Any]:
    """A geo dict with every field None."""
    return dict.fromkeys(FIELDS)


def lookup(ip: str) -> dict[str, Any]:
    """Look up one IP address. Never raises; unknown fields are None."""
    geo = empty()
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return geo
    if not address.is_global:
        # Private, loopback, documentation and other reserved ranges aren't
        # in GeoLite2, and looking them up only costs time.
        return geo

    readers = _get_readers()
    city = _get(readers.get("GeoLite2-City"), address)
    asn = _get(readers.get("GeoLite2-ASN"), address)

    if city:
        country = city.get("country") or city.get("registered_country") or {}
        geo["country"] = _text(country.get("iso_code"))
        geo["city"] = _text((city.get("city") or {}).get("names", {}).get("en"))
        location = city.get("location") or {}
        geo["lat"] = _number(location.get("latitude"))
        geo["lon"] = _number(location.get("longitude"))
    if asn:
        number = asn.get("autonomous_system_number")
        geo["asn"] = number if isinstance(number, int) else None
        geo["as_org"] = _text(asn.get("autonomous_system_organization"))
    return geo


def reset() -> None:
    """Close the databases, so the next lookup loads them again (for tests)."""
    global _loaded_at
    with _lock:
        for reader in _readers.values():
            if reader is not None:
                reader.close()
        _readers.clear()
        _loaded_at = 0.0


def _get(
    reader: Any, address: ipaddress.IPv4Address | ipaddress.IPv6Address
) -> dict | None:
    if reader is None:
        return None
    try:
        record = reader.get(address)
    except Exception:  # a corrupt database must not stop the caller
        log.exception("GeoLite2 lookup failed")
        return None
    return record if isinstance(record, dict) else None


def _text(value: Any) -> str | None:
    return value[:MAX_TEXT] if isinstance(value, str) and value else None


def _number(value: Any) -> float | None:
    return float(value) if isinstance(value, (int, float)) else None


def _get_readers() -> dict[str, Any]:
    global _loaded_at
    with _lock:
        if _readers and time.time() - _loaded_at < _max_age():
            return _readers
        directory = os.environ.get("HP_GEO_DIR", "/tmp/hp-geo")  # nosec B108
        os.makedirs(directory, exist_ok=True)
        fresh: dict[str, Any] = {}
        for edition in EDITIONS:
            fresh[edition] = _open(edition, directory)
        for reader in _readers.values():
            if reader is not None:
                reader.close()
        _readers.clear()
        _readers.update(fresh)
        _loaded_at = time.time()
        return _readers


def _max_age() -> float:
    complete = all(reader is not None for reader in _readers.values())
    return MAX_AGE_SECONDS if complete else RETRY_SECONDS


def _open(edition: str, directory: str) -> Any:
    path = os.path.join(directory, f"{edition}.mmdb")
    bucket = os.environ.get("HP_GEO_BUCKET")
    if bucket:
        try:
            _download(bucket, edition, path)
        except Exception:
            # Keep using an older local copy if there is one.
            log.warning("Couldn't fetch %s from S3", edition, exc_info=True)
    if not os.path.exists(path):
        log.warning("%s isn't available; its geo fields will be empty", edition)
        return None
    try:
        return maxminddb.open_database(path, maxminddb.MODE_MMAP)
    except Exception:
        log.exception("Couldn't open %s", edition)
        return None


def _download(bucket: str, edition: str, path: str) -> None:
    import boto3  # in the Lambda runtime; imported here so tests can run without it

    prefix = os.environ.get("HP_GEO_PREFIX", "geoip/")
    partial = f"{path}.part"
    boto3.client("s3").download_file(bucket, f"{prefix}{edition}.mmdb", partial)
    os.replace(partial, path)
