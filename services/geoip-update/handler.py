"""hp-geoip-update: copy the latest GeoLite2 databases into the hub's GeoIP bucket.

Runs weekly (and on demand). For each edition it:
  1. downloads the .tar.gz and its .sha256 from MaxMind, using the account ID
     and license key read from Parameter Store at run time;
  2. checks the SHA-256;
  3. takes the single .mmdb out of the archive (never extracts to disk paths
     named by the archive);
  4. opens it with maxminddb and checks it's the expected edition;
  5. uploads it to s3://$GEOIP_BUCKET/$GEOIP_PREFIX<edition>.mmdb.

Lambdas using the hp-geo layer pick up the new files within a day.

Environment:
    GEOIP_BUCKET         the GeoIP bucket
    GEOIP_PREFIX         key prefix (default "geoip/")
    ACCOUNT_ID_PARAM     Parameter Store name of the MaxMind account ID
    LICENSE_KEY_PARAM    Parameter Store name of the MaxMind license key
    EDITIONS             comma-separated edition IDs (default City and ASN)

The license key never appears in a URL, a log line or the return value.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

import boto3
import maxminddb

log = logging.getLogger()
log.setLevel(logging.INFO)

DOWNLOAD_URL = (
    "https://download.maxmind.com/geoip/databases/{edition}/download?suffix={suffix}"
)
DEFAULT_EDITIONS = "GeoLite2-City,GeoLite2-ASN"

# Sanity limits: GeoLite2 City is about 60 MB unpacked, ASN about 10 MB.
MAX_ARCHIVE_BYTES = 200 * 1024 * 1024
MAX_MMDB_BYTES = 300 * 1024 * 1024
TIMEOUT_SECONDS = 60


class UpdateError(Exception):
    """A download or check failed. The message never contains the key."""


def handler(event, context):
    bucket = os.environ["GEOIP_BUCKET"]
    prefix = os.environ.get("GEOIP_PREFIX", "geoip/")
    editions = [
        e.strip()
        for e in os.environ.get("EDITIONS", DEFAULT_EDITIONS).split(",")
        if e.strip()
    ]
    account_id, license_key = _credentials()

    results = []
    with tempfile.TemporaryDirectory() as work:
        for edition in editions:
            results.append(
                update_edition(edition, account_id, license_key, bucket, prefix, work)
            )
    log.info("Updated %s", results)
    return {"updated": results}


def update_edition(
    edition: str, account_id: str, license_key: str, bucket: str, prefix: str, work: str
) -> dict:
    archive = os.path.join(work, f"{edition}.tar.gz")
    mmdb = os.path.join(work, f"{edition}.mmdb")

    expected = (
        _fetch_text(edition, "tar.gz.sha256", account_id, license_key)
        .split()[0]
        .lower()
    )
    digest = _fetch_file(edition, "tar.gz", account_id, license_key, archive)
    if digest != expected:
        raise UpdateError(f"{edition}: SHA-256 mismatch")

    _extract_mmdb(archive, edition, mmdb)
    build_epoch = _check_mmdb(mmdb, edition)

    key = f"{prefix}{edition}.mmdb"
    boto3.client("s3").upload_file(
        mmdb,
        bucket,
        key,
        ExtraArgs={
            "Metadata": {"build-epoch": str(build_epoch), "sha256-archive": digest}
        },
    )
    return {
        "edition": edition,
        "key": key,
        "build_epoch": build_epoch,
        "bytes": os.path.getsize(mmdb),
    }


def _credentials() -> tuple[str, str]:
    names = [os.environ["ACCOUNT_ID_PARAM"], os.environ["LICENSE_KEY_PARAM"]]
    response = boto3.client("ssm").get_parameters(Names=names, WithDecryption=True)
    values = {p["Name"]: p["Value"].strip() for p in response["Parameters"]}
    missing = [name for name in names if not values.get(name)]
    if missing:
        raise UpdateError(f"Missing Parameter Store values: {', '.join(missing)}")
    return values[names[0]], values[names[1]]


def _request(
    edition: str, suffix: str, account_id: str, license_key: str
) -> urllib.request.Request:
    url = DOWNLOAD_URL.format(
        edition=urllib.parse.quote(edition, safe=""), suffix=suffix
    )
    request = urllib.request.Request(url)
    token = base64.b64encode(f"{account_id}:{license_key}".encode()).decode()
    # Unredirected: MaxMind redirects to a presigned storage URL, which must
    # not receive our credentials.
    request.add_unredirected_header("Authorization", f"Basic {token}")
    request.add_unredirected_header("User-Agent", "hp-geoip-update")
    return request


def _open(edition: str, suffix: str, account_id: str, license_key: str):
    try:
        return urllib.request.urlopen(
            _request(edition, suffix, account_id, license_key), timeout=TIMEOUT_SECONDS
        )  # nosec B310
    except urllib.error.HTTPError as error:
        raise UpdateError(f"{edition}: MaxMind answered HTTP {error.code}") from None
    except urllib.error.URLError as error:
        raise UpdateError(f"{edition}: download failed ({error.reason})") from None


def _fetch_text(edition: str, suffix: str, account_id: str, license_key: str) -> str:
    with _open(edition, suffix, account_id, license_key) as response:
        text = response.read(4096).decode("ascii", "replace")
    if not text.strip():
        raise UpdateError(f"{edition}: empty {suffix}")
    return text


def _fetch_file(
    edition: str, suffix: str, account_id: str, license_key: str, path: str
) -> str:
    sha = hashlib.sha256()
    total = 0
    with (
        _open(edition, suffix, account_id, license_key) as response,
        open(path, "wb") as out,
    ):
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_ARCHIVE_BYTES:
                raise UpdateError(
                    f"{edition}: archive larger than {MAX_ARCHIVE_BYTES} bytes"
                )
            sha.update(chunk)
            out.write(chunk)
    return sha.hexdigest()


def _extract_mmdb(archive: str, edition: str, destination: str) -> None:
    """Copy the archive's <edition>.mmdb to destination, reading it as a stream."""
    wanted = f"{edition}.mmdb"
    with tarfile.open(archive, "r:gz") as tar:
        members = [
            m
            for m in tar.getmembers()
            if m.isfile() and os.path.basename(m.name) == wanted
        ]
        if len(members) != 1:
            raise UpdateError(
                f"{edition}: expected one {wanted} in the archive, found {len(members)}"
            )
        member = members[0]
        if member.size > MAX_MMDB_BYTES:
            raise UpdateError(
                f"{edition}: {wanted} is larger than {MAX_MMDB_BYTES} bytes"
            )
        source = tar.extractfile(member)
        if source is None:
            raise UpdateError(f"{edition}: can't read {wanted}")
        with source, open(destination, "wb") as out:
            shutil.copyfileobj(source, out)


def _check_mmdb(path: str, edition: str) -> int:
    try:
        with maxminddb.open_database(path, maxminddb.MODE_FILE) as reader:
            metadata = reader.metadata()
    except (maxminddb.InvalidDatabaseError, ValueError, OSError) as error:
        raise UpdateError(
            f"{edition}: not a valid MaxMind database ({type(error).__name__})"
        ) from None
    if metadata.database_type != edition:
        raise UpdateError(f"{edition}: database type is {metadata.database_type!r}")
    return int(metadata.build_epoch)
