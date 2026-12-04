"""Tests for hp-geoip-update. No network: MaxMind's downloads are faked, and
AWS is faked with moto.

Run from the repo root:  python -m pytest services/geoip-update
"""

from __future__ import annotations

import hashlib
import io
import sys
import tarfile
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(
    0, str(ROOT.parent / "geo" / "layer" / "python")
)  # maxminddb, as in the layer

import handler

BUCKET = "hp-geoip-test"
ACCOUNT_PARAM = "/hp/geoip/account-id"
KEY_PARAM = "/hp/geoip/license-key"
FAKE_KEY = "fake-license-key-for-tests"


def _archive(edition: str, members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeMaxMind:
    """Stands in for urlopen. Records every request it gets."""

    def __init__(
        self,
        archives: dict[str, bytes],
        bad_hash: bool = False,
        status: int | None = None,
    ):
        self.archives = archives
        self.bad_hash = bad_hash
        self.status = status
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        if self.status:
            raise urllib.error.HTTPError(
                request.full_url, self.status, "error", {}, None
            )
        edition = request.full_url.split("/databases/")[1].split("/")[0]
        data = self.archives[edition]
        if request.full_url.endswith("suffix=tar.gz.sha256"):
            digest = "0" * 64 if self.bad_hash else hashlib.sha256(data).hexdigest()
            return FakeResponse(f"{digest}  {edition}_20261201.tar.gz\n".encode())
        return FakeResponse(data)


class FakeReader:
    def __init__(self, path):
        self.database_type = Path(path).read_bytes().decode().split(":")[1]

    def metadata(self):
        return SimpleNamespace(database_type=self.database_type, build_epoch=1796000000)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _good_archives():
    return {
        edition: _archive(
            edition,
            {
                f"{edition}_20261201/{edition}.mmdb": f"mmdb:{edition}".encode(),
                f"{edition}_20261201/LICENSE.txt": b"license",
            },
        )
        for edition in ("GeoLite2-City", "GeoLite2-ASN")
    }


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("GEOIP_BUCKET", BUCKET)
    monkeypatch.setenv("ACCOUNT_ID_PARAM", ACCOUNT_PARAM)
    monkeypatch.setenv("LICENSE_KEY_PARAM", KEY_PARAM)
    monkeypatch.setattr(
        handler.maxminddb, "open_database", lambda path, mode: FakeReader(path)
    )
    with mock_aws():
        boto3.client("s3").create_bucket(Bucket=BUCKET)
        ssm = boto3.client("ssm")
        ssm.put_parameter(Name=ACCOUNT_PARAM, Value="123456", Type="SecureString")
        ssm.put_parameter(Name=KEY_PARAM, Value=FAKE_KEY, Type="SecureString")
        yield


def test_updates_both_editions(aws, monkeypatch, caplog):
    fake = FakeMaxMind(_good_archives())
    monkeypatch.setattr(handler.urllib.request, "urlopen", fake)

    result = handler.handler({}, None)

    s3 = boto3.client("s3")
    for edition in ("GeoLite2-City", "GeoLite2-ASN"):
        body = s3.get_object(Bucket=BUCKET, Key=f"geoip/{edition}.mmdb")["Body"].read()
        assert body == f"mmdb:{edition}".encode()
    assert [r["edition"] for r in result["updated"]] == [
        "GeoLite2-City",
        "GeoLite2-ASN",
    ]
    assert FAKE_KEY not in repr(result) and FAKE_KEY not in caplog.text


def test_credentials_go_only_in_an_unredirected_header(aws, monkeypatch):
    fake = FakeMaxMind(_good_archives())
    monkeypatch.setattr(handler.urllib.request, "urlopen", fake)
    handler.handler({}, None)

    for request in fake.requests:
        assert FAKE_KEY not in request.full_url
        assert "Authorization" in request.unredirected_hdrs
        assert (
            "Authorization" not in request.headers
        )  # so a redirect doesn't forward it


def test_hash_mismatch_uploads_nothing(aws, monkeypatch):
    monkeypatch.setattr(
        handler.urllib.request, "urlopen", FakeMaxMind(_good_archives(), bad_hash=True)
    )
    with pytest.raises(handler.UpdateError, match="SHA-256 mismatch"):
        handler.handler({}, None)
    assert "Contents" not in boto3.client("s3").list_objects_v2(Bucket=BUCKET)


def test_http_errors_are_reported_without_the_key(aws, monkeypatch):
    monkeypatch.setattr(
        handler.urllib.request, "urlopen", FakeMaxMind(_good_archives(), status=401)
    )
    with pytest.raises(handler.UpdateError) as error:
        handler.handler({}, None)
    assert "HTTP 401" in str(error.value) and FAKE_KEY not in str(error.value)


def test_missing_parameters_fail_clearly(aws, monkeypatch):
    boto3.client("ssm").delete_parameter(Name=KEY_PARAM)
    with pytest.raises(handler.UpdateError, match="Missing Parameter Store values"):
        handler.handler({}, None)


@pytest.mark.parametrize(
    "members, message",
    [
        ({"x/README.txt": b"no database"}, "found 0"),
        (
            {
                "a/GeoLite2-City.mmdb": b"mmdb:GeoLite2-City",
                "b/GeoLite2-City.mmdb": b"mmdb:GeoLite2-City",
            },
            "found 2",
        ),
    ],
)
def test_archives_without_exactly_one_database_are_refused(
    aws, monkeypatch, members, message
):
    archives = _good_archives()
    archives["GeoLite2-City"] = _archive("GeoLite2-City", members)
    monkeypatch.setattr(handler.urllib.request, "urlopen", FakeMaxMind(archives))
    with pytest.raises(handler.UpdateError, match=message):
        handler.handler({}, None)


def test_path_traversal_names_never_reach_the_disk(aws, monkeypatch, tmp_path):
    archives = _good_archives()
    archives["GeoLite2-City"] = _archive(
        "GeoLite2-City", {"../../evil/GeoLite2-City.mmdb": b"mmdb:GeoLite2-City"}
    )
    monkeypatch.setattr(handler.urllib.request, "urlopen", FakeMaxMind(archives))
    monkeypatch.chdir(tmp_path)
    handler.handler({}, None)  # the content is fine; only its name was odd
    assert not list(tmp_path.parent.glob("evil"))


def test_wrong_database_type_is_refused(aws, monkeypatch):
    archives = _good_archives()
    archives["GeoLite2-City"] = _archive(
        "GeoLite2-City", {"x/GeoLite2-City.mmdb": b"mmdb:GeoLite2-Country"}
    )
    monkeypatch.setattr(handler.urllib.request, "urlopen", FakeMaxMind(archives))
    with pytest.raises(handler.UpdateError, match="database type"):
        handler.handler({}, None)


def test_oversized_archive_is_refused(aws, monkeypatch):
    monkeypatch.setattr(handler, "MAX_ARCHIVE_BYTES", 10)
    monkeypatch.setattr(
        handler.urllib.request, "urlopen", FakeMaxMind(_good_archives())
    )
    with pytest.raises(handler.UpdateError, match="archive larger"):
        handler.handler({}, None)
