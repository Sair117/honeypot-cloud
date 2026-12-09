"""Checks on hp-grafana's files that need no Grafana: the dashboards only call
hp-api's real endpoints, attacker text is never rendered as anything but
plain text, the settings stay locked down, and the plugin fetcher refuses a
bad archive. (README.md, "Checks", for the test against a running Grafana.)
"""

from __future__ import annotations

import configparser
import io
import json
import re
import stat
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import fetch_plugin

DASHBOARDS = sorted((ROOT / "dashboards").glob("*.json"))
INFINITY = {"type": "yesoreyeram-infinity-datasource", "uid": "hp-api"}

# hp-api's endpoints (data contract section 9) and the parameters each takes.
ROUTES = {
    "/stats": {"days"},
    "/sessions": {"day", "sensor", "gated", "limit", "cursor"},
    "/sessions/$session": set(),
    "/blocklist": {"format"},
    "/unmatched": {"limit"},
}


def load(path: Path) -> dict:
    return json.loads(path.read_text())


def panels(dashboard: dict) -> list[dict]:
    return [p for p in dashboard["panels"] if p["type"] != "row"]


def queries(dashboard: dict) -> list[tuple[str, dict]]:
    found = [(p["title"], t) for p in panels(dashboard) for t in p.get("targets", [])]
    for var in dashboard["templating"]["list"]:
        if var["type"] == "query":
            found.append((f"variable {var['name']}", var["query"]["infinityQuery"]))
    return found


def test_three_dashboards_with_unique_uids():
    uids = [load(p)["uid"] for p in DASHBOARDS]
    assert sorted(uids) == ["hp-overview", "hp-response", "hp-sessions"]


@pytest.mark.parametrize("path", DASHBOARDS, ids=lambda p: p.name)
def test_read_only_and_tagged(path):
    d = load(path)
    assert d["editable"] is False
    assert "honeypot" in d["tags"]


@pytest.mark.parametrize("path", DASHBOARDS, ids=lambda p: p.name)
def test_every_query_calls_an_api_endpoint(path):
    for title, q in queries(load(path)):
        assert q["datasource"] == INFINITY, title
        assert q["source"] == "url" and q["parser"] == "backend", title
        url = q["url"]
        # Relative to the datasource's URL: no scheme, host or userinfo.
        assert url.startswith("/") and "://" not in url and "@" not in url, title
        assert url in ROUTES, f"{title}: {url} isn't an hp-api endpoint"
        assert q["url_options"]["method"] == "GET", title
        keys = {p["key"] for p in q["url_options"].get("params", [])}
        assert keys <= ROUTES[url], f"{title}: unknown parameters {keys - ROUTES[url]}"


@pytest.mark.parametrize("path", DASHBOARDS, ids=lambda p: p.name)
def test_filtered_session_lists_follow_the_cursor(path):
    """The API filters after it reads a page, so a filtered list must follow
    next_cursor, or it shows only what the newest page happened to hold."""
    for title, q in queries(load(path)):
        keys = {p["key"] for p in q["url_options"].get("params", [])}
        if q["url"] == "/sessions" and keys & {"gated", "sensor"}:
            assert q.get("pagination_mode") == "cursor", title
            assert q["pagination_param_cursor_field_name"] == "cursor", title
            assert q["pagination_param_cursor_extraction_path"] == "next_cursor", title


def test_infinity_may_fetch_the_pages_the_dashboards_ask_for():
    ini = configparser.ConfigParser(interpolation=None)
    ini.read(ROOT / "grafana.ini")
    allowed = int(ini["plugin.yesoreyeram-infinity-datasource"]["pagination_max_pages"])
    for path in DASHBOARDS:
        for title, q in queries(load(path)):
            assert q.get("pagination_max_pages", 1) <= allowed, title


@pytest.mark.parametrize("path", DASHBOARDS, ids=lambda p: p.name)
def test_attacker_text_stays_plain_text(path):
    """No panel type, cell type or option that renders HTML or markdown."""
    text = path.read_text()
    for p in panels(load(path)):
        assert p["type"] in {"table", "stat", "barchart", "geomap"}, p["title"]
    for kind in ("markdown", "html", "json-view", "image"):
        assert f'"type": "{kind}"' not in text, kind
    assert "sanitize" not in text.lower()


@pytest.mark.parametrize("path", DASHBOARDS, ids=lambda p: p.name)
def test_links_only_open_our_session_view(path):
    """A data link is built from a session ID (ours, from Cowrie, checked by
    the API's pattern), never from an attacker's text."""
    for p in panels(load(path)):
        for override in p["fieldConfig"].get("overrides", []):
            for prop in override["properties"]:
                if prop["id"] != "links":
                    continue
                assert override["matcher"]["options"] == "Session", p["title"]
                for link in prop["value"]:
                    assert link["url"].startswith("/d/hp-sessions/"), p["title"]
                    assert "${__value.raw}" in link["url"], p["title"]


def test_datasource_reaches_only_hp_api():
    text = (ROOT / "provisioning/datasources/hp-api.yaml").read_text()
    assert "url: ${HP_API_URL}" in text
    assert re.search(r"allowedHosts:\n\s+- \$\{HP_API_URL\}\n", text)
    assert "editable: false" in text


def test_settings_stay_locked_down():
    ini = configparser.ConfigParser(interpolation=None)
    ini.read(ROOT / "grafana.ini")
    assert ini["auth.anonymous"]["enabled"] == "false"
    assert ini["users"]["allow_sign_up"] == "false"
    assert (
        ini["security"]["admin_password"] == "$__file{/etc/hp-grafana/admin-password}"
    )
    assert ini["plugins"]["plugin_admin_enabled"] == "false"
    assert ini["plugins"]["preinstall_disabled"] == "true"
    assert ini["plugins"]["allow_loading_unsigned_plugins"] == ""
    assert ini["snapshots"]["external_enabled"] == "false"
    assert ini["public_dashboards"]["enabled"] == "false"
    assert ini["panels"]["disable_sanitize_html"] == "false"


def test_dockerfile_pins_and_paths():
    text = (ROOT / "Dockerfile").read_text()
    froms = re.findall(r"^FROM (\S+)", text, re.MULTILINE)
    assert froms and all("@sha256:" in f for f in froms)
    assert re.search(r"^ARG INFINITY_SHA256=[0-9a-f]{64}$", text, re.MULTILINE)
    # Plugins outside /var/lib/grafana, which the chart mounts as an emptyDir.
    assert "ENV GF_PATHS_PLUGINS=/usr/share/grafana/hp-plugins" in text
    assert re.search(r"^USER 10472:10472$", text, re.MULTILINE)


def _zip(entries: dict[str, tuple[bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, (data, mode) in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFREG | mode) << 16
            z.writestr(info, data)
    return buf.getvalue()


def test_unpack_keeps_binaries_executable(tmp_path):
    data = _zip(
        {"p/plugin.json": (b"{}", 0o666), "p/gpx_p_linux_amd64": (b"\x7fELF", 0o755)}
    )
    fetch_plugin.unpack(data, "p", str(tmp_path))
    assert stat.S_IMODE((tmp_path / "p/plugin.json").stat().st_mode) == 0o644
    assert stat.S_IMODE((tmp_path / "p/gpx_p_linux_amd64").stat().st_mode) == 0o755


@pytest.mark.parametrize("name", ["other/plugin.json", "p/../../escape", "/p/abs"])
def test_unpack_refuses_paths_outside_the_plugin(tmp_path, name):
    with pytest.raises(SystemExit):
        fetch_plugin.unpack(_zip({name: (b"x", 0o644)}), "p", str(tmp_path))
    assert not (tmp_path.parent / "escape").exists()
