"""Download one Grafana plugin, check it against a pinned SHA-256, unpack it.

Used only while the image is built (Dockerfile): Grafana itself never reaches
the internet, so its plugins have to be in the image.

    python fetch_plugin.py <plugin id> <version> <sha256> <plugins dir>

The hash in the Dockerfile comes from grafana.com's own catalogue entry for
that version (README.md says how to look it up). Anything else fails the
build.
"""

import hashlib
import io
import os
import stat
import sys
import urllib.request
import zipfile

URL = "https://grafana.com/api/plugins/{id}/versions/{version}/download?os=linux&arch=amd64"


def unpack(data: bytes, plugin_id: str, dest: str) -> None:
    """Unpack the zip into dest/<plugin_id>, refusing paths that leave it."""
    root = os.path.realpath(dest)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for member in archive.infolist():
            if not member.filename.startswith(plugin_id + "/"):
                raise SystemExit(f"unexpected path in the archive: {member.filename!r}")
            target = os.path.realpath(os.path.join(root, member.filename))
            if os.path.commonpath([root, target]) != root:
                raise SystemExit(f"path leaves the plugins dir: {member.filename!r}")
            archive.extract(member, root)
            # zipfile drops permissions: the backend binaries must stay
            # executable, everything else read-only for everyone.
            mode = (member.external_attr >> 16) & 0o777
            if not member.is_dir():
                executable = mode & stat.S_IXUSR
                os.chmod(target, 0o755 if executable else 0o644)


def main() -> None:
    plugin_id, version, expected, dest = sys.argv[1:5]
    url = URL.format(id=plugin_id, version=version)
    # A fixed https URL to grafana.com; what comes back is checked against
    # the pinned hash before anything is unpacked.
    with urllib.request.urlopen(url, timeout=120) as response:  # nosec B310
        data = response.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise SystemExit(
            f"{plugin_id} {version}: SHA-256 {actual}, expected {expected}"
        )
    unpack(data, plugin_id, dest)
    print(f"{plugin_id} {version}: SHA-256 matches, unpacked to {dest}")


if __name__ == "__main__":
    main()
