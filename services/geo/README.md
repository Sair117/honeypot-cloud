# services/geo: the `hp-geo` Lambda layer

`layer/python/` is zipped by [`infra/live/hub/geo`](../../infra/live/hub/geo/README.md)
and published as the layer `hp-geo`. A Lambda with the layer can
`import hp_geo`.

| Path | What |
|---|---|
| `layer/python/hp_geo/` | Our code: `lookup(ip)` returns the data contract's `geo` dict |
| `layer/python/maxminddb/` | MaxMind's reader, **vendored** (below) |
| `tests/` | pytest, with faked databases and moto for S3 |

## hp_geo

```python
import hp_geo

hp_geo.lookup("203.0.113.45")
# {"country": "NL", "city": "Amsterdam", "lat": 52.37, "lon": 4.89,
#  "asn": 64496, "as_org": "Example Hosting"}
```

- **Never raises.** Invalid, private and reserved IPs, unknown IPs, and a
  missing or corrupt database all give `None` for the affected fields. The
  parser can call it on attacker-supplied input without a try/except.
- Text fields are cut to 256 characters, and every field is type-checked.
- The databases come from the GeoIP bucket (`HP_GEO_BUCKET`), are cached in
  `/tmp/hp-geo`, and are re-fetched when they're a day old.

## The vendored maxminddb

`maxminddb` 3.3.0 (Apache-2.0, `maxminddb-3.3.0.dist-info/licenses/LICENSE`),
copied unchanged from its wheel, **without** the optional C extension. The
pure-Python reader needs no build step, so the layer is just a zip of this
folder. The `dist-info` folder is there because `maxminddb` reads its own
version from it on import.

To upgrade it: `pip install maxminddb==<version>` in a virtual environment,
then copy `maxminddb/*.py`, `py.typed`, and `METADATA`, `top_level.txt` and
`licenses/LICENSE` from its `dist-info`, leaving out `extension.*` and
`RECORD`. Run the tests.

## Tests

From the repo root, in a virtual environment with `pytest`, `moto[s3,ssm]`
and `boto3`:

```sh
python -m pytest services/geo services/geoip-update
```

Test data uses only the documentation range `203.0.113.0/24`.
