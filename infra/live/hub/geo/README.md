# infra/live/hub/geo

GeoLite2 lookups for the pipeline (Member 2's Day-4 task, "GeoLite2 module and
Lambda layer, used by the parser"). Owned by @ArhamKhalid1. Applied by CI,
like every stack under `infra/live/`.

| Resource | What it is |
|---|---|
| Layer `hp-geo` | `import hp_geo` ([`services/geo`](../../../../services/geo/README.md)): the lookup module plus the pure-Python `maxminddb` reader. No databases |
| Bucket `hp-geoip-<suffix>` | The latest `geoip/GeoLite2-City.mmdb` and `geoip/GeoLite2-ASN.mmdb`. Private, SSE-S3, HTTPS only |
| Lambda `hp-geoip-update` | Downloads both databases from MaxMind, checks them, and uploads them to the bucket ([`services/geoip-update`](../../../../services/geoip-update/handler.py)) |
| Schedule `hp-geoip-update-weekly` | Runs it every Wednesday 06:00 UTC |

## Why the databases aren't in the layer or the repo

- **License:** GeoLite2 may not be redistributed, and this repo is public.
- **No secrets in CI:** the MaxMind key stays in Parameter Store. Only the
  updater reads it, at run time. Terraform and CI only know its *name*.
- **Fresh data:** MaxMind updates GeoLite2 twice a week. The bucket gets the
  new files weekly, and readers fetch them again once their copy is a day old.
  Republishing a layer would need a deploy each time.
- **Size:** City is about 60 MB unpacked. The layer stays under 100 KB.

## Setup after the first apply (once)

1. The MaxMind values reach Parameter Store through the approved deploy
   ([ADR-0005](../../../../docs/adr/0005-hub-secrets-same-route.md)): Member 2
   sends them privately to the repo admin, who stores them as the `prod`
   secrets `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY`. The next deploy
   writes them to `/hp/geoip/account-id` and `/hp/geoip/license-key`. Never
   commit them, and nobody types them into the console.
2. Run the updater once, rather than waiting for Wednesday: in the console,
   Lambda → `hp-geoip-update` → **Test** with `{}`, or
   `aws lambda invoke --function-name hp-geoip-update out.json`. The result
   lists both editions. HTTP 401 from MaxMind means the account ID and key
   don't match; fix the secret, redeploy, and run it again.

Done on 2026-12-04: the first run downloaded both editions.

Until then, `hp_geo.lookup()` returns empty geo fields; it never fails.

## Using it from a Lambda (the parser, Member 1)

Read this stack's outputs with `terraform_remote_state`
(key `infra/live/hub/geo/terraform.tfstate`), then:

| Setting | Value |
|---|---|
| `layers` | `[geo_layer_arn]` (runtime `python3.13`, `arm64`) |
| Environment | `HP_GEO_BUCKET = geoip_bucket_name`, optionally `HP_GEO_PREFIX = geoip_prefix` |
| IAM | `s3:GetObject` on `"${geoip_bucket_arn}/geoip/*"` |
| Memory and disk | City is about 60 MB in `/tmp` and is memory-mapped: 256 MB of memory and the default 512 MB of `/tmp` are enough |

```python
import hp_geo

geo = hp_geo.lookup(src_ip)  # the "geo" field of an hp-sessions item
```

The first lookup in a cold Lambda downloads both files (about 70 MB, around a
second inside us-east-1). Later lookups are local and take microseconds.

## Cost

Next to nothing: a few cents of S3 storage, one weekly Lambda run of about a
minute, and S3 GETs when a Lambda starts cold. MaxMind allows 30 downloads a
day; the updater makes 4 a week.
