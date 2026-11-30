# infra/live/hub/ecr

The hub's private container registry: one ECR repository per image
([ADR-0003](../../../../docs/adr/0003-container-images-scan-before-credentials.md)).
Applied by CI, like every stack under `infra/live/`.

| Repository | Image | Who pulls it |
|---|---|---|
| `hp-cowrie` | `sensor/cowrie` | The sensors in B and C |
| `hp-fluent-bit` | `sensor/fluent-bit` | The sensors in B and C |

- **Tags are immutable** and look like `tree-<12 hex characters>`, the start of git's
  hash of the image's folder. CI computes the same tag at plan and apply time,
  and passes it to every stack as `var.image_tags`.
- **Only CI pushes,** with the push-only `gha-images` role, after the image is
  built and passes Trivy.
- **Kept small:** untagged images go after 1 day, and only the newest 20
  builds of each image are kept.

## For the sensor module (Day 3)

A sensor can pull the sensor images only if its instance role is named
**`hp-sensor-<region code>`** (`hp-sensor-use1`, `hp-sensor-euw1`,
`hp-sensor-aps1`). That role also needs this, in its own account:

- `ecr:GetAuthorizationToken` (no resource-level permissions, so `"*"`);
- `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` and
  `ecr:BatchCheckLayerAvailability` on
  `arn:aws:ecr:us-east-1:<hub account>:repository/hp-*`.

Log in to the hub's registry, even from eu-west-1 or ap-south-1, with
`aws ecr get-login-password --region us-east-1`.

## Adding an image

1. Add a folder with a `Dockerfile` (under `sensor/`, later `services/`).
2. Add the folder's name to `local.images` in `ecr.tf`, in a PR. Once it's
   merged and applied, the repository exists and CI can push to it.
