# Cowrie SSH honeypot, hardened config on top of the official image.
#
# Pinned by digest (the multi-arch index), so a re-pushed tag can't change
# what we run. The tag is in the comment for humans; the digest is what
# Docker uses. Sensors are t3.micro (x86), so build with
# `--platform linux/amd64`.
#
# Tag:    cowrie/cowrie:3.1.8 (2026-11-23; plan.md needs >= 3.1.5)
# Lookup: docker buildx imagetools inspect cowrie/cowrie:3.1.8
FROM cowrie/cowrie:3.1.8@sha256:115ed9b682dce64a112d6185dcd64c94969599e5b63f13c3e85927a9b2f0292f

# Only the settings we change. Cowrie loads its bundled cowrie.cfg.dist
# first, then this file on top (src/cowrie/core/config.py).
# Persona values are NOT in this file: they come from COWRIE_* env vars at
# run time (see ../persona/persona.env.example).
COPY --chown=0:0 --chmod=0444 cowrie.cfg /cowrie/cowrie-git/etc/cowrie.cfg

# The base image already runs as the unprivileged cowrie user (uid 999).
# Restated so this file shows it, and so nothing above can leave us as root.
USER 999:999
