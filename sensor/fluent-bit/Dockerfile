# Fluent Bit: ships Cowrie's JSON log, line by line, to the hub's raw bucket.
#
# Pinned by digest (the multi-arch index), the normal image, not -debug (no
# shell). Sensors are t3.micro (x86), so build with `--platform linux/amd64`.
#
# Tag:    fluent/fluent-bit:5.2.1 (2026-11-24; plan.md needs >= 4.2)
# Lookup: docker buildx imagetools inspect fluent/fluent-bit:5.2.1
FROM fluent/fluent-bit:5.2.1@sha256:8db4e4fc1009fd6dabac7e6a3366ad006ca0c3a140ea938db79044d52964943d

COPY --chown=0:0 --chmod=0444 fluent-bit.yaml fluent-bit.local.yaml /fluent-bit/etc/

# State dir: tail offsets DB, filesystem buffer and the S3 upload buffer.
# Created here, owned by the runtime user, so a fresh volume mounted on it
# inherits that owner. The image has no shell to mkdir with, hence the
# heredoc COPY (supported by Docker's built-in BuildKit frontend, so no
# `# syntax=` line pulling an unpinned frontend image).
COPY --chown=65534:65534 <<EOF /fluent-bit/state/.keep
EOF

# The upstream image runs as root. Nothing here needs root: the Cowrie log
# is world-readable (Cowrie writes it 0664) and mounted read-only.
USER 65534:65534

ENTRYPOINT ["/fluent-bit/bin/fluent-bit"]
CMD ["-c", "/fluent-bit/etc/fluent-bit.yaml"]
