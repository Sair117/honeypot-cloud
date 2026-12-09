# hp-grafana: Grafana with the Infinity plugin, the hp-api datasource and the
# dashboards built in (README.md). The k3s nodes are t3.small (x86), so CI
# builds `--platform linux/amd64`.

# Stage 1: the Infinity plugin, checked against a pinned SHA-256. Only the
# unpacked plugin leaves this stage.
#
# Tag:    python:3.13-slim = Python 3.13.18 (built 2026-11-24), the same base
#         as hp-api
# Lookup: docker buildx imagetools inspect public.ecr.aws/docker/library/python:3.13-slim
FROM public.ecr.aws/docker/library/python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS plugins

# yesoreyeram-infinity-datasource 4.1.9 (2026-12-08), linux-amd64 package.
# README.md says how to update it.
ARG INFINITY_VERSION=4.1.9
ARG INFINITY_SHA256=b7d9e7219e26f655c9b03dc19c3d58bd2c4243c5b603956dab34c1c299c3cbe4

COPY fetch_plugin.py /fetch_plugin.py
RUN python /fetch_plugin.py yesoreyeram-infinity-datasource \
      "$INFINITY_VERSION" "$INFINITY_SHA256" /plugins

# Stage 2: Grafana OSS, distroless (no shell, no package manager) and slim
# (without the bundled datasources we don't use: Prometheus, Loki,
# CloudWatch, ...), pinned by digest (the multi-arch index).
#
# Tag:    grafana/grafana:13.4.0-distroless-slim (2026-12-08)
# Lookup: docker buildx imagetools inspect grafana/grafana:13.4.0-distroless-slim
FROM grafana/grafana:13.4.0-distroless-slim@sha256:0f5bd28fe40d19592a66e501317e5b542e8d73a93edb69f78e84127ffd991fcc

# Plugins live outside /var/lib/grafana, which Kubernetes replaces with an
# empty volume. The base image sets this variable to that folder, and a
# variable beats grafana.ini, so it's set here.
ENV GF_PATHS_PLUGINS=/usr/share/grafana/hp-plugins

# All owned by root and read-only to Grafana's user.
COPY --from=plugins /plugins/ /usr/share/grafana/hp-plugins/
COPY grafana.ini /etc/grafana/grafana.ini
COPY provisioning/datasources/ /etc/grafana/provisioning/datasources/
COPY provisioning/dashboards/ /etc/grafana/provisioning/dashboards/
COPY dashboards/ /etc/grafana/dashboards/

# Not root, and the UID the Helm chart runs it as. The chart also makes the
# root filesystem read-only and drops every capability.
USER 10472:10472
EXPOSE 3000
