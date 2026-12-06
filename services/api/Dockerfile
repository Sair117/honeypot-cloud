# hp-api: the read-only API Grafana reads (README.md).
#
# Python 3.13 slim, from AWS's public mirror of Docker Hub's official images
# (no Docker Hub pull limits), pinned by digest (the multi-arch index). The
# k3s nodes are t3.small (x86), so CI builds `--platform linux/amd64`.
#
# Tag:    python:3.13-slim = Python 3.13.18 (built 2026-11-24)
# Lookup: docker buildx imagetools inspect public.ecr.aws/docker/library/python:3.13-slim
FROM public.ecr.aws/docker/library/python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

# Debian's security fixes released since the base image was built (it was
# built on the date above; e.g. OpenSSL 3.5.10). The scan checks the result.
RUN apt-get update \
 && apt-get upgrade --yes --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv

# Every package pinned with its hash (requirements.in says how to update).
# pip itself isn't needed at run time, so it goes: one less thing to patch.
COPY requirements.txt ./
RUN python -m pip install --no-input --require-hashes -r requirements.txt \
 && python -m pip uninstall --yes pip

# Owned by root, so the runtime user can read the code but not change it.
COPY app/ app/

# Not root. Kubernetes also runs it with a read-only root filesystem and no
# capabilities (the Helm chart): it writes nothing.
USER 10001:10001
EXPOSE 8000

# 0.0.0.0 inside the pod only: the Service is ClusterIP, never public.
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
