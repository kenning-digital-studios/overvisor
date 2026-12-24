# overvisor-api (LIVE-01): fixed read-only routes over the Proxmox VE API. Built on the Docker host by docker
# compose. Runs as uid/gid 10098 (the owner of /etc/overvisor/pve/token), read-only root, no capabilities.
#
# Official python:3.13-slim: Python 3.13.18 on Debian trixie. Index digest read
# from the Docker Hub registry (linux/amd64 manifest sha256:e123d49d…2168d). Bump deliberately.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ARG APP_VERSION=""
ARG GIT_REF=""
LABEL org.opencontainers.image.title="overvisor-api" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${GIT_REF}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_VERSION="${APP_VERSION}" \
    GIT_REF="${GIT_REF}"

# Debian security fixes published after the base image (as the app image's apk upgrade).
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/*

WORKDIR /srv
COPY requirements.txt ./
# Every package pinned with its sha256 (pip-compile --generate-hashes); --no-deps: nothing outside the lock.
RUN pip install --require-hashes --no-deps -r requirements.txt \
 && groupadd --system --gid 10098 overvisor \
 && useradd --system --uid 10098 --gid 10098 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin overvisor
# pip is not needed at runtime. Its vendored urllib3 2.7.0 and setuptools 70.3.0 were the image's only
# fixable scanner findings (CVE-2026-97687, CVE-2025-47273; nothing in requirements.txt uses either).
RUN python -m pip uninstall -y pip
COPY app/ ./app/
RUN python -m compileall -q app
# From the repository root (docker-compose.yml, additional_contexts): this image's own context is api/.
COPY --from=root LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/licenses/overvisor/

USER 10098:10098
EXPOSE 8000
# Liveness only (the process answers). /api/v1/meta is the deep check (docs/DEPLOY.md).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]
# --no-proxy-headers: the client address is the TCP peer, never an X-Forwarded-For (the gate check relies on it).
ENTRYPOINT ["python", "-m", "uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
            "--no-proxy-headers", "--no-server-header", "--no-access-log", "--no-date-header", "--workers", "1"]
# DEPLOY-01: the deploy run that built this image (scripts/deploy.sh checks it, with the revision label, before `up`:
# an image left over from an earlier build cannot pass). Last, so a new run id changes no layer, only the label.
ARG DEPLOY_RUN_ID=""
LABEL org.overvisor.deploy-run="${DEPLOY_RUN_ID}"
