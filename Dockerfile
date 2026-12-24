# overvisor: the console as static files behind nginx (DEP-01), reading live data through overvisor-api (LIVE-01).
# Built on the Docker host.   scripts/build-env.sh && docker compose build      (docs/DEPLOY.md)

# ---- build stage (nothing of it ships in the served image) ----
# node:22-alpine (Node 22.24.0), index digest from the Docker Hub registry.
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS build
WORKDIR /src
COPY package.json package-lock.json ./
# Playwright's browsers are for the tests; the image build does not need them.
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
RUN npm ci --no-audit --no-fund
COPY . .
# Build stamp. There is no .git in the build context, so vite.config.js takes these when they are well formed:
#   APP_VERSION  CalVer YYYY.MM.DD-N (scripts/build-env.sh, same rule as the footer); otherwise today's date, build 1
#   GIT_REF      the full commit the image is built from (shown in /healthz and as the footer's commit)
ARG APP_VERSION=""
ARG GIT_REF=""
# The data adapter (LIVE-01): pve reads the live cluster through /api/. No fixture data is in a pve bundle:
# scripts/check-bundle.mjs fails the build if any is, and fixtures/ is not even in the build context (.dockerignore).
ARG VITE_ADAPTER=pve
RUN VITE_ADAPTER="$VITE_ADAPTER" APP_VERSION="$APP_VERSION" GIT_REF="$GIT_REF" npm run build \
 && test -s dist/index.html && test -s dist/healthz.json && cat dist/healthz.json \
 && node scripts/check-bundle.mjs dist

# ---- runtime stage ----
# Official nginx:1.30.9-alpine (nginx 1.30.9, the patched 1.30 stable: fixes CVE-2026-132779 from 1.30.8 and
# CVE-2026-137663, -141128, -141132, -141133, -141135, -141138, all of which affect 1.30.7).
# Index digest read from the Docker Hub registry. Bump deliberately.
# Runs as the image's non-root nginx user (uid 101) on 8080, with deploy/nginx-main.conf (pid and temp in /tmp).
FROM nginx:1.30.9-alpine@sha256:f4d899d80aace5e118306956588eb256be0a1bcac97058d98e4788cd1c9082d5
ARG APP_VERSION=""
ARG GIT_REF=""
LABEL org.opencontainers.image.title="overvisor" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${GIT_REF}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
# Alpine security fixes published after the base image.
USER root
RUN apk upgrade --no-cache
COPY deploy/nginx-main.conf /etc/nginx/nginx.conf
COPY deploy/nginx-container.conf /etc/nginx/conf.d/default.conf
# /api/ answers only oauth2-proxy's gate address (docker-compose.yml passes OVERVISOR_GATE_PROXY_IP from .env).
ARG OVERVISOR_GATE_PROXY_IP=172.31.255.2
RUN echo "$OVERVISOR_GATE_PROXY_IP" | grep -Eqx '(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])([.](25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}' \
 && sed -i "s/__OVERVISOR_GATE_PROXY_IP__/$OVERVISOR_GATE_PROXY_IP/g" /etc/nginx/conf.d/default.conf \
 && ! grep -q '__OVERVISOR_' /etc/nginx/conf.d/default.conf \
 && grep -qF "allow $OVERVISOR_GATE_PROXY_IP;" /etc/nginx/conf.d/default.conf
COPY deploy/nginx-security-headers.conf /etc/nginx/snippets/overvisor-security-headers.conf
COPY --from=build /src/dist/ /usr/share/nginx/html/
COPY LICENSE NOTICE THIRD_PARTY_LICENSES.md /usr/share/licenses/overvisor/
# uid/gid 101 is the image's nginx user. It owns nothing it can write to except the tmpfs paths.
USER 101:101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
# nginx directly, not the image's /docker-entrypoint.sh: its scripts edit files under /etc/nginx (read-only here) and
# none of them is wanted (IPv6 listen rewrite, envsubst templates, worker autotune).
ENTRYPOINT ["nginx"]
CMD ["-g", "daemon off;"]
# DEPLOY-01: the deploy run that built this image (scripts/deploy.sh checks it, with the revision label, before `up`:
# an image left over from an earlier build cannot pass). Last, so a new run id changes no layer, only the label.
ARG DEPLOY_RUN_ID=""
LABEL org.overvisor.deploy-run="${DEPLOY_RUN_ID}"
