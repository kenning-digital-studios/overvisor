# SPDX-License-Identifier: AGPL-3.0-or-later
"""Settings from the environment and site.json (app/site.py). Everything is checked at start; a missing or bad value
stops the process with a message naming it. No default here is a fact about one deployment (GEN-01): the Entra IDs, the
public origin, the clusters and the tag meanings always come from the deployment's own configuration."""

from __future__ import annotations

import os
import re
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .site import DEFAULT_FILE as SITE_FILE, Site, SiteError, load_site

TOKEN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+\Z")
IPV4_RE = re.compile(r"^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\Z")
CALVER_RE = re.compile(r"^\d{4}\.\d{2}\.\d{2}-[1-9]\d*\Z")
REF_RE = re.compile(r"^[0-9a-f]{40}\Z")
GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
GATE_APP_IP = "172.31.255.3"  # the app container on the compose file's own `gate` network (docker-compose.yml)
# A host name: labels of letters, digits and inner hyphens. The name of ORIGIN also becomes the session cookie's domain.
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ORIGIN_RE = re.compile(rf"^https://(?=[a-z0-9.-]{{1,253}}(?::|\Z)){LABEL}(?:\.{LABEL})*(?::([0-9]{{1,5}}))?\Z")
DOMAIN_RE = re.compile(rf"^(?=.{{1,253}}\Z){LABEL}(?:\.{LABEL})+\Z")


class ConfigError(Exception):
    """A setting is missing or malformed. The message never contains the token secret."""


@dataclass(frozen=True)
class Settings:
    endpoints: tuple[str, ...]
    token_id: str
    token_file: str = "/run/secrets/pve_token"
    ca_file: str = "/run/secrets/pve-root-ca.pem"
    app_ip: str = GATE_APP_IP
    version: str = ""
    ref: str = ""
    connect_timeout: float = 3.0
    read_timeout: float = 10.0
    penalty_seconds: float = 60.0
    stale_seconds: float = 60.0
    # Which client addresses may call /healthz (the container's own healthcheck) besides the app container.
    health_ips: frozenset[str] = field(default_factory=lambda: frozenset({"127.0.0.1"}))
    # ACT-01: who may call. Entra ID token (signature, issuer, audience, lifetime) and two group object IDs.
    tenant_id: str = ""
    client_id: str = ""  # the app registration's appId = the ID token's aud
    view_group: str = ""  # overvisor-users
    admin_group: str = ""  # overvisor-admins
    origin: str = ""  # the only Origin a write may carry
    # ACT-01: the write path. A missing ops token file is not an error: writes answer 503, reads go on.
    ops_token_id: str = "overvisor-ops@pve!console"
    ops_token_file: str = "/run/secrets/pve_ops_token"
    audit_dir: str = "/var/lib/overvisor-api/audit"
    writes_per_minute: int = 30
    # OPS-01: an Alertmanager's …/api/v2/alerts, read only. Empty: no alerts.
    alerts_url: str = ""
    # PROV-01: per-user state (saved SSH public keys) and the deploy jobs, on a persistent volume like the audit log.
    state_dir: str = "/var/lib/overvisor-api/state"
    job_poll_seconds: float = 2.0  # how often a running job reads its current Proxmox task's status
    job_task_timeout: float = 7200.0  # a task still running after this is left alone and the job stops (2 h)
    ha_start_timeout: float = 300.0  # deploy with HA: how long to wait for the HA manager's start task to appear (5 min)
    # N1-01 §D: how often each cluster's HA manager imbalance is sampled for the Balance panel (one HA round). 0: never
    # (the default for hand-built Settings, so tests drive the sampler themselves); load_settings() sets one round.
    balance_sample_seconds: float = 0.0
    # GEN-01: the deployment's policy (site.json): tag meanings, display name, time zone, …
    site: Site = Site()
    # The one cluster of a deployment without clusters.json (app/clusters.py from_settings); its id has no default.
    cluster_id: str = ""
    cluster_name: str = ""  # empty: the id
    cluster_site: str = ""


def parse_endpoints(raw: str) -> tuple[str, ...]:
    """`https://host:port` entries, comma separated. https only, no path, query, user info or fragment."""
    out = []
    for item in (s.strip() for s in raw.split(",")):
        if not item:
            continue
        u = urlsplit(item)
        if u.scheme != "https" or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username or u.password:
            raise ConfigError(f"PVE_ENDPOINTS: not an https://host:port endpoint: {item!r}")
        port = u.port or 8006
        out.append(f"https://{u.hostname}:{port}")
    if not out:
        raise ConfigError("PVE_ENDPOINTS is empty")
    if len(set(out)) != len(out):
        raise ConfigError("PVE_ENDPOINTS lists an endpoint twice")
    return tuple(out)


def _site_or_env(env, var: str, in_site: str | None, what: str) -> str:
    """One value that may be set in the environment, in site.json, or in both when they agree. Neither: an error."""
    from_env, from_site = (env.get(var) or "").strip(), (in_site or "").strip()
    if from_env and from_site and from_env.lower().rstrip("/") != from_site.lower().rstrip("/"):
        raise ConfigError(f"{var} and site.json's {what} differ: set it in one place")
    if not (from_env or from_site):
        raise ConfigError(f"{var} is not set (nor {what} in site.json)")
    return from_env or from_site


def check_origin(origin: str) -> None:
    m = ORIGIN_RE.fullmatch(origin)
    if not m or (m[1] and not 1 <= int(m[1]) <= 65535):
        raise ConfigError("OVERVISOR_ORIGIN must look like https://host: a host name of letters, digits, dots and inner "
                          "hyphens (docker-compose.yml makes it of OVERVISOR_PUBLIC_HOST in .env)")


def check_signin_domains(value: str) -> None:
    """The e-mail domains oauth2-proxy lets sign in. The API does not use them; it refuses to start with a value that
    would let everybody of the tenant's guests in ("*" is every address) or that names no domain."""
    if not all(DOMAIN_RE.fullmatch(d.strip().lower()) for d in value.split(",")):
        raise ConfigError("OVERVISOR_SIGNIN_DOMAINS must be e-mail domains separated by commas, like example.com")


def load_settings(env: os._Environ | dict = os.environ) -> Settings:
    try:
        site = load_site(env.get("OVERVISOR_SITE_FILE") or SITE_FILE)
    except SiteError as e:
        raise ConfigError(str(e)) from None
    # The PVE_* lines describe the one cluster of a deployment without clusters.json; with a registry they are unused.
    from .clusters import registry_text
    single = not registry_text(env)[0].strip()
    token_id = env.get("PVE_TOKEN_ID", "") if single else ""
    if single and not TOKEN_ID_RE.fullmatch(token_id):
        raise ConfigError("PVE_TOKEN_ID must look like user@realm!tokenname")
    app_ip = env.get("OVERVISOR_GATE_APP_IP", GATE_APP_IP)
    if not IPV4_RE.fullmatch(app_ip):
        raise ConfigError("OVERVISOR_GATE_APP_IP is not an IPv4 address")
    version = env.get("APP_VERSION", "")
    ref = env.get("GIT_REF", "")
    ids = {}
    for var, key in (("OVERVISOR_TENANT_ID", "tenant_id"), ("OVERVISOR_CLIENT_ID", "client_id"),
                     ("OVERVISOR_VIEW_GROUP", "view_group"), ("OVERVISOR_ADMIN_GROUP", "admin_group")):
        value = _site_or_env(env, var, site.sign_in.get(key), f"sign_in.{key}").lower()
        if not GUID_RE.fullmatch(value):
            raise ConfigError(f"{var} must be an Entra object ID (a GUID)")
        ids[key] = value
    if ids["view_group"] == ids["admin_group"]:
        raise ConfigError("OVERVISOR_VIEW_GROUP and OVERVISOR_ADMIN_GROUP must be different groups")
    origin = _site_or_env(env, "OVERVISOR_ORIGIN", site.origin, "origin").rstrip("/")
    check_origin(origin)
    if "OVERVISOR_SIGNIN_DOMAINS" in env:  # docker-compose.yml always passes it
        check_signin_domains(env["OVERVISOR_SIGNIN_DOMAINS"])
    ops_token_id = env.get("PVE_OPS_TOKEN_ID", "overvisor-ops@pve!console")
    if not TOKEN_ID_RE.fullmatch(ops_token_id):
        raise ConfigError("PVE_OPS_TOKEN_ID must look like user@realm!tokenname")
    if ops_token_id == token_id:
        raise ConfigError("PVE_OPS_TOKEN_ID must not be the read token (two tokens, two blast radii)")
    from .alerts import check_alerts_url
    # The environment wins when it has the variable at all, so an empty one turns alerts off; in neither place: off.
    alerts_url = env.get("OVERVISOR_ALERTS_URL", site.alerts_url or "").strip()
    try:
        check_alerts_url(alerts_url)
    except ValueError as e:
        raise ConfigError(str(e)) from None
    return Settings(
        alerts_url=alerts_url,
        endpoints=parse_endpoints(env.get("PVE_ENDPOINTS", "")) if single else (),
        token_id=token_id,
        token_file=env.get("PVE_TOKEN_FILE", "/run/secrets/pve_token"),
        ca_file=env.get("PVE_CA_FILE", "/run/secrets/pve-root-ca.pem"),
        app_ip=app_ip,
        version=version if CALVER_RE.fullmatch(version) else "",
        ref=ref if REF_RE.fullmatch(ref) else "",
        origin=origin,
        ops_token_id=ops_token_id,
        ops_token_file=env.get("PVE_OPS_TOKEN_FILE", "/run/secrets/pve_ops_token"),
        audit_dir=env.get("OVERVISOR_AUDIT_DIR", "/var/lib/overvisor-api/audit"),
        state_dir=env.get("OVERVISOR_STATE_DIR", "/var/lib/overvisor-api/state"),
        balance_sample_seconds=10.0,
        site=site,
        cluster_id=env.get("OVERVISOR_CLUSTER_ID", "") if single else "",
        cluster_name=env.get("OVERVISOR_CLUSTER_NAME", "") if single else "",
        cluster_site=env.get("OVERVISOR_SITE", "") if single else "",
        **ids,
    )


def read_token(path: str) -> str:
    """The raw token secret, read once at start. Errors name the file, never its content."""
    try:
        secret = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read the token file {path} ({type(e).__name__})") from None
    if not secret or len(secret) > 128 or not re.fullmatch(r"[A-Za-z0-9._~-]+", secret):
        raise ConfigError(f"the token file {path} does not hold a token secret")
    return secret


def read_ops_token(path: str) -> str | None:
    """The write token's secret, or None when it is not there (the API then runs read-only: writes answer 503).

    Unlike the read token, a missing or unusable file does not stop the process. The reason is logged by the caller,
    never the content.
    """
    try:
        return read_token(path)
    except ConfigError:
        return None


def tls_context(ca_file: str) -> ssl.SSLContext:
    """Verify the cluster's certificates against its own CA, always: CERT_REQUIRED and hostname checks stay on.

    There is deliberately no switch to turn this off (LIVE-01; tests/test_static.py fails the build if one appears).
    """
    try:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    except (OSError, ssl.SSLError) as e:
        raise ConfigError(f"cannot load the CA file {ca_file} ({type(e).__name__})") from None
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    return ctx
