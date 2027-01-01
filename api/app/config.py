# SPDX-License-Identifier: AGPL-3.0-or-later
"""Settings from the environment and site.json (app/site.py). Everything is checked at start; a missing or bad value
stops the process with a message naming it. No default here is a fact about one deployment (GEN-01): the sign-in ids, the
public origin, the clusters and the tag meanings always come from the deployment's own configuration."""

from __future__ import annotations

import logging
import os
import re
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .site import DEFAULT_FILE as SITE_FILE, Site, SiteError, load_site

log = logging.getLogger("overvisor.pve")  # stderr, next to the other operational warnings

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
# OIDC-01. No comma, quote, $, # or backslash in a group: .env, compose and oauth2-proxy's list each read one as syntax,
# and the gate would then look for another group than the API.
GROUP_RE = re.compile(r"""^(?! )[^\x00-\x1f\x7f-\x9f,"'$#\\`]{1,200}(?<! )\Z""")
CLIENT_ID_RE = re.compile(r"""^[A-Za-z0-9._~:/@+-]{1,255}\Z""")
CLAIM_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,127}\Z")
SCOPES_RE = re.compile(r"^[A-Za-z0-9_.:/-]+(?: [A-Za-z0-9_.:/-]+)*\Z")
PROVIDER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,40}\Z")
REFRESH_RE = re.compile(r"^([1-9][0-9]?)m\Z")
ISSUER_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._~%-]+)*/?\Z")
MICROSOFT_RE = re.compile(r"(?:^|\.)(?:microsoftonline\.(?:com|us|de)|microsoftonline\.cn|windows\.net|chinacloudapi\.cn|ciamlogin\.com|b2clogin\.com)\Z")
# Issuers that stand for "any Microsoft account": the three names, and the tenant that personal accounts are in.
ANY_TENANT = {"common", "organizations", "consumers", "9188040d-6c67-4c5b-b112-36a304b66dad"}
EMAIL_LINE_RE = re.compile(rf"^([a-z0-9!#$%&'*+/=?^_`{{|}}~.-]{{1,64}}@(?=.{{1,253}},){LABEL}(?:\.{LABEL})+), *(viewer|admin)\Z", re.I)
MAX_EMAILS_FILE = 256 * 1024
EMAILS_WHERE = "the list emails.csv in OVERVISOR_SIGNIN_EMAILS_DIR"
# What only OVERVISOR_SIGNIN=oidc has. Set together with Entra it would do nothing, or worse, look as if it did.
OIDC_ONLY = ("OVERVISOR_OIDC_ISSUER", "OVERVISOR_OIDC_NAME", "OVERVISOR_OIDC_SCOPES", "OVERVISOR_OIDC_GROUPS_CLAIM",
             "OVERVISOR_OIDC_CA_FILE", "OVERVISOR_OIDC_REFRESH",
             "OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED", "OVERVISOR_SIGNIN_EMAILS_FILE")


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
    # OIDC-01: "entra" or "oidc", one provider per installation (app/auth.py: Verifier, OidcVerifier).
    signin: str = "entra"
    oidc_issuer: str = ""
    oidc_name: str = "OpenID Connect"  # the provider's name, for texts
    oidc_groups_claim: str = "groups"
    oidc_ca_file: str = ""  # empty: the public CAs
    signin_emails_file: str = ""
    accept_missing_email_verified: bool = False
    # ACT-01: who may call. Entra ID token (signature, issuer, audience, lifetime) and two group object IDs; with oidc
    # the client id is the provider's, and the groups are names, or empty with a list of e-mail addresses.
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
    # A fresh sign-in before risky changes. app/freshsignin.py judges these three: a mistake refuses those changes and does not stop the API.
    step_up: str = "off"
    step_up_context: str = ""
    step_up_secret_file: str = "/run/secrets/signin_client_secret"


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


def _site_or_env(env, var: str, in_site: str | None, what: str, *, exact: bool = False, optional: bool = False) -> str:
    """One value that may be set in the environment, in site.json, or in both when they agree. Neither: an error, or
    empty when `optional`. `exact`: capitals count (a group's name at an OpenID Connect provider)."""
    from_env, from_site = (env.get(var) or "").strip(), (in_site or "").strip()
    same = from_env == from_site if exact else from_env.lower().rstrip("/") == from_site.lower().rstrip("/")
    if from_env and from_site and not same:
        raise ConfigError(f"{var} and site.json's {what} differ: set it in one place")
    if not (from_env or from_site or optional):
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


def check_issuer(issuer: str) -> None:
    """Compared letter by letter with the provider's own word for it, so only the form is checked here."""
    from .auth import https_url
    u = urlsplit(issuer) if https_url(issuer) else None
    if u is None or u.query or "?" in issuer or not ISSUER_PATH_RE.fullmatch(u.path):
        raise ConfigError("OVERVISOR_OIDC_ISSUER must be the provider's https:// address, without ? or #, exactly as its "
                          "/.well-known/openid-configuration writes it under \"issuer\"")
    if MICROSOFT_RE.search((u.hostname or "").rstrip(".")) and ANY_TENANT & set(u.path.lower().split("/")):
        raise ConfigError("OVERVISOR_OIDC_ISSUER stands for every Microsoft account (common, organizations, consumers): "
                          "use OVERVISOR_SIGNIN=entra with your own tenant")


def _emails_bytes(path: str) -> bytes:
    try:
        with Path(path).open("rb") as f:
            return f.read(MAX_EMAILS_FILE + 1)
    except OSError as e:
        raise ConfigError(f"cannot read {EMAILS_WHERE} ({type(e).__name__})") from None


def read_emails(path: str) -> tuple[frozenset[str], frozenset[str]]:
    return parse_emails(_emails_bytes(path))


class EmailList:
    """The list as it is now. The file is read for every token (it is small) and parsed when its bytes differ, so taking a
    person off it, or making an admin a viewer, counts from the next request, however the file was written. A list that
    cannot be read or has a mistake lets nobody in; the log says so once."""

    def __init__(self, path: str):
        self.path = path
        self._seen: bytes | str | None = None  # what was read last: the bytes, or why they could not be read
        self._people: tuple[frozenset[str], frozenset[str]] | None = None

    def __call__(self) -> tuple[frozenset[str], frozenset[str]] | None:
        try:
            seen: bytes | str = _emails_bytes(self.path)
        except ConfigError as e:
            seen = str(e)
        if seen == self._seen:
            return self._people
        first, self._seen, self._people = self._seen is None, seen, None
        try:
            if isinstance(seen, str):
                raise ConfigError(seen)
            self._people = parse_emails(seen)
        except ConfigError as e:
            log.warning("nobody can use Overvisor until this is corrected: %s", e)
            return None
        if not first:
            log.warning("the list of people who may sign in has changed: %d address(es), %d of them admins",
                        len(self._people[0]), len(self._people[1]))
        return self._people


def parse_emails(raw: bytes) -> tuple[frozenset[str], frozenset[str]]:
    """(viewers, admins) from the e-mail list: one `address,viewer` or `address,admin` per line, # for a comment line.
    oauth2-proxy reads the same file (as CSV, its first column), so the format is narrow enough to mean the same to both."""
    where = EMAILS_WHERE
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ConfigError(f"{where} holds a character that is not ASCII") from None
    if len(raw) > MAX_EMAILS_FILE:
        raise ConfigError(f"{where} is larger than {MAX_EMAILS_FILE // 1024} KB")
    found: dict[str, str] = {}
    for n, line in enumerate(text.split("\n"), 1):
        line = line.removesuffix("\r")
        if not line or line.startswith("#"):
            continue
        m = EMAIL_LINE_RE.fullmatch(line)
        if not m:
            raise ConfigError(f"{where}, line {n}: must be address,viewer or address,admin")
        if m[1].lower() in found:
            raise ConfigError(f"{where}, line {n}: this address is there twice")
        found[m[1].lower()] = m[2].lower()
    if not found:
        raise ConfigError(f"{where} names nobody")
    return (frozenset(found), frozenset(a for a, role in found.items() if role == "admin"))


def _entra_signin(env, site: Site) -> dict:
    for var in OIDC_ONLY:
        if (env.get(var) or "").strip():
            shown = var.replace("EMAILS_FILE", "EMAILS_DIR")  # its name in .env
            raise ConfigError(f"{shown} is set, but OVERVISOR_SIGNIN is entra: remove it, or set OVERVISOR_SIGNIN=oidc")
    if (env.get("OVERVISOR_ENTRA_SIGNIN_CLAIM") or "email").strip() not in ("email", "preferred_username"):
        raise ConfigError("OVERVISOR_ENTRA_SIGNIN_CLAIM must be email or preferred_username")
    ids = {}
    for var, key in (("OVERVISOR_TENANT_ID", "tenant_id"), ("OVERVISOR_CLIENT_ID", "client_id"),
                     ("OVERVISOR_VIEW_GROUP", "view_group"), ("OVERVISOR_ADMIN_GROUP", "admin_group")):
        value = _site_or_env(env, var, site.sign_in.get(key), f"sign_in.{key}").lower()
        if not GUID_RE.fullmatch(value):
            raise ConfigError(f"{var} must be an Entra object ID (a GUID)")
        ids[key] = value
    if ids["tenant_id"] in ANY_TENANT:
        raise ConfigError("OVERVISOR_TENANT_ID stands for every personal Microsoft account: use your own tenant's id")
    if ids["view_group"] == ids["admin_group"]:
        raise ConfigError("OVERVISOR_VIEW_GROUP and OVERVISOR_ADMIN_GROUP must be different groups")
    if "OVERVISOR_SIGNIN_DOMAINS" in env:  # with Entra, docker-compose.yml always passes it
        check_signin_domains(env["OVERVISOR_SIGNIN_DOMAINS"])
    return ids


def _oidc_signin(env, site: Site) -> dict:
    """OIDC-01. The names in the messages are the ones in .env (docker-compose.yml renames two for the API)."""
    def get(var: str, pattern: re.Pattern, what: str, default: str = "") -> str:
        value = (env.get(var) or "").strip()
        if value and not pattern.fullmatch(value):
            raise ConfigError(f"{var} must be {what}")
        return value or default

    for var, value in (("OVERVISOR_TENANT_ID", env.get("OVERVISOR_TENANT_ID") or site.sign_in.get("tenant_id")),
                       ("OVERVISOR_SIGNIN_DOMAINS", env.get("OVERVISOR_SIGNIN_DOMAINS")),
                       ("OVERVISOR_ENTRA_SIGNIN_CLAIM", env.get("OVERVISOR_ENTRA_SIGNIN_CLAIM"))):
        if (value or "").strip():
            raise ConfigError(f"{var} is set, but it is only for Entra and OVERVISOR_SIGNIN is oidc: remove it"
                              + (" (also from site.json's sign_in)" if var == "OVERVISOR_TENANT_ID" else ""))
    issuer = (env.get("OVERVISOR_OIDC_ISSUER") or "").strip()
    if not issuer:
        raise ConfigError("OVERVISOR_OIDC_ISSUER is not set: OVERVISOR_SIGNIN=oidc needs the provider's address")
    check_issuer(issuer)
    client_id = _site_or_env(env, "OVERVISOR_CLIENT_ID", site.sign_in.get("client_id"), "sign_in.client_id", exact=True)
    if not CLIENT_ID_RE.fullmatch(client_id):
        raise ConfigError("OVERVISOR_OAUTH2_CLIENT_ID holds a character that no client id has")
    refresh = get("OVERVISOR_OIDC_REFRESH", REFRESH_RE, "a number of minutes from 1m to 50m")
    if refresh and int(refresh[:-1]) > 50:
        raise ConfigError("OVERVISOR_OIDC_REFRESH must be a number of minutes from 1m to 50m")
    get("OVERVISOR_OIDC_SCOPES", SCOPES_RE, "scope names with one space between them")
    out = {"client_id": client_id, "oidc_issuer": issuer,
           "oidc_name": get("OVERVISOR_OIDC_NAME", PROVIDER_NAME_RE, "1-41 letters, digits, space . _ -", "OpenID Connect"),
           "oidc_groups_claim": get("OVERVISOR_OIDC_GROUPS_CLAIM", CLAIM_RE, "the name of a claim", "groups"),
           "oidc_ca_file": (env.get("OVERVISOR_OIDC_CA_FILE") or "").strip()}
    accept = (env.get("OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED") or "no").strip()
    if accept not in ("yes", "no"):
        raise ConfigError("OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED must be yes or no")
    view = _site_or_env(env, "OVERVISOR_VIEW_GROUP", site.sign_in.get("view_group"), "sign_in.view_group", exact=True, optional=True)
    admin = _site_or_env(env, "OVERVISOR_ADMIN_GROUP", site.sign_in.get("admin_group"), "sign_in.admin_group", exact=True, optional=True)
    emails = (env.get("OVERVISOR_SIGNIN_EMAILS_FILE") or "").strip()
    if emails and (view or admin):
        raise ConfigError("OVERVISOR_SIGNIN_EMAILS_DIR is set together with " +
                          ("OVERVISOR_OAUTH2_ALLOWED_GROUP" if view else "OVERVISOR_ADMIN_GROUP") +
                          ": say who may sign in with groups or with e-mail addresses, not both")
    if emails:
        if accept == "yes" and MICROSOFT_RE.search((urlsplit(issuer).hostname or "").rstrip(".")):
            raise ConfigError("OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED=yes is refused for a Microsoft issuer: anybody's home "
                              "organisation can set their address there. Use OVERVISOR_SIGNIN=entra with groups")
        read_emails(emails)  # a mistake stops the start; later ones let nobody in (EmailList)
        return {**out, "signin_emails_file": emails, "accept_missing_email_verified": accept == "yes"}
    if not (view or admin):
        raise ConfigError("nobody is named who may sign in: set OVERVISOR_OAUTH2_ALLOWED_GROUP and OVERVISOR_ADMIN_GROUP, or "
                          "OVERVISOR_SIGNIN_EMAILS_DIR. \"Everyone with an account at the provider\" is not possible")
    if accept == "yes":
        raise ConfigError("OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED is only for OVERVISOR_SIGNIN_EMAILS_DIR: with "
                          "groups an e-mail address decides nothing")
    for var, value in (("OVERVISOR_OAUTH2_ALLOWED_GROUP", view), ("OVERVISOR_ADMIN_GROUP", admin)):
        if not value:
            raise ConfigError(f"{var} is not set: both groups are needed")
        if not GROUP_RE.fullmatch(value):
            raise ConfigError(f"{var} must be one group's name, without a comma, quote, $, #, ` or backslash")
    if view == admin:
        raise ConfigError("OVERVISOR_OAUTH2_ALLOWED_GROUP and OVERVISOR_ADMIN_GROUP must be different groups")
    return {**out, "view_group": view, "admin_group": admin}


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
    signin = (env.get("OVERVISOR_SIGNIN") or "entra").strip()
    if signin not in ("entra", "oidc"):
        raise ConfigError("OVERVISOR_SIGNIN must be entra or oidc")
    who = {"signin": signin, **(_entra_signin if signin == "entra" else _oidc_signin)(env, site)}
    origin = _site_or_env(env, "OVERVISOR_ORIGIN", site.origin, "origin").rstrip("/")
    check_origin(origin)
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
        step_up=(env.get("OVERVISOR_STEP_UP") or "off").strip(),
        step_up_context=(env.get("OVERVISOR_STEP_UP_CONTEXT") or "").strip(),
        step_up_secret_file=env.get("OVERVISOR_STEP_UP_SECRET_FILE") or "/run/secrets/signin_client_secret",
        **who,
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


def tls_context(ca_file: str, what: str = "") -> ssl.SSLContext:
    """Verify the cluster's certificates (or the sign-in provider's, OIDC-01) against its own CA, always: CERT_REQUIRED and hostname checks stay on.

    There is deliberately no switch to turn this off (LIVE-01; tests/test_static.py fails the build if one appears).
    """
    try:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    except (OSError, ssl.SSLError) as e:
        raise ConfigError(f"{what}cannot load the CA file {ca_file} ({type(e).__name__})") from None
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    return ctx
