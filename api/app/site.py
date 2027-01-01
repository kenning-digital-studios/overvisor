# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01: site.json, what this deployment's policy is (never a secret). `clusters.json` says which clusters there are;
the environment carries scalars; this file carries the rest. OVERVISOR_SITE_FILE (default /etc/overvisor/site.json,
mounted read-only); deploy/examples/site.json is a complete example, docs/CONFIG.md describes every key.

    {"name": "Overvisor",                       the product's display name (default "Overvisor")
     "timezone": "Etc/UTC",                     IANA zone every timestamp in the console is shown in (default Etc/UTC)
     "source_url": "https://github.com/kenning-digital-studios/overvisor/tree/{ref}", REQUIRED (AGPL section 13)
     "tags": {"pinned": "pinned", "critical": "critical", "template": "template",      REQUIRED; null: no such tag
              "gpu": "gpu", "colors": {"prod": "green"}},                              optional
     "sign_in": {"tenant_id": …, "client_id": …, "view_group": …, "admin_group": …},   Entra object IDs, unless in the
     "origin": "https://overvisor.acme.example",                                       environment (then both must agree)
     "alerts_url": "http://10.20.0.60:9093/api/v2/alerts",                             likewise
     "backup_locations": [{"name": "Offsite", "storages": ["pbs-a", "pbs-b"]}],        optional
     "backup_servers": [{"id": "pbs-a", "name": "Backup server A", …}],               optional (parse_backup_servers)
     "primary_ip": {"skip_interfaces": ["docker*"], "skip_ranges": ["172.17.0.0/16"]}, optional
     "group_names": {"<group as in the token>": "Lab viewers"},                        optional, for display only
     "deploy": {"default_template": 901}}                                              optional

`source_url` is where users of this deployment get the source of the version it runs: AGPL-3.0 section 13 requires a
modified version to offer it, so it is shown in the footer and in /api/v1/meta. {ref} and {version} in it become the
running build's commit and version. For an unchanged release:
https://github.com/kenning-digital-studios/overvisor/tree/{ref}
The three required tags have no default on purpose: `pinned` decides which guests are never expected to move and
`critical` which ones stand out, and a wrong guess would be silent. Unknown keys are refused, as in clusters.json.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

DEFAULT_FILE = "/etc/overvisor/site.json"
MAX_BYTES = 256 * 1024
TAG_RE = re.compile(r"^[a-z0-9_][a-z0-9_+.-]{0,63}\Z")  # lower case: tags are compared without case
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,40}\Z")
ZONE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+/-]{0,63}\Z")
STORAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]\Z")
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}\*?\Z")
LOCATION_RE = re.compile(r"^[^\x00-\x1f<>]{1,63}\Z")
COLORS = ("red", "amber", "green", "violet", "blue", "neutral")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/{}@:+%-]*)?\Z")
KEYS = {"name", "source_url", "timezone", "tags", "sign_in", "origin", "alerts_url", "backup_locations", "backup_servers",
        "primary_ip", "deploy", "group_names"}
# BKP-02: a Proxmox Backup Server. The ids are PBS's own (SAFE_ID_REGEX, DATASTORE_SCHEMA in Proxmox's pbs-api-types).
SERVER_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}\Z")
PBS_ID = r"[A-Za-z0-9_][A-Za-z0-9._-]*"
DATASTORE_RE = re.compile(rf"^(?=.{{3,32}}\Z){PBS_ID}\Z")
HOST_RE = re.compile(r"^(?=.{1,253}\Z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\Z")
PBS_TOKEN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+\Z")
PBS_PORT = 8007
SERVER_KEYS = {"id", "name", "endpoint", "tls_name", "cert", "token_id", "token_file", "addresses", "labels"}
SERVER_OPTIONAL = {"addresses", "labels"}
GUID_RE = re.compile(r"^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\Z")
GROUP_NAMES = 200  # at most so many, and each so long
SIGN_IN = ("tenant_id", "client_id", "view_group", "admin_group")
# Interfaces and ranges that are never "the VM's address", whatever the site: container bridges, VPN tunnels, Docker's
# default address pools. site.json's primary_ip replaces either list.
SKIP_INTERFACES = ("lo", "loopback*", "docker*", "br-*", "veth*", "wg*", "tailscale*", "cni*", "flannel*")
SKIP_RANGES = ("127.0.0.0/8", "169.254.0.0/16", "172.17.0.0/16", "172.18.0.0/15", "172.20.0.0/14", "172.24.0.0/13")


class SiteError(ValueError):
    """What is wrong with site.json, naming the key."""


@dataclass(frozen=True)
class Tags:
    """The site's words for what the console needs to know about a guest; None: this site has no such tag."""
    pinned: str | None = None
    critical: str | None = None
    template: str | None = None
    gpu: str | None = None
    colors: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class BackupServer:
    """BKP-02: one Proxmox Backup Server. Only id, name and labels ever reach the browser."""
    id: str
    name: str
    endpoint: str  # https://<address>:<port>
    host: str
    port: int
    tls_name: str
    cert: str
    token_id: str
    token_file: str
    addresses: tuple[str, ...] = ()  # lower case, like host
    labels: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Site:
    name: str = "Overvisor"
    source_url: str = ""
    timezone: str = "Etc/UTC"
    tags: Tags = Tags()
    sign_in: dict[str, str] = field(default_factory=dict)
    origin: str = ""
    alerts_url: str | None = None  # None: not in the file; "": alerts off
    backup_locations: tuple[tuple[str, tuple[str, ...]], ...] = ()
    backup_servers: tuple[BackupServer, ...] = ()
    skip_interfaces: tuple[str, ...] = SKIP_INTERFACES
    skip_ranges: tuple[str, ...] = SKIP_RANGES
    default_template: int | None = None
    group_names: dict[str, str] = field(default_factory=dict)

    def group_name(self, group: str) -> str | None:
        """What a group is called on a page, or None. Never for a decision: two groups can have one name."""
        return self.group_names.get(_group_key(group))

    def source(self, version: str = "", ref: str = "") -> str:
        """source_url for the running build. A build without a commit stamp drops everything from {ref} on."""
        url = self.source_url
        for key, value in (("{ref}", ref), ("{version}", version)):
            url = url.replace(key, value) if value else url.split(key)[0]
        return url

    def public(self, version: str = "", ref: str = "") -> dict:
        """What the browser needs (GET /api/v1/site): no Entra ID, no internal URL."""
        t = self.tags
        return {"name": self.name, "timezone": self.timezone, "source_url": self.source(version, ref),
                "tags": {"pinned": t.pinned, "critical": t.critical, "template": t.template, "gpu": t.gpu,
                         "colors": dict(t.colors)},
                "primary_ip": {"skip_interfaces": list(self.skip_interfaces), "skip_ranges": list(self.skip_ranges)},
                "deploy": {"default_template": self.default_template}}


def _group_key(group: str) -> str:
    return group.lower() if GUID_RE.fullmatch(group) else group  # capitals do not count in Entra's object ids


def _group_names(v) -> dict[str, str]:
    from .attention import clean  # it imports what imports this module
    if not isinstance(v, dict) or len(v) > GROUP_NAMES:
        raise SiteError(f"site.json: group_names must be an object with at most {GROUP_NAMES} groups")
    out = {_group_key(group): clean(name, GROUP_NAMES) for group, name in v.items()}
    if not all(out.values()) or not all(0 < len(group) <= GROUP_NAMES for group in out):
        raise SiteError("site.json: group_names: each is a group, as the token names it, with a name in plain text")
    if len(out) != len(v):
        raise SiteError("site.json: group_names: one group is there twice")
    return out


def _object(v, what: str, allowed: set[str]) -> dict:
    if not isinstance(v, dict):
        raise SiteError(f"site.json: {what} must be an object")
    unknown = sorted(set(v) - allowed)
    if unknown:
        raise SiteError(f"site.json: {what}: unknown key(s) {', '.join(unknown)}")
    return v


def _strings(v, what: str, pattern: re.Pattern, most: int = 64) -> tuple[str, ...]:
    if not isinstance(v, list) or len(v) > most or not all(isinstance(x, str) and pattern.fullmatch(x) for x in v):
        raise SiteError(f"site.json: {what} must be a list of at most {most} valid names")
    return tuple(v)


def _tags(v) -> Tags:
    t = _object(v, "tags", {"pinned", "critical", "template", "gpu", "colors"})
    missing = [k for k in ("pinned", "critical", "template") if k not in t]
    if missing:
        raise SiteError(f"site.json: tags: missing {', '.join(missing)} (null when this site has no such tag)")
    out = {}
    for k in ("pinned", "critical", "template", "gpu"):
        x = t.get(k)
        if x is not None:
            if not isinstance(x, str) or not TAG_RE.fullmatch(x.lower()):
                raise SiteError(f"site.json: tags.{k} must be a Proxmox tag or null")
            x = x.lower()
        out[k] = x
    used = [x for x in out.values() if x]
    if len(set(used)) != len(used):
        raise SiteError("site.json: tags: one tag has two meanings")
    colors = _object(t.get("colors", {}), "tags.colors", set(t.get("colors", {})) if isinstance(t.get("colors", {}), dict) else set())
    for tag, color in colors.items():
        if not TAG_RE.fullmatch(tag.lower()) or color not in COLORS:
            raise SiteError(f"site.json: tags.colors: each is a tag with one of {', '.join(COLORS)}")
    return Tags(**out, colors={k.lower(): v for k, v in colors.items()})


def _endpoint(v, where: str) -> tuple[str, str, int]:
    """(endpoint, host, port). By address only: what the certificate is checked against is `tls_name`."""
    try:
        if not isinstance(v, str) or not re.fullmatch(r"https://[0-9A-Fa-f.:\[\]]{2,64}/?", v):
            raise ValueError
        u = urlsplit(v)
        host, port = ipaddress.ip_address(u.hostname or ""), PBS_PORT if u.port is None else u.port
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise SiteError(f"{where}: endpoint must be https://<IP address>:<port>") from None
    return f"https://{f'[{host}]' if host.version == 6 else host}:{port}", str(host), port


def parse_backup_servers(rows) -> tuple[BackupServer, ...]:
    """[{"id": "pbs-a", "name": "Backup server A", "endpoint": "https://10.20.0.44:8007",
         "tls_name": "pbs-a.acme.example",            the name in the certificate
         "cert": "/run/secrets/pbs/pbs-a/cert.pem",   the server's own certificate, or the CA that signed it
         "token_id": "overvisor@pbs!console", "token_file": "/run/secrets/pbs/pbs-a/token",
         "addresses": ["10.30.0.44"],                 optional: other addresses the Proxmox storages use for it
         "labels": {"copy-s3": "Offsite"}}]           optional: a display name per datastore
    Messages name the entry and the key, never a value that could be a secret in the wrong place."""
    from .clusters import PATH_RE  # it imports config, which imports this module
    if not isinstance(rows, list) or len(rows) > 16:
        raise SiteError("site.json: backup_servers must be a list of at most 16 servers")
    out, ids, owner = [], set(), {}
    for i, r in enumerate(rows):
        where = f"backup_servers[{i}]"
        _object(r, where, SERVER_KEYS)
        where = f"site.json: {where}"
        missing = sorted(SERVER_KEYS - SERVER_OPTIONAL - set(r))
        if missing:
            raise SiteError(f"{where}: missing {', '.join(missing)}")
        for key, pattern, what in (("id", SERVER_ID_RE, "match [a-z][a-z0-9-]{1,30}"),
                                   ("name", LOCATION_RE, "be plain text (63 characters at most)"),
                                   ("token_id", PBS_TOKEN_ID_RE, "look like user@realm!tokenname"),
                                   ("cert", PATH_RE, "be an absolute file path"),
                                   ("token_file", PATH_RE, "be an absolute file path")):
            if not isinstance(r[key], str) or not pattern.fullmatch(r[key]) or (pattern is PATH_RE and ".." in r[key]):
                raise SiteError(f"{where}: {key} must {what}")
        if r["id"] in ids:
            raise SiteError(f"{where}: id {r['id']} is listed twice")
        ids.add(r["id"])
        endpoint, host, port = _endpoint(r["endpoint"], where)
        if not isinstance(r["tls_name"], str) or not HOST_RE.fullmatch(r["tls_name"].lower()):
            raise SiteError(f"{where}: tls_name must be the host name in the server's certificate")
        addresses = r.get("addresses", [])
        if not isinstance(addresses, list) or len(addresses) > 32 or \
                not all(isinstance(a, str) and (HOST_RE.fullmatch(a.lower()) or _is_ip(a)) for a in addresses):
            raise SiteError(f"{where}: addresses must be a list of addresses or host names, without a port")
        addresses = tuple(a.lower() for a in addresses)
        for a in {host, *addresses}:
            if owner.setdefault((a, port), r["id"]) != r["id"]:
                raise SiteError(f"{where}: {owner[(a, port)]} has the same address and port")
        labels = r.get("labels", {})
        if not isinstance(labels, dict) or not all(
                DATASTORE_RE.fullmatch(k) and isinstance(v, str) and LOCATION_RE.fullmatch(v) for k, v in labels.items()):
            raise SiteError(f"{where}: labels must give datastores a name in plain text (63 characters at most)")
        out.append(BackupServer(id=r["id"], name=r["name"], endpoint=endpoint, host=host, port=port, tls_name=r["tls_name"].lower(),
                                cert=r["cert"], token_id=r["token_id"], token_file=r["token_file"], addresses=addresses,
                                labels=dict(labels)))
    return tuple(out)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return "%" not in text
    except ValueError:
        return False


def parse_site(raw: str) -> Site:
    try:
        d = json.loads(raw)
    except ValueError:
        raise SiteError("site.json is not valid JSON") from None
    _object(d, "the file", KEYS)
    if "tags" not in d:
        raise SiteError("site.json: missing tags (which tag pins a guest, marks it critical, marks a template)")
    source_url = d.get("source_url")
    if not isinstance(source_url, str) or not URL_RE.fullmatch(source_url) or \
            re.search(r"[{}]", source_url.replace("{ref}", "").replace("{version}", "")):
        raise SiteError("site.json: source_url is required: the http(s) address of this version's source code (the "
                        "AGPL's offer to its users); {ref} and {version} in it are filled in")
    if re.search(r"(^|\.)example\.?\Z", (urlsplit(source_url).hostname or "")):
        raise SiteError("site.json: source_url is an example address: give the address where this version's source code "
                        "can be read (the AGPL's offer to its users)")
    name = d.get("name", "Overvisor")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise SiteError("site.json: name must be 1-41 letters, digits, space . _ -")
    zone = d.get("timezone", "Etc/UTC")
    try:
        if not isinstance(zone, str) or not ZONE_RE.fullmatch(zone):
            raise ValueError
        ZoneInfo(zone)
    except Exception:  # noqa: BLE001  zoneinfo raises several types for a bad key
        raise SiteError("site.json: timezone must be an IANA zone name, like Europe/Oslo or Etc/UTC") from None
    sign_in = _object(d.get("sign_in", {}), "sign_in", set(SIGN_IN))
    if not all(isinstance(v, str) for v in sign_in.values()):
        raise SiteError("site.json: sign_in: every value is an Entra object ID (a GUID)")
    origin, alerts = d.get("origin", ""), d.get("alerts_url")
    if not isinstance(origin, str):
        raise SiteError("site.json: origin must be a string")
    if alerts is not None and not isinstance(alerts, str):
        raise SiteError("site.json: alerts_url must be a string (empty: alerts off)")
    locations, seen = [], set()
    rows = d.get("backup_locations", [])
    if not isinstance(rows, list) or len(rows) > 64:
        raise SiteError("site.json: backup_locations must be a list")
    for i, r in enumerate(rows):
        _object(r, f"backup_locations[{i}]", {"name", "storages"})
        if not isinstance(r.get("name"), str) or not LOCATION_RE.fullmatch(r["name"]):
            raise SiteError(f"site.json: backup_locations[{i}]: name must be plain text (63 characters at most)")
        storages = _strings(r.get("storages"), f"backup_locations[{i}].storages", STORAGE_RE)
        if not storages or seen & set(storages) or len(set(storages)) != len(storages):
            raise SiteError(f"site.json: backup_locations[{i}]: storages must be listed, each in one location only")
        seen |= set(storages)
        locations.append((r["name"], storages))
    ip = _object(d.get("primary_ip", {}), "primary_ip", {"skip_interfaces", "skip_ranges"})
    ifaces = _strings(ip["skip_interfaces"], "primary_ip.skip_interfaces", IFACE_RE) if "skip_interfaces" in ip else SKIP_INTERFACES
    ranges = SKIP_RANGES
    if "skip_ranges" in ip:
        try:
            if not isinstance(ip["skip_ranges"], list) or len(ip["skip_ranges"]) > 64:
                raise ValueError
            ranges = tuple(str(ipaddress.IPv4Network(x)) for x in ip["skip_ranges"])
        except (ValueError, TypeError):
            raise SiteError("site.json: primary_ip.skip_ranges must be a list of IPv4 networks, like 172.17.0.0/16") from None
    dep = _object(d.get("deploy", {}), "deploy", {"default_template"})
    tpl = dep.get("default_template")
    if tpl is not None and (not isinstance(tpl, int) or isinstance(tpl, bool) or not 100 <= tpl <= 999_999_999):
        raise SiteError("site.json: deploy.default_template must be a VM id or null")
    return Site(name=name, source_url=source_url, timezone=zone, tags=_tags(d["tags"]), sign_in=dict(sign_in), origin=origin, alerts_url=alerts,
                backup_locations=tuple(locations), backup_servers=parse_backup_servers(d.get("backup_servers", [])), skip_interfaces=ifaces, skip_ranges=ranges, default_template=tpl,
                group_names=_group_names(d.get("group_names", {})))


def load_site(path: str) -> Site:
    try:
        with Path(path).open("rb") as f:
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise SiteError(f"{path} is larger than {MAX_BYTES // 1024} KB")
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise SiteError(f"cannot read {path} ({type(e).__name__}): this deployment's site.json is required "
                        "(OVERVISOR_SITE_FILE; start from deploy/examples/site.json)") from None
    if not text.strip():
        raise SiteError(f"{path} is empty: this deployment's site.json is required (start from deploy/examples/site.json)")
    return parse_site(text)
