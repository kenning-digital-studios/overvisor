# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01: the cluster registry. Which Proxmox clusters this API serves, and with which endpoints, CA and tokens.

`/etc/overvisor/clusters.json` (OVERVISOR_CLUSTERS_FILE; mounted read-only) is a JSON list:

    [{"id": "acme-lab", "name": "acme-lab", "site": "Head office",
      "endpoints": ["https://10.20.0.22:8006", ...],
      "ca": "/run/secrets/pve/acme-lab/pve-root-ca.pem",
      "read_token_id": "overvisor@pve!console", "read_token_file": "/run/secrets/pve/acme-lab/token",
      "ops_token_id": "overvisor-ops@pve!console", "ops_token_file": "/run/secrets/pve/acme-lab/ops-token"}, ...]

- `id`: a slug (fullmatch `[a-z][a-z0-9-]{1,30}`), unique. It is the `{cid}` in `/api/v1/clusters/{cid}/…`.
- `ops_*` is optional: without it the cluster is read-only (writes answer 503 with that reason).
- `incoming_token_id` and `incoming_token_file` are optional, both or neither: a third token, with which VMs of the other clusters are moved INTO this one (app/moves.py).
  Without them none can be. It must be neither the read nor the ops token.
- `alerts_url` is optional: the deployment's Alertmanager by default (OVERVISOR_ALERTS_URL or site.json), "" for none.
- `node_config` is optional (NET-01 phase 2): `true` lets admins change the network of this cluster's nodes. The ops token needs the role OvervisorNode for it
  (scripts/overvisor-token.sh with --node-config). Default: false.
- `sdn_config` is optional (SDN-01 phase 2): `true` lets admins change the zones, VNets and subnets of this cluster, and apply them on all of its nodes. The ops token needs the role
  OvervisorSdn for it (--sdn-config). It does not depend on `node_config`. Default: false.
- `firewall_guard` is optional (FW-01): `{"console_sources": ["10.20.0.50"], "admin_sources": ["10.20.9.0/24"]}`, each a list of 1 to
  16 addresses or networks: where the nodes see Overvisor and the admins come from. Without `console_sources` the firewall stays
  read only for that cluster (app/fwguard.py). A third key is optional: `"console_guest": 104` (Overvisor runs on this guest of this
  cluster) or `"console_guest": "outside"` (on none of them). With it, running guests whose addresses cannot be read can be changed.
- `access` is optional: `{"view": ["<group>", ...], "admin": ["<group>", ...]}`, who may see and who may change this cluster. Without it the two global groups
  decide. The global admin group is admin on every cluster (`Roles` below; "Roles per cluster" in api/README.md).
- `person_signin` is optional: the name of an OpenID realm of this Proxmox cluster, through which each person signs in with their own account (app/personpve.py). The realm must
  use the provider that Overvisor uses. `person_signin_hours` (1 to 12, default 8): how long such a sign-in lasts. Every change is then made with it (app/pve_ops.py),
  and the ops token may be left out: only the undo of a firewall change and the lock on SDN need it.
- Unknown keys are refused (a typo must not silently drop a setting). Any error stops the process at start, like
  every other setting (app/config.py), and never prints a token.

Without the file (absent or empty: compose mounts /dev/null by default) there is one cluster, described by the
environment: OVERVISOR_CLUSTER_ID (required: it is in every URL and audit line, so it is never guessed),
OVERVISOR_CLUSTER_NAME (default: the id), OVERVISOR_SITE (default: none), PVE_ENDPOINTS, PVE_TOKEN_ID,
PVE_TOKEN_FILE, PVE_CA_FILE, PVE_OPS_TOKEN_ID and PVE_OPS_TOKEN_FILE.

The first entry is the default cluster: the old un-prefixed routes (`/api/v1/vms/…`) are aliases for it.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

from .auth import NO_CLUSTER, NOT_ALLOWED, Access, Identity, Person
from .config import GROUP_RE, GUID_RE, TOKEN_ID_RE, ConfigError, Settings, parse_endpoints
from .fwguard import OUTSIDE, Network, network

CLUSTER_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}\Z")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}\Z")
SITE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ,._()/-]{0,62}\Z")
REALM_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{1,31}\Z")  # pve-realm
PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,250}\Z")
DEFAULT_FILE = "/etc/overvisor/clusters.json"
KEYS = {"id", "name", "site", "endpoints", "ca", "read_token_id", "read_token_file", "ops_token_id", "ops_token_file",
        "alerts_url", "firewall_guard", "node_config", "sdn_config", "incoming_token_id", "incoming_token_file", "access",
        "person_signin", "person_signin_hours"}
REQUIRED = {"id", "endpoints", "ca", "read_token_id", "read_token_file"}


@dataclass(frozen=True)
class FirewallGuard:
    """FW-01: what the lockout guard must be told. Empty: not set."""
    console_sources: tuple[Network, ...] = ()
    admin_sources: tuple[Network, ...] = ()
    console_guest: int | str | None = None  # the guest Overvisor runs on, or fwguard.OUTSIDE; None: not stated


@dataclass(frozen=True)
class ClusterEntry:
    id: str
    name: str
    site: str
    endpoints: tuple[str, ...]
    ca: str
    read_token_id: str
    read_token_file: str
    ops_token_id: str | None = None
    ops_token_file: str | None = None
    alerts_url: str | None = None  # None: the global setting
    firewall_guard: FirewallGuard | None = None  # None: not set up, so no firewall is changed
    node_config: bool = False  # NET-01 phase 2: may Overvisor change the network of this cluster's nodes?
    sdn_config: bool = False  # SDN-01 phase 2: may it change zones, VNets and subnets?
    incoming_token_id: str | None = None  # the token that a move of a VM into this cluster is made with; None: no VM can be moved here
    incoming_token_file: str | None = None
    access: Access | None = None  # None: the global groups decide
    person_signin: str | None = None  # the realm of each person's own sign-in; None: there is none
    person_signin_hours: int = 8

    @property
    def has_ops(self) -> bool:
        return bool(self.ops_token_id and self.ops_token_file)

    def settings(self, base: Settings) -> Settings:
        """This cluster's view of the settings: its endpoints, CA and tokens; everything else (sign-in, origin, audit
        and state directories, timeouts) is shared."""
        return replace(base, endpoints=self.endpoints, token_id=self.read_token_id, token_file=self.read_token_file,
                       ca_file=self.ca, ops_token_id=self.ops_token_id or "",  # never the default's (review L5)
                       ops_token_file=self.ops_token_file or "",
                       alerts_url=base.alerts_url if self.alerts_url is None else self.alerts_url)

    def public(self) -> dict:
        """What the UI may see: never a token file path or token id (they say nothing useful to a browser)."""
        return {"id": self.id, "name": self.name, "site": self.site}


def bracketed(endpoint: str) -> str:
    """`https://host:port` as config.parse_endpoints returns it, which drops the brackets of an IPv6 address: with them again."""
    host, _, port = endpoint.removeprefix("https://").rpartition(":")
    return f"https://[{host}]:{port}" if ":" in host and not host.startswith("[") else endpoint


def _path(entry: dict, key: str, cid: str) -> str:
    v = entry.get(key)
    if not isinstance(v, str) or not PATH_RE.fullmatch(v) or ".." in v:
        raise ConfigError(f"clusters.json: {cid}: {key} must be an absolute file path")
    return v


def _firewall_guard(v: object, cid: str) -> FirewallGuard:
    names = ("console_sources", "admin_sources", "console_guest")
    if not isinstance(v, dict) or not v or set(v) - set(names):
        raise ConfigError(f"clusters.json: {cid}: firewall_guard is an object with {', '.join(names[:-1])} and {names[-1]}, nothing else")
    out: dict = {}
    for name, rows in v.items():
        if name == "console_guest":
            if not (type(rows) is int and 100 <= rows <= 999_999_999) and rows != OUTSIDE:  # a bool is an int too
                raise ConfigError(f'clusters.json: {cid}: firewall_guard.{name} must be the number of a guest, like 104, or "{OUTSIDE}"')
            out[name] = rows
            continue
        if not isinstance(rows, list) or not 1 <= len(rows) <= 16:
            raise ConfigError(f"clusters.json: {cid}: firewall_guard.{name} must be a list of 1 to 16 addresses or networks")
        try:
            out[name] = tuple(network(x) for x in rows)
        except ValueError as e:
            raise ConfigError(f"clusters.json: {cid}: firewall_guard.{name}: {e}") from None
    return FirewallGuard(**out)


def _access(v: object, cid: str) -> Access:
    if not isinstance(v, dict) or set(v) != {"view", "admin"}:
        raise ConfigError(f"clusters.json: {cid}: access is an object with view and admin, both, and nothing else")
    for key, names in v.items():
        if not isinstance(names, list) or len(names) > 20 or not all(isinstance(x, str) for x in names) or len(set(names)) != len(names):
            raise ConfigError(f"clusters.json: {cid}: access.{key} must be a list of 0 to 20 different groups")
    if not (v["view"] or v["admin"]):
        raise ConfigError(f"clusters.json: {cid}: access names no group. Without the key everybody who signs in sees this cluster")
    return Access(frozenset(v["view"]), frozenset(v["admin"]), {k: list(v[k]) for k in ("view", "admin")})


def checked_access(e: ClusterEntry, s: Settings) -> ClusterEntry:
    """The entry with the groups of `access` as this deployment's sign-in names them, or a ConfigError."""
    if e.access is None:
        return e
    where = f"clusters.json: {e.id}: access"
    if s.signin_emails_file:
        raise ConfigError(f"{where} is for groups, and here a list of e-mail addresses says who may sign in")
    entra, out = s.signin != "oidc", {}
    for key, names in (("view", e.access.view), ("admin", e.access.admin)):
        out[key] = frozenset(n.lower() if entra else n for n in names)
        if not all((GUID_RE if entra else GROUP_RE).fullmatch(n) for n in out[key]):
            raise ConfigError(f"{where}.{key}: " + ("each must be the object ID (a GUID) of an Entra group" if entra else
                                                    "each must be one group's name, without a comma, quote, $, #, ` or backslash"))
        if len(out[key]) != len(names):
            raise ConfigError(f"{where}.{key} must be a list of 0 to 20 different groups")
    return replace(e, access=replace(e.access, **out))


class Roles:
    """Who may do what on which cluster. A cluster on which a person has no role is, for that person, one that does not exist: whoever asks for
    it here gets the same None as for an id that is not in clusters.json."""

    def __init__(self, entries: Iterable[ClusterEntry]):
        self.entries = {e.id: e for e in entries}
        self.person_signin = any(e.person_signin for e in self.entries.values())  # then "Sign out" must come by the API, which forgets the tickets
        self.limited = any(e.access is not None for e in self.entries.values())  # False: every answer is as it was before there was `access`

    def on(self, person: Person, cid: str) -> Identity | None:
        e = self.entries.get(cid)
        if e is None:
            return None
        who = person.on(e.access)
        if not self.limited:
            return replace(who, role_from="")
        return replace(who, needs_admin=f"Needs admin on {e.name}") if who.is_viewer else None

    def seen(self, person: Person) -> dict[str, Identity]:
        """The clusters on which the person has a role, in the order of clusters.json."""
        return {cid: who for cid in self.entries if (who := self.on(person, cid)) is not None and who.is_viewer}

    def sees_all(self, person: Person) -> bool:
        return len(self.seen(person)) == len(self.entries)

    def is_admin(self, person: Person, cid: str) -> bool:
        who = self.on(person, cid)
        return who is not None and who.is_admin

    def named(self, person: Person, cids: Iterable[str]) -> str:
        """These clusters in a text for that person: the ones that are not seen, however many, are "another cluster"."""
        cids = list(cids)
        known = [c for c in cids if not self.limited or self.on(person, c) is not None]
        return ", ".join(known + ["another cluster"] * (len(known) < len(cids)))

    def why_none(self, person: Person) -> str:
        """Why this person has no role on any cluster."""
        return NO_CLUSTER if self.limited and person.why_not in ("", NOT_ALLOWED) else person.why_not


def parse_registry(raw: str) -> list[ClusterEntry]:
    """The file's text → entries. Raises ConfigError naming the entry and the key, never a value that could be a
    secret."""
    try:
        data = json.loads(raw)
    except ValueError:
        raise ConfigError("clusters.json is not valid JSON") from None
    if not isinstance(data, list) or not data:
        raise ConfigError("clusters.json must be a non-empty JSON list of clusters")
    if len(data) > 32:
        raise ConfigError("clusters.json lists more than 32 clusters")
    out: list[ClusterEntry] = []
    seen: set[str] = set()
    from .alerts import check_alerts_url
    for i, e in enumerate(data):
        if not isinstance(e, dict):
            raise ConfigError(f"clusters.json: entry {i + 1} is not an object")
        cid = e.get("id")
        if not isinstance(cid, str) or not CLUSTER_ID_RE.fullmatch(cid):
            raise ConfigError(f"clusters.json: entry {i + 1}: id must match [a-z][a-z0-9-]{{1,30}}")
        if cid in seen:
            raise ConfigError(f"clusters.json: id {cid} is listed twice")
        seen.add(cid)
        unknown = sorted(set(e) - KEYS)
        if unknown:
            raise ConfigError(f"clusters.json: {cid}: unknown key(s) {', '.join(unknown)}")
        missing = sorted(REQUIRED - set(e))
        if missing:
            raise ConfigError(f"clusters.json: {cid}: missing {', '.join(missing)}")
        name = e.get("name", cid)
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise ConfigError(f"clusters.json: {cid}: name must be 1-63 letters, digits, space . _ -")
        site = e.get("site", "")
        if not isinstance(site, str) or (site and not SITE_RE.fullmatch(site)):
            raise ConfigError(f"clusters.json: {cid}: site must be plain text (63 characters at most)")
        eps = e.get("endpoints")
        if not isinstance(eps, list) or not all(isinstance(x, str) for x in eps):
            raise ConfigError(f"clusters.json: {cid}: endpoints must be a list of https://host:port")
        try:
            endpoints = tuple(bracketed(ep) for ep in parse_endpoints(",".join(eps)))
        except ConfigError as err:
            raise ConfigError(f"clusters.json: {cid}: {str(err).replace('PVE_ENDPOINTS', 'endpoints')}") from None
        for ep in endpoints:
            # Review L1: by address only, so "the same node in two clusters" is caught however it is spelled (a name
            # and its IP cannot be compared without DNS). New-OvervisorReadToken.ps1 prints the IPs.
            host = urlsplit(ep).hostname or ""
            try:
                ipaddress.ip_address(host)
            except ValueError:
                raise ConfigError(f"clusters.json: {cid}: endpoint {ep} must name the node by IP address, not by host name "
                                  "(two entries for one node must be detectable)") from None
        rid = e.get("read_token_id")
        if not isinstance(rid, str) or not TOKEN_ID_RE.fullmatch(rid):
            raise ConfigError(f"clusters.json: {cid}: read_token_id must look like user@realm!tokenname")
        oid, ofile = e.get("ops_token_id"), e.get("ops_token_file")
        if (oid is None) != (ofile is None):
            raise ConfigError(f"clusters.json: {cid}: ops_token_id and ops_token_file go together (or neither: read-only)")
        if oid is not None:
            if not isinstance(oid, str) or not TOKEN_ID_RE.fullmatch(oid):
                raise ConfigError(f"clusters.json: {cid}: ops_token_id must look like user@realm!tokenname")
            if oid == rid:
                raise ConfigError(f"clusters.json: {cid}: the ops token must not be the read token (two tokens, two blast radii)")
            ofile = _path(e, "ops_token_file", cid)
        iid, ifile = e.get("incoming_token_id"), e.get("incoming_token_file")
        if (iid is None) != (ifile is None):
            raise ConfigError(f"clusters.json: {cid}: incoming_token_id and incoming_token_file go together (or neither: no VM can be moved into it)")
        if iid is not None:
            if not isinstance(iid, str) or not TOKEN_ID_RE.fullmatch(iid):
                raise ConfigError(f"clusters.json: {cid}: incoming_token_id must look like user@realm!tokenname")
            ifile = _path(e, "incoming_token_file", cid)
            if iid in (rid, oid) or ifile in (e.get("read_token_file"), ofile):
                raise ConfigError(f"clusters.json: {cid}: the incoming token must be neither the read token nor the ops token: another cluster's node gets it")
        alerts_url = e.get("alerts_url")
        if alerts_url is not None:
            if not isinstance(alerts_url, str):
                raise ConfigError(f"clusters.json: {cid}: alerts_url must be a string")
            try:
                check_alerts_url(alerts_url.strip())
            except ValueError as err:
                raise ConfigError(f"clusters.json: {cid}: {err}") from None
            alerts_url = alerts_url.strip()
        for key in ("node_config", "sdn_config"):
            if type(e.get(key, False)) is not bool:
                raise ConfigError(f"clusters.json: {cid}: {key} must be true or false")
            if e.get(key) and oid is None and "person_signin" not in e:  # there each change goes out with the person's own account
                raise ConfigError(f"clusters.json: {cid}: {key} needs an ops token (ops_token_id and ops_token_file)")
        realm, hours = e.get("person_signin"), e.get("person_signin_hours", 8)
        if "person_signin" in e and (not isinstance(realm, str) or not REALM_RE.fullmatch(realm) or realm in ("pam", "pve")):
            raise ConfigError(f"clusters.json: {cid}: person_signin must be the name of an OpenID realm in Proxmox, like entra")
        if type(hours) is not int or not 1 <= hours <= 12:
            raise ConfigError(f"clusters.json: {cid}: person_signin_hours must be a whole number from 1 to 12")
        if "person_signin_hours" in e and realm is None:
            raise ConfigError(f"clusters.json: {cid}: person_signin_hours needs person_signin")
        out.append(ClusterEntry(id=cid, name=name, site=site, endpoints=endpoints, ca=_path(e, "ca", cid),
                                read_token_id=rid, read_token_file=_path(e, "read_token_file", cid),
                                ops_token_id=oid, ops_token_file=ofile, alerts_url=alerts_url,
                                firewall_guard=_firewall_guard(e["firewall_guard"], cid) if "firewall_guard" in e else None,
                                node_config=e.get("node_config", False), sdn_config=e.get("sdn_config", False),
                                incoming_token_id=iid, incoming_token_file=ifile, person_signin=realm, person_signin_hours=hours,
                                access=_access(e["access"], cid) if "access" in e else None))
    # Two clusters sharing an endpoint would send one cluster's token to the other's nodes: refuse.
    owner: dict[str, str] = {}
    for c in out:
        for ep in c.endpoints:
            key = ipaddress.ip_address(urlsplit(ep).hostname or "").compressed  # one spelling per address (IPv6)
            if key in owner and owner[key] != c.id:
                raise ConfigError(f"clusters.json: {c.id} and {owner[key]} both list the node {key}")
            owner[key] = c.id
    return out


def from_settings(s: Settings) -> ClusterEntry:
    """The one cluster of a deployment without a registry file, from the environment (Settings.cluster_*)."""
    if not CLUSTER_ID_RE.fullmatch(s.cluster_id):
        raise ConfigError("OVERVISOR_CLUSTER_ID must be set to the cluster's id, [a-z][a-z0-9-]{1,30} "
                          "(or list the clusters in clusters.json)")
    if s.cluster_name and not NAME_RE.fullmatch(s.cluster_name):
        raise ConfigError("OVERVISOR_CLUSTER_NAME must be 1-63 letters, digits, space . _ -")
    if s.cluster_site and not SITE_RE.fullmatch(s.cluster_site):
        raise ConfigError("OVERVISOR_SITE must be plain text (63 characters at most)")
    return ClusterEntry(id=s.cluster_id, name=s.cluster_name or s.cluster_id, site=s.cluster_site,
                        endpoints=tuple(bracketed(ep) for ep in s.endpoints),
                        ca=s.ca_file, read_token_id=s.token_id, read_token_file=s.token_file,
                        ops_token_id=s.ops_token_id, ops_token_file=s.ops_token_file)


def registry_text(env: os._Environ | dict = os.environ) -> tuple[str, str]:
    """(the registry file's text, its path); "" when it is absent or empty."""
    path = env.get("OVERVISOR_CLUSTERS_FILE", DEFAULT_FILE)
    try:
        return Path(path).read_text(encoding="utf-8"), path
    except FileNotFoundError:
        return "", path
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read {path} ({type(e).__name__})") from None


def load_registry(s: Settings, env: os._Environ | dict = os.environ) -> tuple[list[ClusterEntry], str]:
    """(entries, where they came from). Absent or empty file → the environment's one cluster."""
    raw, path = registry_text(env)
    if not raw.strip():
        return [from_settings(s)], "environment"
    return parse_registry(raw), path
