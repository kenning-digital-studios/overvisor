# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 3: changes to a container (its resources, networks, volumes and options), under /api/v1/cts.
Registered from app/lxc.py.

Every write goes the way of app/lxc.py: the gate, the audit "attempt" line, `Containers.guard` on fresh data, one call. Beside that:

- **The policy is applied twice**: by the guard to the config as it is, and in `write` to the config as it would be (`lxcpolicy.after`). Either
  one not managed is 409 `not_managed` and nothing is sent. `lxcpolicy.check_call` reads the finished call once more.
- **Values are structured.** The property strings (`net[n]`, `mp[n]`, `rootfs`, `features`) are built here from checked parts; none may hold a
  comma or a control character, so no value carries a second property. No volume ID comes from a request: a volume is named by its key.
- **What Overvisor does not edit stays as it is**, read from the config with the pending changes, so that a change that still waits is not undone
  by the next one: a network's MAC address, `trunks` and `host-managed`, a volume's other options, every feature but `nesting`.
- **Every change carries the digest** of the config that was checked, also when the request gave none: what was judged is what is changed. A config
  without one is not changed. With a digest in the request, the config is also the one the page showed.
- **Whether a change waits for a restart is never told from a table here**: the answer has Proxmox's pending list, read after the call.
- **Proxmox's own words stay here.** Its refusal can repeat a parameter, so the answer and the audit line get one of the sentences in `refusal`.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from fastapi import Depends, FastAPI, Request
from pydantic import Field, ValidationError, field_validator, model_validator

from . import lxcpolicy, lxcview
from .auth import Identity
from .hardware import (BRIDGE_RE, CONFLICT, IP4_CHARS_RE, IP6_CHARS_RE, MAC_RE, MAX_GB, MAX_MIB, DestroyBody, DetachBody, RevertBody, _digest_or_none,
                       _named, _storage, ask_for_cards)
from .inputs import MAX_NAMESERVERS, MAX_SEARCHDOMAINS, check_nameservers, check_searchdomains, text_problem
from .lxc import HOSTNAME_RE, PROTECTED, Container, Containers, not_managed, state_unknown
from .lxcpolicy import EDITABLE, NETS, UNUSED, VOLUMES, properties
from .pve import PveError
from .pve_ops import PveWriteRefused
from .writes import Startup, Strict, WriteRefused, check_tags, options_params

DELETABLE = frozenset({"cpulimit", "cpuunits", "nameserver", "searchdomain", "timezone"}) | NETS
TEMPLATE_OPTIONS = frozenset({"hostname", "tags", "description", "protection", "digest"})  # as a VM's (app/writes.py)
# One name of an interface inside the container: apidoc's pattern in ASCII, and at most the 15 bytes Linux allows
NET_NAME_RE = re.compile(r"^(?!\.{1,2}\Z)[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}\Z")
MOUNT_PATH_RE = re.compile(r"^(?:/(?!\.{1,2}(?:/|\Z))[A-Za-z0-9_.@+~:-]+)+\Z")  # absolute, no "." or ".." as a part, no "/" at the end
TIMEZONE_RE = re.compile(r"^(?:host|[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){1,2})\Z")
KEPT_NET = ("trunks", "host-managed")  # the properties of a network that the form does not have
MountOption = Literal["discard", "lazytime", "noatime", "nodev", "noexec", "nosuid"]
RUNNING = "Stop the container to move a volume."
SNAPSHOTS = "Delete the snapshots, or keep the source volume: Proxmox does not move a volume with snapshots and delete the source."


# ---- values ----

def decimals(v: float | int | None) -> float | int | None:
    """At most three decimals: Python would write a smaller number with an exponent, and a rounded one could become 0, which is "no limit"."""
    if v is None or isinstance(v, int):
        return v
    if round(v, 3) != v:
        raise ValueError("at most 3 decimals")
    return int(v) if v == int(v) else v


def address(v: str, version: int, *, prefix: bool) -> str:
    """An IP address, with /prefix or without. The characters first: ipaddress accepts a scope ID that can hold anything (app/hardware.py)."""
    try:
        if not (IP4_CHARS_RE if version == 4 else IP6_CHARS_RE).fullmatch(v) or ("/" in v) is not prefix or ipaddress.ip_interface(v).version != version:
            raise ValueError
    except ValueError:
        raise ValueError(f"not an IPv{version} address {'with /prefix' if prefix else 'without a prefix'}") from None
    return v


def mount_path(v: str) -> str:
    if not MOUNT_PATH_RE.fullmatch(v):
        raise ValueError("an absolute path such as /data: letters, digits and _ . @ + ~ : -, no .. and no / at the end")
    return v


class Plain(Strict):
    """The keys with one plain value (apidoc's types and ranges; the upper bounds of memory and swap are ours)."""
    cores: int | None = Field(default=None, ge=1, le=8192)
    cpulimit: float | int | None = Field(default=None, ge=0, le=8192, allow_inf_nan=False)
    cpuunits: int | None = Field(default=None, ge=0, le=500_000)
    memory: int | None = Field(default=None, ge=16, le=MAX_MIB)
    swap: int | None = Field(default=None, ge=0, le=MAX_MIB)
    nameserver: list[str] | None = Field(default=None, min_length=1, max_length=MAX_NAMESERVERS)
    searchdomain: list[str] | None = Field(default=None, min_length=1, max_length=MAX_SEARCHDOMAINS)
    timezone: str | None = Field(default=None, max_length=64)
    tty: int | None = Field(default=None, ge=0, le=6)
    console: bool | None = None
    nesting: bool | None = None

    @field_validator("cpulimit")
    @classmethod
    def _decimals(cls, v):
        return decimals(v)

    @field_validator("nameserver")
    @classmethod
    def _nameserver(cls, v):
        return v and check_nameservers(v)

    @field_validator("searchdomain")
    @classmethod
    def _searchdomain(cls, v):
        return v and check_searchdomains(v)

    @field_validator("timezone")
    @classmethod
    def _timezone(cls, v):
        if v is not None and not TIMEZONE_RE.fullmatch(v):
            raise ValueError("host, or Area/City")
        return v


class NetValue(Strict):
    """net[n], whole: what is left out is off. The MAC address is kept unless `hwaddr` is given."""
    name: str
    bridge: str
    ip: str | None = None
    gw: str | None = None
    ip6: str | None = None
    gw6: str | None = None
    tag: int | None = Field(default=None, ge=1, le=4094)
    firewall: bool | None = None
    mtu: int | None = Field(default=None, ge=64, le=65535)
    rate: float | int | None = Field(default=None, ge=0, le=100_000, allow_inf_nan=False)
    link_down: bool | None = None
    hwaddr: str | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, v):
        if not NET_NAME_RE.fullmatch(v) or v == "lo":
            raise ValueError("an interface name such as eth0: at most 15 letters, digits and _ . -")
        return v

    @field_validator("bridge")
    @classmethod
    def _bridge(cls, v):
        if not BRIDGE_RE.fullmatch(v):
            raise ValueError("not a bridge name")
        return v

    @field_validator("rate")
    @classmethod
    def _decimals(cls, v):
        return decimals(v)

    @field_validator("hwaddr")
    @classmethod
    def _hwaddr(cls, v):
        if v is None:
            return v
        if not MAC_RE.fullmatch(v) or int(v[:2], 16) & 1:
            raise ValueError("a MAC address is XX:XX:XX:XX:XX:XX, with an even first byte")
        return v.upper()

    @model_validator(mode="after")
    def _addresses(self):
        for version, ip, gw, words in ((4, self.ip, self.gw, ("dhcp", "manual")), (6, self.ip6, self.gw6, ("auto", "dhcp", "manual"))):
            field = "" if version == 4 else "6"
            try:
                if ip is not None and ip not in words:
                    address(ip, version, prefix=True)
                if gw is not None:
                    if ip is None or ip in words:
                        raise ValueError(f"gw{field} needs an address in ip{field}")
                    address(gw, version, prefix=False)
            except ValueError as e:
                raise ValueError(f"ip{field}, gw{field}: {e}") from None
        return self


NO_QUOTA = "Quotas are not supported by unprivileged containers: the container would not start."


class VolumeOptions(Strict):
    """The options of a volume that Overvisor edits. For one that exists: left out is kept, null takes the option away. `quota` can only be taken
    away (false or null): Proxmox accepts it in the config, and then an unprivileged container does not start."""
    ro: bool | None = None
    acl: bool | None = None
    quota: bool | None = None
    replicate: bool | None = None
    mountoptions: list[MountOption] | None = Field(default=None, max_length=6)

    @field_validator("quota")
    @classmethod
    def _quota(cls, v):
        if v:
            raise ValueError(NO_QUOTA)
        return v

    @field_validator("mountoptions")
    @classmethod
    def _once(cls, v):
        if v and len(set(v)) != len(v):
            raise ValueError("an option is listed twice")
        return v


class RootfsValue(VolumeOptions):
    """rootfs: without `mp`, and without `backup`, which Proxmox does not have here (the root disk is in every backup)."""

    @model_validator(mode="after")
    def _something(self):
        if not self.model_fields_set:
            raise ValueError("nothing to change")
        return self


class MountOptions(VolumeOptions):
    backup: bool | None = None


class MountValue(MountOptions):
    """mp[n] of a volume that exists."""
    mp: str = Field(default="", max_length=255)

    @field_validator("mp")
    @classmethod
    def _mp(cls, v):
        return mount_path(v)

    @model_validator(mode="after")
    def _something(self):
        if not self.model_fields_set:
            raise ValueError("nothing to change")
        return self


class PlacedVolume(MountOptions):
    """A volume with the place where it goes: a new one, or an unused one that is attached."""
    key: str
    mp: str = Field(max_length=255)

    @field_validator("key")
    @classmethod
    def _key(cls, v):
        if v not in VOLUMES or v == "rootfs":
            raise ValueError("mp0 to mp255")
        return v

    @field_validator("mp")
    @classmethod
    def _mp(cls, v):
        return mount_path(v)


class NewVolume(PlacedVolume):
    storage: str = Field(min_length=2, max_length=64)
    size_gb: int = Field(ge=1, le=MAX_GB)

    @field_validator("storage")
    @classmethod
    def _storage_id(cls, v):
        return _storage(v)


def check_value(key: str, value: Any) -> Any:
    """One entry of `changes`, checked. The errors name the key and the field, never the value."""
    label = key if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", key) else "a key"
    if key not in Plain.model_fields and key not in NETS and key not in VOLUMES:
        raise ValueError(f"{label}: not a key Overvisor changes")
    if value is None:
        raise ValueError(f"{key}: use `delete` to remove it")
    try:
        if key in Plain.model_fields:
            return getattr(Plain.model_validate({key: value}), key)
        if not isinstance(value, dict):
            raise ValueError(f"{key}: an object")
        return (NetValue if key in NETS else RootfsValue if key == "rootfs" else MountValue).model_validate(value)
    except ValidationError as e:
        raise ValueError(str(_named(key, e)).replace(f"{key}.{key}", key)) from None


# ---- bodies ----

class CtOptionsBody(Strict):
    """PUT lxc/{vmid}/config, these keys only. An empty tags list, an empty description and a null startup delete the key."""
    hostname: str = Field(default="", max_length=63)
    tags: list[str] | None = Field(default=None, max_length=32)
    description: str | None = Field(default=None, max_length=8192)
    onboot: bool = False
    startup: Startup | None = None
    protection: bool = False
    digest: str | None = None

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, v):
        if not HOSTNAME_RE.fullmatch(v):
            raise ValueError("one DNS label: letters, digits and -, not at the ends")
        return v

    @field_validator("tags")
    @classmethod
    def _tags(cls, v):
        return check_tags(v)

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        return _digest_or_none(v)

    @model_validator(mode="after")
    def _something(self):
        if not self.model_fields_set - {"digest"}:
            raise ValueError("nothing to change")
        return self


class ResourcesBody(Strict):
    changes: dict[str, Any] = Field(default_factory=dict, max_length=64)
    delete: list[str] = Field(default_factory=list, max_length=64)
    add_volumes: list[NewVolume] = Field(default_factory=list, max_length=8)
    digest: str | None = None  # required; `resources` refuses without it with a code of its own
    confirm: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        return _digest_or_none(v)

    @field_validator("changes")
    @classmethod
    def _changes(cls, v):
        return {k: check_value(k, x) for k, x in v.items()}

    @field_validator("delete")
    @classmethod
    def _delete(cls, v):
        if not DELETABLE.issuperset(v):
            raise ValueError("only cpulimit, cpuunits, nameserver, searchdomain, timezone and networks can be removed here")
        if len(set(v)) != len(v):
            raise ValueError("a key is listed twice")
        return v

    @model_validator(mode="after")
    def _shape(self):
        keys = [*self.changes, *self.delete, *(v.key for v in self.add_volumes)]
        if not keys:
            raise ValueError("nothing to change")
        if len(set(keys)) != len(keys):
            raise ValueError("a key is there twice, in changes, delete or add_volumes")
        return self

    def audit_params(self) -> dict:
        """`add_volumes` by mount point: the audit log's redaction takes out every field with "key" in its name (app/redact.py)."""
        return {"changes": {k: v.model_dump(exclude_unset=True) if isinstance(v, Strict) else v for k, v in self.changes.items()}, "delete": self.delete,
                "add_volumes": {v.key: v.model_dump(exclude_none=True, exclude={"key"}) for v in self.add_volumes}, "digest": self.digest}


class DigestBody(Strict):
    digest: str | None = None

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        return _digest_or_none(v)


class CtResizeBody(DigestBody):
    grow_gb: int = Field(le=MAX_GB)

    @field_validator("grow_gb")
    @classmethod
    def _grows(cls, v):
        if v < 1:
            raise ValueError("Proxmox cannot shrink a volume")
        return v


class CtMoveBody(DigestBody):
    storage: str = Field(min_length=2, max_length=64)
    delete_source: bool

    @field_validator("storage")
    @classmethod
    def _storage_id(cls, v):
        return _storage(v)


class AttachBody(PlacedVolume, DigestBody):
    """An unused volume gets a place again. It is named by the path (`unused[n]`), never by its ID."""


class CtDestroyBody(DestroyBody, DigestBody):
    """The VM's body with a digest: by now `unused0` can be another volume than the one the page showed."""


class CtRevertBody(RevertBody, DigestBody):
    """The VM's body with a digest: by now another change can wait for the same key."""


# ---- Proxmox's property strings ----

def line(props: dict[str, Any], default: str | None = None) -> str:
    """The parts joined; the value of `default` stands alone. The last word on "one value, one property"."""
    parts = []
    for k, v in props.items():
        if v is None:
            continue
        v = str(int(v)) if isinstance(v, bool) else str(v)
        if problem := "a value cannot hold a comma" if "," in v else text_problem(v):  # the write client's rule: it can come from the config
            raise WriteRefused(400, "bad_request", f"{k}: {problem}")
        parts.append(v if k == default else f"{k}={v}")
    return ",".join(parts)


def net_line(current: Any, v: NetValue) -> str:
    was = properties(current or "", "?")
    return line({"name": v.name, "bridge": v.bridge, "hwaddr": v.hwaddr or was.get("hwaddr"), "ip": v.ip, "gw": v.gw, "ip6": v.ip6, "gw6": v.gw6,
                 "tag": v.tag, "firewall": v.firewall, "mtu": v.mtu, "rate": v.rate, "link_down": v.link_down,
                 **{k: was.get(k) for k in KEPT_NET}, "type": lxcpolicy.NET_TYPE})


def volume_line(current: str, v: VolumeOptions) -> str:
    """The volume in `current` (its ID, its size and what is not edited here stay) with the options that `v` gives."""
    props: dict[str, Any] = properties(current, "volume")
    for field in ("mp", "backup", "ro", "acl", "replicate"):
        if field in v.model_fields_set:
            props[field] = getattr(v, field)
    if "quota" in v.model_fields_set:  # false or null: the option goes, not `quota=0`. Left out, it stays as somebody set it in Proxmox
        props.pop("quota", None)
    if "mountoptions" in v.model_fields_set:
        props["mountoptions"] = ";".join(v.mountoptions or []) or None
    return line(props, "volume")


def features_line(current: Any, nesting: bool) -> str | None:
    """The features with this value of `nesting` and every other flag word for word: Proxmox refuses our token any other difference. None when
    there is nothing to change."""
    flags = [x for x in str(current or "").split(",") if x]
    was = [x for x in flags if x.partition("=")[0] == lxcpolicy.ALLOWED_FEATURE]
    if lxcpolicy.switch(was[0].partition("=")[2] if was else 0) is nesting:
        return None
    new = f"{lxcpolicy.ALLOWED_FEATURE}={int(nesting)}"
    return ",".join([new if x in was else x for x in flags] if was else [*flags, new])


# ---- Proxmox's refusals, in our words ----

SENTENCES = ((re.compile(r"got timeout"), "Another task is changing the container: try again in a moment"),
             (re.compile(r"unable to shrink"), "Proxmox cannot shrink a volume"),
             (re.compile(r"insufficient free space|no space left", re.IGNORECASE), "The storage does not have enough free space"))


def refusal(c: Container, e: PveWriteRefused) -> Exception:
    """What our own check would have said when somebody was quicker than it, else a sentence of ours: Proxmox's can repeat a value."""
    said = e.message
    if "detected modified configuration" in said:
        return WriteRefused(409, "conflict", CT_CONFLICT)
    if "protection mode enabled" in said:
        return WriteRefused(409, "protected", PROTECTED)
    if "cannot move volumes of a running container" in said:
        return WriteRefused(409, "wrong_state", RUNNING)
    if "move a volume with snapshots and delete the source" in said:
        return WriteRefused(409, "has_snapshots", SNAPSHOTS)
    if m := re.search(r"\bis locked \(([a-z-]{1,20})\)", said):
        return state_unknown(c.name, m[1], None)
    return PveWriteRefused(e.status, next((text for pattern, text in SENTENCES if pattern.search(said)), "Proxmox refused the change"), e.errors)


CT_CONFLICT = CONFLICT.replace("The VM's", "The container's")
NO_DIGEST = ("Proxmox gave no digest for the container's configuration, so a change by somebody else could not be noticed. Nothing was changed: "
             "reload and try again.")


# ---- the routes ----

def twice(config: dict, keys: frozenset[str], prop: str) -> str | None:
    """The first value that two of `keys` share; a path with a "/" at its end is the same path."""
    seen: set[str] = set()
    for key in sorted(keys & set(config)):
        value = properties(config[key], "volume").get(prop, "").rstrip("/")
        if value in seen:
            return value
        if value:
            seen.add(value)
    return None


def check_digest(c: Container, digest: str | None) -> str:
    """The digest of the config, which is still the one the request was made against; else 409 `conflict`."""
    now = c.config.get("digest")
    if not now:
        raise WriteRefused(409, "conflict", NO_DIGEST)
    # the guard reads two configs: with a change between them, the pending one that is built on would not be the one that was sent for
    if (digest is not None and digest != now) or c.pending.get("digest") != now:
        raise WriteRefused(409, "conflict", CT_CONFLICT, digest=now)
    return now


def register(app: FastAPI, o, cts: Containers) -> None:
    kit = o.kit
    client = o.client

    async def container(node: str, vmid: int, digest: str | None, *, template: bool = False) -> Container:
        """The guard, then: not a template, and the config is still the one the request was made against."""
        c = await cts.guard(node, vmid)
        if c.template and not template:
            raise WriteRefused(409, "template", f"Container {vmid} is a template: only its name, notes, tags and protection can change")
        check_digest(c, digest)
        return c

    def volume(c: Container, key: str, *, active: bool = True) -> str:
        """The value of `key`, a volume that may be changed. `active`: it must be there now, not only after the next start."""
        now, later = c.config.get(key), c.pending.get(key)
        if now is None and later is None:
            raise WriteRefused(404, "not_found", f"{key} is not in the config")
        if c.protected:
            raise WriteRefused(409, "protected", PROTECTED)
        if later is None:
            raise WriteRefused(409, "wrong_state", f"{key} is removed at the next start: revert that first")
        if active and now is None:
            raise WriteRefused(409, "wrong_state", f"{key} is only there after the next start")
        if any("idmap" in properties(v, "volume") for v in (now, later) if v is not None):
            raise WriteRefused(409, "idmap", f"{key} has its own ID mapping (idmap). Overvisor shows such a volume and does not change it")
        return str(later)

    def free(c: Container, key: str) -> None:
        if key in c.config or key in c.pending:
            raise WriteRefused(409, "slot_in_use", f"{key} is in use: pick a free one")

    async def check_bridges(node: str, nets: dict[str, NetValue]) -> None:
        if not nets:
            return
        there = {b.get("iface") for b in await client.get(f"/nodes/{node}/network", {"type": "any_bridge"}) or []}
        for key, v in nets.items():
            if v.bridge not in there:
                raise WriteRefused(400, "bad_request", f"{key}: there is no bridge {v.bridge} on {node}")

    def check_unique(config: dict, changed: set[str]) -> None:
        if changed & NETS and (name := twice(config, NETS, "name")):
            raise WriteRefused(400, "bad_request", f"Two networks are called {name}")
        if changed & VOLUMES and (path := twice(config, VOLUMES, "mp")):
            raise WriteRefused(400, "bad_request", f"Two volumes are mounted at {path}")

    def check_places(c: Container, params: dict[str, Any], placed: set[str]) -> None:
        """The paths of the volumes that this call brings (`placed`) are free now and after the next start: they are plugged in at once, and would
        cover a volume that is still mounted there. On a running container the new path of another volume in the same call can wait, so the
        config as it is counts too; not on a stopped one, where everything applies at once."""
        configs = [*lxcpolicy.after(c.config, c.pending, params)]
        if c.state is not False:
            configs.append({**c.config, **{k: params[k] for k in placed}})
        for config in configs:
            check_unique(config, placed)

    async def send(rec, c: Container, method: str, what: str, params: dict[str, Any]) -> Any:
        try:
            return await cts.call(rec, method, f"{c.path}/{what}", {**params, "digest": c.config.get("digest")})
        except PveWriteRefused as e:
            raise refusal(c, e) from None

    async def write(rec, c: Container, params: dict[str, Any]) -> None:
        """The one config call, when the container would still be one that Overvisor manages."""
        if blocks := lxcpolicy.blocks(*lxcpolicy.after(c.config, c.pending, params)):
            raise not_managed(blocks, "With this change Overvisor would not manage the container any more.")
        await send(rec, c, "PUT", "config", params)

    async def waiting(c: Container) -> list[dict] | None:
        """Proxmox's pending list after the call, as GET /vms/{node}/{vmid}/pending answers it. The change is made, whether this answers or not."""
        try:
            return lxcview.pending_rows(await client.get(f"{c.path}/pending", within=client.status_timeout))
        except PveError:
            return None

    def key_of(key: str, allowed: frozenset[str], why: str) -> str:
        if key not in allowed:
            raise WriteRefused(400, "bad_request", why)
        return key

    async def audited(request: Request, who: Identity, node: str, vmid: int, params: dict, run, **more: Any):
        return await kit.audited(request, who, {"node": node, "vmid": vmid, **more}, params, run, vmid=vmid)

    @app.put("/api/v1/cts/{node}/{vmid}/options")
    async def ct_options(request: Request, node: str, vmid: str, body: CtOptionsBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            await write(rec, await container(node, id_, body.digest, template=body.model_fields_set <= TEMPLATE_OPTIONS), options_params(body, "hostname"))
            return 200, {"ok": True}
        return await audited(request, who, node, id_, body.model_dump(exclude_unset=True), run)

    @app.put("/api/v1/cts/{node}/{vmid}/resources")
    async def ct_resources(request: Request, node: str, vmid: str, body: ResourcesBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        await ask_for_cards(kit.ctx, request, who, f"/nodes/{node}/lxc/{id_}", body)

        async def run(rec):
            if body.digest is None:
                raise WriteRefused(400, "digest_required", "A change to the container's resources needs the digest of the config it is based on "
                                                           "(GET …/vms/{node}/{vmid})")
            c = await container(node, id_, body.digest)
            for key in [*body.delete, *(k for k in body.changes if k in VOLUMES and k not in c.config)]:
                if key not in c.pending:
                    raise WriteRefused(409, "conflict", f"{key} is not in the config (any more): reload", digest=c.config.get("digest"))
            for v in body.add_volumes:
                free(c, v.key)
            if body.add_volumes and c.protected:
                raise WriteRefused(409, "protected", PROTECTED)
            params: dict[str, Any] = {}
            for key, v in body.changes.items():
                if key in VOLUMES:
                    params[key] = volume_line(volume(c, key, active=False), v)
                elif key in NETS:
                    params[key] = net_line(c.pending.get(key) or c.config.get(key), v)
                elif key == "nesting":
                    if (features := features_line(c.pending.get("features"), v)) is not None:
                        params["features"] = features
                else:
                    params[key] = " ".join(v) if isinstance(v, list) else v
            await check_bridges(node, {k: v for k, v in body.changes.items() if k in NETS})
            for v in body.add_volumes:
                await o.storage_on(node, v.storage, "rootdir")
                params[v.key] = volume_line(f"{v.storage}:{v.size_gb}", v)
            if body.delete:
                params["delete"] = ",".join(body.delete)
            later = lxcpolicy.after(c.config, c.pending, params)[1]
            check_unique(later, set(params))
            check_places(c, params, {v.key for v in body.add_volumes})
            if NETS & set(c.pending) and not NETS & set(later):
                cts.confirm(c, body.confirm)
            if params:
                await write(rec, c, params)
            return 200, {"ok": True, "added": {v.key: v.storage for v in body.add_volumes}, "pending": await waiting(c)}
        return await audited(request, who, node, id_, body.audit_params(), run)

    @app.put("/api/v1/cts/{node}/{vmid}/volumes/{key}/resize")
    async def ct_resize(request: Request, node: str, vmid: str, key: str, body: CtResizeBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        key = key_of(key, VOLUMES, "Only rootfs and a mount point (mp0 to mp255) can grow")

        async def run(rec):
            c = await container(node, id_, body.digest)
            volume(c, key)
            return kit.task_answer(await send(rec, c, "PUT", "resize", {"disk": key, "size": f"+{body.grow_gb}G"}), node)
        return await audited(request, who, node, id_, body.model_dump(exclude_none=True), run, volume=key)

    @app.post("/api/v1/cts/{node}/{vmid}/volumes/{key}/move")
    async def ct_move(request: Request, node: str, vmid: str, key: str, body: CtMoveBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        key = key_of(key, VOLUMES, "Only rootfs and a mount point (mp0 to mp255) can move")

        async def run(rec):
            c = await container(node, id_, body.digest)
            value = volume(c, key)
            if c.running:
                raise WriteRefused(409, "wrong_state", RUNNING)
            if properties(value, "volume")["volume"].partition(":")[0] == body.storage:
                raise WriteRefused(400, "bad_request", f"{key} is already on {body.storage}")
            await o.storage_on(node, body.storage, "rootdir")
            if body.delete_source and await cts.snapshot_names(c.path, c.name):
                raise WriteRefused(409, "has_snapshots", SNAPSHOTS)
            params = {"volume": key, "storage": body.storage, "delete": body.delete_source}
            return kit.task_answer(await send(rec, c, "POST", "move_volume", params), node)
        return await audited(request, who, node, id_, body.model_dump(exclude_none=True), run, volume=key)

    @app.post("/api/v1/cts/{node}/{vmid}/volumes/{key}/detach")
    async def ct_detach(request: Request, node: str, vmid: str, key: str, body: DetachBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        key = key_of(key, VOLUMES - {"rootfs"}, "Only a mount point (mp0 to mp255) can be detached")

        async def run(rec):
            c = await container(node, id_, body.digest)
            volume(c, key)
            cts.confirm(c, body.confirm)
            await write(rec, c, {"delete": key})
            return 200, {"ok": True, "pending": await waiting(c)}
        return await audited(request, who, node, id_, body.model_dump(exclude_none=True), run, volume=key)

    @app.post("/api/v1/cts/{node}/{vmid}/volumes/{key}/attach")
    async def ct_attach(request: Request, node: str, vmid: str, key: str, body: AttachBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        key = key_of(key, UNUSED, "Only an unused volume (unusedN) can be attached")

        async def run(rec):
            c = await container(node, id_, body.digest)
            value = volume(c, key)
            free(c, body.key)
            params = {body.key: volume_line(value, body)}
            check_places(c, params, {body.key})
            await write(rec, c, params)
            return 200, {"ok": True, "pending": await waiting(c)}
        return await audited(request, who, node, id_, {body.key: body.model_dump(exclude_none=True, exclude={"key"})}, run, volume=key)

    @app.delete("/api/v1/cts/{node}/{vmid}/volumes/{key}")
    async def ct_delete_volume(request: Request, node: str, vmid: str, key: str, body: CtDestroyBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        key = key_of(key, UNUSED, "Only an unused volume (unusedN) can be deleted: detach it first")

        async def run(rec):
            c = await container(node, id_, body.digest)
            volume(c, key)
            cts.confirm(c, body.confirm)
            await write(rec, c, {"delete": key})  # Proxmox removes the volume with its entry
            return 200, {"ok": True}
        return await audited(request, who, node, id_, body.model_dump(exclude_none=True), run, volume=key)

    @app.post("/api/v1/cts/{node}/{vmid}/pending/revert")
    async def ct_revert(request: Request, node: str, vmid: str, body: CtRevertBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        await ask_for_cards(kit.ctx, request, who, f"/nodes/{node}/lxc/{id_}", body)

        async def run(rec):
            if other := [k for k in body.keys if k not in EDITABLE | UNUSED]:
                raise WriteRefused(400, "bad_request", f"{', '.join(other)}: Overvisor does not change this. Revert it in Proxmox")
            c = await container(node, id_, body.digest)
            rows = await client.get(f"{c.path}/pending", within=client.status_timeout) or []
            pending = {r.get("key") for r in rows if isinstance(r, dict) and ("pending" in r or r.get("delete"))}
            if missing := [k for k in body.keys if k not in pending]:
                raise WriteRefused(409, "not_pending", f"Nothing pending for {', '.join(missing)}")
            await write(rec, c, {"revert": ",".join(body.keys)})
            return 200, {"ok": True, "pending": await waiting(c)}
        return await audited(request, who, node, id_, {"revert": body.keys, **({"digest": body.digest} if body.digest else {})}, run)
