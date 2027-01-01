# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moving a VM to another cluster: where it can go, and what stands in its way. The contract is in api/README.md.

Proxmox copies the VM itself (`remote_migrate` on the VM's node) and refuses much of what cannot work only after hours of copying. So everything it would refuse
is asked before, and what cannot be asked is "unknown", which stops a move like a refusal does.

- Everything that is sent is built from clusters.json, from answers of the two clusters and from validated IDs. The browser names no host.
- What the token of the target cluster may do is asked with that cluster's read token (`access/permissions?userid=`). So its secret goes nowhere but into the one
  request that starts the move (app/pve_ops.py). Whether the secret itself is right, only that request shows.
- That the VM moved is said only by both clusters, read after the task has ended (`verdict`). The end of the task alone says nothing: a kept original stays locked, and a
  move that was stopped leaves a part of the VM on the target. Commands that delete a copy are given only for one that never ran, or when the other one is there.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import ssl
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator

from . import fwuse
from .auth import Identity
from .clusters import CLUSTER_ID_RE
from .config import ConfigError, read_token, tls_context
from .hardware import BRIDGE_RE, disk_kind, is_disk_key, nets, parse_props, split_key
from .jobs import Chain, Step, StepFailed, phase_of
from .lxcview import size_bytes
from .netreads import look_gate
from .pve import PveHttpError, PveNoAnswer, PveUnauthorized, PveUnreachable, single
from .pve_ops import MoveTo, PersonRefused, PveWriteUncertain
from .state import StateError
from .writes import DIGEST_RE, NODE_RE, STORAGE_ID_RE, Strict, WriteHelpers, WriteRefused

log = logging.getLogger("overvisor.pve")
READ_SECONDS = 12.0  # for one read of a plan, whichever address answers
REACH_SECONDS = 15.0  # a firewall that drops packets makes Proxmox wait; the page's request ends after 45 s
IDENTIFY_SECONDS = 4.0
NO_ANSWER = "no answer in time"
LOOKS = 5  # how often both clusters are read after the task, until they show a VM that has moved
ROUTE = "/api/v1/vms/{node}/{vmid}/move"
MIB, GIB = 2**20, 2**30
CLOUDINIT = 4 * MIB  # the size that Proxmox gives a cloud-init drive; the config does not always say it

# What the token needs on the target, by path
ON_ROOT = ("Sys.Audit", "Sys.Incoming")
ON_VM = ("VM.Allocate", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk", "VM.Config.HWType", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options")
# The options that a token with these privileges may set. Of any other one nobody knows it here, and Proxmox would say so only after the copy.
SETTABLE = frozenset("""acpi agent allow-ksm audio0 autostart balloon bios boot bootdisk cicustom cipassword citype ciupgrade ciuser cores cpu cpulimit cpuunits description hotplug keyboard kvm
    localtime machine memory migrate_downtime migrate_speed name nameserver numa onboot ostype protection reboot scsihw searchdomain shares smbios1 sockets sshkeys startdate
    tablet tags tdf template vcpus vga vmgenid watchdog""".split())
NOT_OPTIONS = frozenset({"digest", "meta", "lock", "parent", "cipassword_set"})
INDEXED = re.compile(r"^(?:numa|net|ipconfig|unused|scsi|virtio|sata|ide|serial|parallel|usb|hostpci|virtiofs)\d+\Z")
DEVICE = re.compile(r"^(?:hostpci|usb|parallel|virtiofs)\d+\Z")
VERSION = re.compile(r"pve-manager/(\d+(?:\.\d+)*)")


class PlanBody(Strict):
    cluster: str
    node: str
    vmid: int | None = Field(default=None, ge=100, le=999_999_999)
    storages: dict[str, str] | None = Field(default=None, max_length=64)
    bridges: dict[str, str] | None = Field(default=None, max_length=64)
    online: bool | None = None

    @field_validator("cluster")
    @classmethod
    def _cluster(cls, v):
        if not CLUSTER_ID_RE.fullmatch(v):
            raise ValueError("not a cluster of clusters.json")
        return v

    @field_validator("node")
    @classmethod
    def _node(cls, v):
        if not NODE_RE.fullmatch(v):
            raise ValueError("not a node name")
        return v

    @field_validator("storages")
    @classmethod
    def _storages(cls, v):
        if v is not None and not all(STORAGE_ID_RE.fullmatch(x) and len(x) <= 64 for pair in v.items() for x in pair):
            raise ValueError("storage IDs only")
        return v

    @field_validator("bridges")
    @classmethod
    def _bridges(cls, v):
        if v is not None and not all(BRIDGE_RE.fullmatch(x) for pair in v.items() for x in pair):
            raise ValueError("bridge names only")
        return v


class MoveBody(PlanBody):
    vmid: int = Field(ge=100, le=999_999_999)
    storages: dict[str, str] = Field(max_length=64)
    bridges: dict[str, str] = Field(max_length=64)
    online: bool
    digest: str
    after: Literal["keep", "delete"]
    confirm: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        if not DIGEST_RE.fullmatch(v):
            raise ValueError("digest is the config's SHA1 (hex)")
        return v


@dataclass
class Copying:
    """What a move that goes on takes on one storage of its target."""
    to: tuple[str, int]  # (cluster, number)
    storage: tuple[str, str]  # its ID, and its node when it is not shared
    need: int
    free: int  # when the move began, less what the moves before it had still to copy


@dataclass
class Peers:
    """The other clusters of clusters.json, filled when all of them are there (app/main.py), and what is being moved now, over all of them."""
    runtimes: dict[str, Any] = field(default_factory=dict)
    identity: Any = None
    moving: set[tuple[str, int]] = field(default_factory=set)  # (cluster, number): what is being moved, and the numbers that it moves to
    copying: list[Copying] = field(default_factory=list)  # in the order in which they began

    def still_to_copy(self, cluster: str, storage: tuple[str, str], free: int) -> int:
        """What the moves that go on will still take of the space that is free now. What has gone since a move began counts as copied, for the oldest move first."""
        return sum(min(c.need, max(0, c.need - (c.free - free))) for c in self.copying if (c.to[0], c.storage) == (cluster, storage))

    def release(self, mine: set[tuple[str, int]]) -> None:
        """A move has ended, or did not begin. What it copied must not count as copied by the moves that began before it."""
        self.moving -= mine
        for c in [c for c in self.copying if c.to in mine]:
            for older in self.copying[:self.copying.index(c)]:
                if (older.to[0], older.storage) == (c.to[0], c.storage):
                    older.free -= c.need
            self.copying.remove(c)

    def connect(self, runtimes: dict[str, Any], identity: Any) -> None:
        self.runtimes, self.identity = runtimes, identity
        for cid, rt in runtimes.items():
            if rt.ops is not None:
                rt.ops.move_targets = frozenset(e for other, x in runtimes.items() if other != cid for e in x.entry.endpoints)


@dataclass(frozen=True)
class Unread:
    """A read that gave no answer: why, in words."""
    why: str


async def read(what: str, answer: Awaitable[Any]) -> Any:
    try:
        return await asyncio.wait_for(answer, READ_SECONDS)
    except (TimeoutError, PveNoAnswer):
        why = "no answer in time"
    except PveUnauthorized:
        why = "the read token may not read it"
    except PveUnreachable:
        why = "no address of the cluster answered"
    except PveHttpError as e:
        why = f"Proxmox answered {e.status}"
    return Unread(f"{what} could not be read: {why}")


def host_of(endpoint: str) -> str:
    return urlsplit(endpoint).hostname or ""


def same_address(a: Any, b: str) -> bool:
    try:
        return ipaddress.ip_address(str(a)) == ipaddress.ip_address(b)
    except ValueError:
        return False


async def certificate(endpoint: str, ca_file: str) -> str:
    """The SHA-256 of the certificate that the address shows, as Proxmox writes it. It was verified with the CA and for that address first: else ssl.SSLError."""
    u = urlsplit(endpoint)
    _, writer = await asyncio.open_connection(u.hostname, u.port, ssl=tls_context(ca_file), server_hostname=u.hostname)
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    finally:
        writer.close()
    return hashlib.sha256(der).digest().hex(":").upper()


# ---- the config ----

def _order(key: str) -> tuple[str, int]:
    return split_key(key) or (key, 0)


def volume_of(value: Any) -> str:
    return parse_props(value, "file").get("file", "")


def drives(cfg: dict) -> list[str]:
    return sorted((k for k in cfg if is_disk_key(k) or re.fullmatch(r"unused\d+", k)), key=_order)


def disks(cfg: dict) -> list[dict]:
    """Every volume that goes along: also the cloud-init drive, and unused disks, which would be lost with the original."""
    out = []
    for k in drives(cfg):
        volume, kind = volume_of(cfg[k]), disk_kind(cfg[k])
        if kind in ("disk", "cloudinit") and ":" in volume and not volume.startswith("/"):
            size = size_bytes(parse_props(cfg[k], "file").get("size"))
            out.append({"key": k, "storage": volume.split(":", 1)[0], "size": CLOUDINIT if size is None and kind == "cloudinit" else size})
    return out


def needed(its_disks: list[dict], storages: dict[str, str | None]) -> dict[str, int]:
    """{storage of the target: bytes}, for disks whose size is known."""
    need: dict[str, int] = {}
    for d in its_disks:
        if (to := storages[d["storage"]]) is not None:
            need[to] = need.get(to, 0) + d["size"]
    return need


def tags_of(cfg: dict) -> list[str]:
    return [t for t in re.split(r"[;,\s]+", str(cfg.get("tags") or "")) if t]


def nics(cfg: dict) -> list[dict]:
    out = []
    for k in nets(cfg):
        p = parse_props(cfg[k], "model")
        out.append({"key": k, "bridge": p.get("bridge") or None, "tag": int(p["tag"]) if p.get("tag", "").isdigit() else None})
    return out


def lan_tags(cfg: dict, bridge: str) -> set[str]:
    """The VLANs of the VM's cards on that bridge, "" for the bridge itself: also for a card with several."""
    return {str(n["tag"] or "") for n in nics(cfg) if n["bridge"] == bridge} | {"" for k in nets(cfg) if (p := parse_props(cfg[k], "model")).get("bridge") == bridge and "trunks" in p}


def identity_of(cfg: dict) -> str:
    return parse_props(cfg.get("meta"), "_").get("uid") or parse_props(cfg.get("smbios1"), "_").get("uuid", "")


def same_guest(a: dict, b: dict) -> bool | None:
    """Do two configs belong to the same VM? By Proxmox's own identity of it, else by the UUID that its BIOS shows; None: nobody can say."""
    for key in ("meta", "smbios1"):
        x, y = (parse_props(c.get(key), "_").get("uid" if key == "meta" else "uuid", "").lower() for c in (a, b))
        if x and y:
            return x == y
    return None


def fill(chosen: dict[str, str | None], there: list[str]) -> dict[str, str | None]:
    """Proxmox wants a map even when the VM has no disk or no card. Then it names a storage or bridge of the target, for itself."""
    return chosen or {x: x for x in there[:1]}


# ---- the checks ----

@dataclass
class Facts:
    """What was read. Every value may be an Unread instead."""
    node: str
    vmid: int
    name: str
    config: dict
    status: dict
    to: str  # the target's name
    to_node: str
    to_address: str
    port: int
    to_vmid: int
    online: bool
    storages: dict[str, str | None]
    bridges: dict[str, str | None]
    taken: Any
    reached: Any  # Proxmox's words
    fingerprint: Any
    snapshots: Any
    replication: Any
    pending: Any
    node_status: Any
    firewall: Any  # what its rules name: a set of fwuse.Thing
    to_cluster: Any  # cluster/status, asked of the address itself
    to_status: Any
    to_storages: Any  # rows
    to_bridges: Any  # {name: its zone}
    to_firewall: Any  # what the target's cluster has: a set of fwuse.Thing
    machines: Any
    to_options: Any = None  # cluster/options of the target; read only when the VM has tags
    copying: dict[str, int] = field(default_factory=dict)  # {storage: what the moves that go on have still to copy to it}
    rights: Any = None  # {path: the token's privileges there}
    needs: dict[str, set[str]] = field(default_factory=dict)
    twins: Any = None  # [(number, name, its config)]


CHECKS: list[tuple[str, Callable[[Facts], tuple]]] = []


class NotKnown(Exception):
    pass


def check(id_: str):
    def add(fn):
        CHECKS.append((id_, fn))
        return fn
    return add


def got(value: Any) -> Any:
    if isinstance(value, Unread):
        raise NotKnown(value.why)
    return value


def judge(f: Facts) -> list[dict]:
    """Every check: (state, text) or (state, text, fix). What could not be read or understood is never "ok"."""
    out = []
    for id_, fn in CHECKS:
        try:
            state, text, *fix = fn(f)
        except NotKnown as e:
            state, text, fix = "unknown", str(e), []
        except (TypeError, ValueError, KeyError, AttributeError, IndexError):
            state, text, fix = "unknown", "Proxmox's answer was not understood", []
        out.append({"id": id_, "state": state, "text": text, "fix": fix[0] if fix else None})
    return out


def listed(things: Any) -> str:
    return ", ".join(str(x) for x in things)


def gib(n: float) -> str:
    return f"{n / GIB:.1f} GiB"


@check("reach")
def _reach(f):
    where, open_it = f"{f.to_node} ({f.to_address}) on port {f.port}", f"Let {f.node} open TCP connections to that address and port"
    if isinstance(f.reached, Unread) and f.reached.why.endswith(NO_ANSWER):  # what a firewall that drops packets looks like
        return "unknown", f.reached.why, f"A firewall may be in the way. {open_it}"
    said = got(f.reached)
    if re.search(r"\b501\b.*\bmethod 'HEAD' not available", said, re.IGNORECASE):
        return "ok", f"{f.node} reaches {where}"
    if m := re.search(r"Can't connect to \S+(?: \(([\w ,.'-]{1,80})\))?", said):
        return "blocked", f"{f.node} cannot reach {where}" + (f": {m[1]}" if m[1] else ""), open_it
    raise NotKnown(f"Whether {f.node} reaches {where} is not known: something else answered")


@check("certificate")
def _certificate(f):
    if isinstance(f.fingerprint, ssl.SSLError):
        return "blocked", f"The certificate of {f.to_node} does not verify with the CA of {f.to}", "Correct `ca` of that cluster in clusters.json, or the node's certificate"
    got(f.fingerprint)
    return "ok", f"The certificate of {f.to_node} was verified"


@check("rights")
def _rights(f):
    has = got(f.rights)
    lacks = {path: sorted(needed - has[path]) for path, needed in f.needs.items() if needed - has[path]}
    if lacks:
        return "blocked", "The incoming token lacks " + "; ".join(f"{listed(privs)} on {path}" for path, privs in sorted(lacks.items())), f"Give it these privileges in {f.to}"
    return "ok", "The incoming token has the privileges for this move"


@check("node")
def _node(f):
    rows = got(f.to_cluster)
    here = [r["name"] for r in rows if r.get("type") == "node" and r.get("local")]
    if len(here) != 1:
        raise NotKnown(f"Which node answers at {f.to_address} is not known")
    if here[0] != f.to_node:
        return "blocked", f"{f.to_address} is {here[0]}, not {f.to_node}"
    if any(r.get("type") == "cluster" and not r["quorate"] for r in rows):
        return "blocked", f"{f.to} has no quorum"
    ours, theirs = (VERSION.search(got(s)["pveversion"])[1] for s in (f.node_status, f.to_status))
    if [int(x) for x in theirs.split(".")] < [int(x) for x in ours.split(".")]:
        return "blocked", f"{f.to_node} runs Proxmox VE {theirs}, older than {ours} on {f.node}", f"Update {f.to_node}"
    return "ok", f"{f.to_node} answers, with Proxmox VE {theirs}"


@check("vmid")
def _vmid(f):
    if got(f.taken):
        return "blocked", f"The number {f.to_vmid} is taken in {f.to}", "Choose another number"
    return "ok", f"The number {f.to_vmid} is free in {f.to}"


@check("running")
def _running(f):
    if f.status["status"] == "running" and not f.online:
        return "blocked", "The VM runs", "Move it live, or shut it down first"
    return "ok", "The VM runs and moves live" if f.online else "The VM is stopped"


@check("lock")
def _lock(f):
    lock = f.config.get("lock") or f.status.get("lock")
    return ("blocked", f"The VM is locked ({lock})", "Wait until the task that holds it has ended") if lock else ("ok", "Not locked")


@check("ha")
def _ha(f):
    if int(f.status["ha"]["managed"]):
        return "blocked", "HA manages the VM", "Remove it from HA"
    return "ok", "Not in HA"


@check("replication")
def _replication(f):
    jobs = [r["id"] for r in got(f.replication) if int(r["guest"]) == f.vmid]
    return ("blocked", f"Replication job {listed(jobs)}", "Remove the job") if jobs else ("ok", "No replication job")


@check("snapshots")
def _snapshots(f):
    names = [s["name"] for s in got(f.snapshots) if s["name"] != "current"]
    return ("blocked", f"Snapshots: {listed(names)}", "Delete them") if names else ("ok", "No snapshots")


@check("iso")
def _iso(f):
    found = [f"{k}: {volume_of(f.config[k])}" for k in drives(f.config) if disk_kind(f.config[k]) == "cdrom" and volume_of(f.config[k]) not in ("", "none")]
    return ("blocked", f"In a drive: {listed(found)}", "Eject it") if found else ("ok", "No ISO in a drive")


@check("devices")
def _devices(f):
    found = sorted((k for k, v in f.config.items() if DEVICE.fullmatch(k) or re.fullmatch(r"serial\d+", k) and v != "socket"), key=_order)
    found += [k for k in drives(f.config) if disk_kind(f.config[k]) == "disk" and (":" not in volume_of(f.config[k]) or volume_of(f.config[k]).startswith("/"))]
    return ("blocked", f"Bound to {f.node}: {listed(found)}", "Remove them from the VM") if found else ("ok", "No devices of the node")


@check("rootonly")
def _rootonly(f):
    if found := [k for k in ("args", "hookscript") if k in f.config]:
        return "blocked", f"Only root can set {listed(found)}", "Remove it from the VM"
    if "startup" in f.config:
        return "blocked", "The start order needs a right that the incoming token does not have", "Remove it from the VM's options, set it again after the move"
    if odd := sorted(k for k in f.config if not (k in SETTABLE | NOT_OPTIONS or INDEXED.fullmatch(k) or is_disk_key(k))):
        return "unknown", f"Whether a token may set {listed(odd)} is not known", "Remove it from the VM"
    return "ok", "No options that only root can set"


@check("tags")
def _tags(f):
    if not (tags := tags_of(f.config)):
        return "ok", "No tags"
    options = got(f.to_options)
    access, registered = options.get("user-tag-access") or {}, options.get("registered-tags") or []
    access = parse_props(access, "_") if isinstance(access, str) else access
    registered = {t.lower() for t in (re.split(r"[;,\s]+", registered) if isinstance(registered, str) else registered)}
    if refused := tags if access.get("user-allow", "free") != "free" else [t for t in tags if t.lower() in registered]:
        return "blocked", f"{f.to} does not let the incoming token set {listed(refused)}", "Remove these tags from the VM, set them again after the move"
    return "ok", f"The incoming token may set the VM's tags in {f.to}"


@check("cicustom")
def _cicustom(f):
    return ("blocked", "Custom cloud-init files (cicustom)", "Remove them from the VM") if f.config.get("cicustom") else ("ok", "No custom cloud-init files")


def cpu_type(cfg: dict) -> str:
    return parse_props(cfg.get("cpu"), "cputype").get("cputype", "")


@check("cpu_custom")
def _cpu_custom(f):
    kind = cpu_type(f.config)
    return ("blocked", f"Custom CPU model {kind}", "Choose one of Proxmox's own") if kind.startswith("custom-") else ("ok", "No custom CPU model")


@check("linked")
def _linked(f):
    if int(f.config.get("template") or 0):
        return "blocked", "It is a template"
    base = [k for k in drives(f.config) if re.search(r"[:/]base-", volume_of(f.config[k]))]
    return ("blocked", f"Linked clone: {listed(base)}", "Make a full clone and move that") if base else ("ok", "Not a linked clone")


@check("space")
def _space(f):
    avail = {r["storage"]: int(r["avail"]) for r in got(f.to_storages)}
    for d in disks(f.config):
        if d["size"] is None:
            return "unknown", f"The size of {d['key']} is not known", "Attach the unused disk or delete it" if d["key"].startswith("unused") else None
    others = f.copying
    if full := [f"{s}: {gib(n)} needed, {gib(avail[s])} free" + (f", of which other moves still need {gib(others[s])}" if others.get(s) else "")
                for s, n in sorted(needed(disks(f.config), f.storages).items()) if n > avail[s] - others.get(s, 0)]:
        return "blocked", "; ".join(full), "Choose another storage, or make room"
    return "ok", "The disks fit"


@check("cpu")
def _cpu(f):
    kind = cpu_type(f.config)
    if not f.online or kind not in ("host", "max"):  # both give the guest what the node's CPU has
        return "ok", "The CPU type does not depend on the node"
    ours, theirs = (got(s)["cpuinfo"]["model"] for s in (f.node_status, f.to_status))
    if ours != theirs:
        return "blocked", f"CPU type {kind}, but the nodes differ: {ours}, {theirs}", "Shut it down and move it stopped"
    return "ok", "Both nodes have the same CPU"


@check("machine")
def _machine(f):
    if not f.online:
        return "ok", "The machine version is chosen at the next start"
    runs = f.status["running-machine"].removesuffix("+pve0")
    if runs not in {m["id"].removesuffix("+pve0") for m in got(f.machines)}:
        return "blocked", f"{f.to_node} does not have the machine version {runs}", "Shut it down and move it stopped"
    return "ok", f"{f.to_node} has the machine version {runs}"


@check("identity")
def _identity(f):
    twins = [(f"{vmid} ({name})", same_guest(f.config, got(cfg))) for vmid, name, cfg in got(f.twins)]
    if same := [who for who, is_same in twins if is_same]:
        return "blocked", f"{f.to} has this VM already: {listed(same)}", "It is the original of an earlier move, or a copy: delete it first, if it is not needed"
    if open_ := [who for who, is_same in twins if is_same is None]:
        return "warn", f"Whether {listed(open_)} in {f.to} is this VM is not known: nothing there identifies it", "Look at it: it may be the original of an earlier move, or a copy"
    return "ok", f"No guest of this name or number in {f.to} is the same VM"


@check("groups")
def _groups(f):
    if not (named := got(f.firewall)):
        return "ok", "Its firewall names nothing of the cluster"
    lacks = sorted(f"{fwuse.WORDS[kind]} {name}" for kind, name in named - got(f.to_firewall))
    if lacks:
        return "warn", f"Its firewall names what {f.to} does not have: {listed(lacks)}", f"Create them in {f.to}"
    return "ok", f"{f.to} has every group, alias and IP set that its firewall names"


@check("pending")
def _pending(f):
    keys = [r["key"] for r in got(f.pending) if "pending" in r or r.get("delete")]
    return ("warn", f"Changes that wait for a restart will be lost: {listed(keys)}", "Restart the VM first") if keys else ("ok", "No pending changes")


@check("memory")
def _memory(f):
    mib = re.fullmatch(r"(?:current=)?(\d+)", str(f.config.get("memory") or "512").split(",")[0])
    free = int(got(f.to_status)["memory"]["free"])
    if int(mib[1]) * MIB > free:
        return "warn", f"The VM has {gib(int(mib[1]) * MIB)}, {f.to_node} has {gib(free)} free"
    return "ok", f"{f.to_node} has enough free memory"


# ---- after the move: what is where ----

ASLEEP = frozenset({"inmigrate", "postmigrate", "finish-migrate", "prelaunch"})  # QEMU is there, but the guest does not run


@dataclass(frozen=True)
class Side:
    """One cluster's answer about the VM. `why`: it gave none, and nothing else counts."""
    why: str | None = None
    there: bool = False
    same: bool | None = None  # is it this VM? None: nobody can say
    status: str = ""
    qmp: str | None = None
    lock: str | None = None
    node: str = ""
    digest: str | None = None  # of its config

    @property
    def runs(self) -> bool:
        return self.there and self.status == "running" and self.qmp not in ASLEEP

    @property
    def told(self) -> str:
        if self.why:
            return f"not known ({self.why})"
        if not self.there:
            return "nothing with this number"
        if self.same is False:
            return "another guest has this number"
        state = "runs" if self.runs and self.qmp in (None, "running") else f"{self.status} ({self.qmp})" if self.status == "running" else self.status
        return state + (f", locked ({self.lock})" if self.lock else "") + ("; whether it is this VM is not known" if self.same is None else "")


@dataclass(frozen=True)
class Where:
    cluster: str  # its ID
    name: str
    node: str
    vmid: int

    def __str__(self) -> str:
        return f"VM {self.vmid} on {self.node} in {self.name}"

    def shell(self, *lines: str) -> dict:
        return {"cluster": self.cluster, "node": self.node, "lines": [x.format(self.vmid) for x in lines]}


UNLOCK, STOP, DESTROY = "qm unlock {}", "qm stop {}", "qm destroy {} --purge"


def verdict(src: Where, dst: Where, s: Side, t: Side, *, online: bool, delete: bool, ended: bool, succeeded: bool = False) -> tuple[str, str, list[dict]]:
    """(state, text, commands): what the two clusters say, as it is. Only here it is said that a VM moved. succeeded: Proxmox said so at the end of the task."""
    both = f"{src}: {s.told}. {dst}: {t.told}."
    if s.runs and t.runs and s.same is not False and t.same is not False:
        return "both", f"BOTH COPIES RUN. Shut one of them down now, or two machines work with the same name, addresses and data. {both}", []
    if s.why or t.why or not ended:
        return "unknown", f"Whether the VM moved is not known{'' if ended else ', and the task may still run'}. {both}", []
    kept = s.there and s.same is True and s.status == "stopped" and s.lock == "migrate"
    arrived = t.there and t.same is True and not t.lock and (t.runs and t.qmp in (None, "running") if online else t.status == "stopped")
    if arrived and (kept if not delete else not s.there):
        return "moved", f"Moved. {both}", []
    if arrived and kept:
        return "not_deleted", f"Moved, but the original was not deleted. {both}", [src.shell(UNLOCK, DESTROY)]
    free = [src.shell(UNLOCK)] if kept else []
    # After a task that succeeded, a target that does not show the VM hides it: the read token may not see it, or a node that is cut off answered
    if s.there and s.same is not False and not t.there and not succeeded:
        return "original", f"Not moved. {both}", free
    # A part that never ran. After a live move a stopped copy may have run, and be the newer one, unless the original still runs. A stopped one that
    # nothing identifies may be another VM's kept original
    never_ran = t.there and t.same is not False and not t.runs and (t.qmp == "inmigrate" or t.same and t.lock == "migrate" and t.status == "stopped" and (not online or s.runs))
    if s.there and s.same is True and never_ran:
        return "leftover", f"Not moved. A part was left in {dst.name}. {both}", [dst.shell(UNLOCK, STOP, DESTROY), *free]
    return "unclear", f"Not as it should be: look at both before you delete anything. {both}", [dst.shell(UNLOCK)] if t.runs and t.same and t.lock == "migrate" and not s.runs else []


# ---- reading ----

@dataclass
class Plan:
    data: dict
    config: dict
    endpoint: str
    fingerprint: str | None
    storages: dict[str, str | None]  # as they are sent: never empty when the target has any
    bridges: dict[str, str | None]
    source: str | None  # the source node's own address, when it is in clusters.json
    takes: list[Copying]  # what it will take on the target's storages, when it is ready


class Moves:
    def __init__(self, cid: str, h: WriteHelpers, peers: Peers, prov: Any):
        self.cid, self.h, self.ctx, self.peers = cid, h, h.ctx, peers
        self.jobs, self.steps, self.store = prov.jobs, prov.shared, prov.store

    # ---- where to ----

    async def refusal(self, rt: Any, who: Identity) -> str | None:
        """Why no VM can be moved into that cluster, as far as clusters.json and its identity say."""
        e, ids = rt.entry, self.peers.identity
        if not e.incoming_token_id:
            return "No incoming token in clusters.json"
        if rt.client is None:
            return "Misconfigured"
        try:
            read_token(e.incoming_token_file or "")
        except ConfigError:
            return "Its incoming token file is missing or unusable"
        if not rt.identity_checked and (task := ids.ensure(rt, force=True)):
            await asyncio.wait([task], timeout=IDENTIFY_SECONDS)
        if rt.duplicate_of:
            return f"The same Proxmox cluster as {self.ctx.roles.named(who, [rt.duplicate_of])}"
        if not rt.identity_checked:
            return "Not reachable"
        return "Not identified yet" if ids.waits_for(e.id) else None

    @staticmethod
    def nodes_of(rt: Any, rows: Any) -> list[dict]:
        """The nodes with the address of clusters.json that is theirs."""
        out = []
        for r in rows if isinstance(rows, list) else []:
            if isinstance(r, dict) and r.get("type") == "node" and NODE_RE.fullmatch(str(r.get("name"))):
                ep = next((e for e in rt.entry.endpoints if same_address(r.get("ip"), host_of(e))), None)
                why = "Offline" if not r.get("online") else None if ep else "Its address is not in clusters.json"
                out.append({"node": r["name"], "endpoint": ep, "reason": why})
        return sorted(out, key=lambda n: n["node"])

    async def target(self, rt: Any, who: Identity) -> tuple[str | None, list[dict], Any]:
        """(why not, its nodes, its cluster/status)"""
        if why := await self.refusal(rt, who):
            return why, [], None
        rows = await read("The cluster", rt.client.get("/cluster/status"))
        if isinstance(rows, Unread):
            return "Not reachable", [], None
        nodes = self.nodes_of(rt, rows)
        return None if any(n["reason"] is None for n in nodes) else "None of its nodes is ready", nodes, rows

    def runtime(self, cluster: str, who: Identity) -> Any:
        """The other cluster, when this person is admin there. None else, whatever the reason: a cluster that is hidden is not told from one that does not exist."""
        return self.peers.runtimes.get(cluster) if cluster != self.cid and self.ctx.roles.is_admin(who, cluster) else None

    async def targets(self, who: Identity) -> list[dict]:
        others = [rt for cid in self.peers.runtimes if (rt := self.runtime(cid, who)) is not None]
        found = await asyncio.gather(*(self.target(rt, who) for rt in others))
        return [{**rt.entry.public(), "ready": why is None, "reason": why,
                 "nodes": [{"node": n["node"], "ready": n["reason"] is None, "reason": n["reason"]} for n in nodes]} for rt, (why, nodes, _) in zip(others, found)]

    def other(self, cluster: str, who: Identity) -> Any:
        """`runtime`, or the refusal."""
        if (rt := self.runtime(cluster, who)) is None:
            raise WriteRefused(400, "bad_request", "cluster: another cluster of clusters.json")
        return rt

    async def resolve(self, cluster: str, node: str, who: Identity) -> tuple[Any, str, list]:
        """(the target's runtime, the node's own address, the cluster's status), or a refusal."""
        rt = self.other(cluster, who)
        why, nodes, rows = await self.target(rt, who)
        row = next((n for n in nodes if n["node"] == node), None)
        if why is None or why == "None of its nodes is ready":
            why = "No such node" if row is None else row["reason"]
        if why:
            raise WriteRefused(409, "target_not_ready", f"{rt.entry.name}{f', {node}' if row else ''}: {why}")
        return rt, row["endpoint"], rows

    # ---- the plan ----

    async def _taken(self, client: Any, vmid: int) -> Any:
        async def ask():
            try:
                await client.get("/cluster/nextid", {"vmid": str(vmid)})
                return False
            except PveHttpError as e:
                if e.status != 400:
                    raise
                return True
        return await read(f"Whether {vmid} is free", ask())

    async def _reached(self, node: str, endpoint: str, own: Any) -> Any:
        try:
            return await asyncio.wait_for(self.ctx.ops.reach(node, endpoint, own), REACH_SECONDS)
        except (TimeoutError, PveWriteUncertain):
            why = NO_ANSWER
        except PersonRefused as e:
            if e.status == 401:
                raise
            why = e.detail
        except PveUnauthorized:
            why = "the ops token may not ask"
        except PveUnreachable:
            why = "no address of the cluster answered"
        return Unread(f"Whether {node} reaches {host_of(endpoint)} on port {urlsplit(endpoint).port} is not known: {why}")

    @staticmethod
    async def _fingerprint(endpoint: str, ca: str) -> Any:
        try:
            return await asyncio.wait_for(certificate(endpoint, ca), READ_SECONDS)
        except ssl.SSLCertVerificationError as e:
            return e
        except (OSError, TimeoutError, ConfigError) as e:  # an SSLError is an OSError
            return Unread(f"The certificate could not be read ({type(e).__name__})")

    async def _firewall(self, node: str, vmid: int) -> Any:
        """What the VM's rules and IP sets name of the cluster's own."""
        base, client = f"/nodes/{node}/qemu/{vmid}/firewall", self.ctx.client

        async def ask():
            rules, aliases, sets = [x or [] for x in await asyncio.gather(*(client.get(f"{base}/{what}") for what in ("rules", "aliases", "ipset")))]
            entries = await asyncio.gather(*(client.get(f"{base}/ipset/{s['name']}") for s in sets))
            own = {("alias", str(a["name"]).lower()) for a in aliases} | {("ipset", str(s["name"]).lower()) for s in sets}
            return set().union(*(fwuse.rule_names(r, own) for r in rules), *(fwuse.names(e.get("cidr"), own) for rows in entries for e in rows or []))
        return await self._shaped("Its firewall", ask())

    async def _firewall_there(self, client: Any) -> Any:
        async def ask():
            rows = await asyncio.gather(*(client.get(f"/cluster/firewall/{what}") for what in ("groups", "aliases", "ipset")))
            return {(kind, str(r["group" if kind == "group" else "name"]).lower()) for kind, found in zip(("group", "alias", "ipset"), rows) for r in found or []}
        return await self._shaped("The target's firewall", ask())

    async def _storages_there(self, client: Any, node: str) -> Any:
        async def ask():
            rows = await client.get(f"/nodes/{node}/storage", {"content": "images"}) or []
            return sorted(({"storage": r["storage"], "type": r["type"], "avail": int(r["avail"]), "shared": bool(r.get("shared"))} for r in rows
                           if r.get("active") and r.get("enabled") and "images" in str(r.get("content")).split(",")), key=lambda r: r["storage"])
        return await self._shaped("The target's storages", ask())

    async def _bridges_there(self, client: Any, node: str) -> Any:
        """{bridge: its zone}: the node's own bridges are in the zone localnetwork, a VNet says its zone."""
        async def ask():
            rows, vnets = await asyncio.gather(client.get(f"/nodes/{node}/network", {"type": "any_bridge"}), client.get("/cluster/sdn/vnets"))
            zones = {v["vnet"]: v["zone"] for v in vnets or []}
            return {r["iface"]: zones[r["iface"]] if r["type"] == "vnet" else "" for r in rows or [] if r["type"] in ("bridge", "OVSBridge", "vnet") and BRIDGE_RE.fullmatch(r["iface"])}
        return await self._shaped("The target's bridges", ask())

    @staticmethod
    async def _shaped(what: str, ask: Awaitable[Any]) -> Any:
        """`read`, for an answer that is taken apart at once."""
        try:
            return await read(what, ask)
        except (TypeError, ValueError, KeyError, AttributeError):
            return Unread(f"{what} could not be read: the answer was not understood")

    async def _rights(self, rt: Any, needs: dict[str, set[str]]) -> Any:
        async def one(path: str) -> set[str]:
            answer = await rt.client.get("/access/permissions", {"path": path, "userid": rt.entry.incoming_token_id}) or {}
            if answer and path not in answer:
                raise ValueError("another path")
            return set(answer.get(path) or {})  # the value says only whether it holds below that path too
        async def ask():
            return dict(zip(needs, await asyncio.gather(*(one(p) for p in needs))))
        return await self._shaped("The incoming token's rights", ask())

    async def _twins(self, client: Any, vmid: int, name: str) -> Any:
        """The guests of the target that may be this VM: by number and by name."""
        rows = await read("The target's guests", client.get("/cluster/resources"))
        if isinstance(rows, Unread):
            return rows
        up = {r.get("node") for r in rows if r.get("type") == "node" and r.get("status") == "online"}
        found = [r for r in rows if r.get("type") == "qemu" and (r.get("vmid") == vmid or str(r.get("name")).lower() == name.lower()) and NODE_RE.fullmatch(str(r.get("node")))]

        async def config(r):
            what = f"The config of {r['vmid']} in the target"
            return await read(what, client.get(f"/nodes/{r['node']}/qemu/{r['vmid']}/config", {"current": "1"})) if r["node"] in up else Unread(f"{what} could not be read: its node is offline")
        return [(r["vmid"], r.get("name"), c or {}) for r, c in zip(found, await asyncio.gather(*map(config, found)))]

    async def plan(self, node: str, vmid: int, want: PlanBody, who: Identity, digest: str | None = None) -> Plan:
        """digest: of the config that the person saw. Another one, or a VM that has been started or stopped, is a conflict."""
        client, base = self.ctx.client, f"/nodes/{node}/qemu/{vmid}"
        own = await self.ctx.reader(who)
        guest = await self.h.guest(node, vmid)
        rt, endpoint, _ = await self.resolve(want.cluster, want.node, who)
        cfg, status = await asyncio.gather(client.get(f"{base}/config", {"current": "1"}), client.get(f"{base}/status/current"))
        if not isinstance(cfg, dict) or not isinstance(status, dict) or not cfg.get("digest") or status.get("status") not in ("running", "stopped"):
            raise WriteRefused(502, "pve_error", "Proxmox did not say what this VM is")
        name, running = str(cfg.get("name") or guest.get("name") or f"VM {vmid}"), status["status"] == "running"
        online = running and want.online is not False
        if digest is not None and (cfg["digest"] != digest or want.online and not running):
            raise WriteRefused(409, "conflict", f"{name} changed since you looked: nothing was sent. Look again and retry")
        its_disks, its_nics = disks(cfg), nics(cfg)
        there, to_vmid = rt.client, want.vmid or vmid

        async def number() -> tuple[int, Any]:
            taken = await self._taken(there, to_vmid)
            if taken is not True or want.vmid is not None:
                return to_vmid, taken
            free = await read("The next free number", there.get("/cluster/nextid"))
            return (int(free), False) if str(free).isdigit() else (to_vmid, taken)

        async def direct() -> Any:
            """The address itself, not whichever answers first."""
            one = single(there, endpoint)
            try:
                return await read(f"{want.node} at its own address", one.get("/cluster/status"))
            finally:
                await one.aclose()

        async def options() -> Any:
            return await read("The target's rules for tags", there.get("/cluster/options")) if tags_of(cfg) else None

        (to_vmid, taken), snapshots, replication, pending, node_status, firewall, ours, to_cluster, to_status, to_storages, to_bridges, to_firewall, machines, reached, mark, twins, to_options = await asyncio.gather(
            number(), read("Its snapshots", client.get(f"{base}/snapshot")), read("The replication jobs", client.get("/cluster/replication")), read("Its pending changes", client.get(f"{base}/pending")),
            read(node, client.get(f"/nodes/{node}/status")), self._firewall(node, vmid), read("This cluster", client.get("/cluster/status")), direct(),
            read(want.node, there.get(f"/nodes/{want.node}/status")), self._storages_there(there, want.node), self._bridges_there(there, want.node), self._firewall_there(there),
            read("The target's machine versions", there.get(f"/nodes/{want.node}/capabilities/qemu/machines")), self._reached(node, endpoint, own), self._fingerprint(endpoint, rt.entry.ca),
            self._twins(there, vmid, name), options())
        self._other_cluster(ours, to_cluster, rt)

        rows = [] if isinstance(to_storages, Unread) else to_storages
        can_store, places = [r["storage"] for r in rows], {r["storage"]: (r["storage"], "" if r["shared"] else want.node) for r in rows}
        zones = {} if isinstance(to_bridges, Unread) else to_bridges
        storages = self._map("storage", {d["storage"] for d in its_disks}, want.storages, can_store)
        bridges = self._map("bridge", {n["bridge"] for n in its_nics if n["bridge"]}, want.bridges, sorted(zones))
        sent_storages, sent_bridges = fill(storages, can_store), fill(bridges, sorted(zones))
        needs = {"/": set(ON_ROOT), f"/vms/{to_vmid}": set(ON_VM), **{f"/storage/{s}": {"Datastore.AllocateSpace"} for s in sent_storages.values() if s}}
        for b, to in sent_bridges.items():
            for tag in (lan_tags(cfg, b) or {""}) if to else ():
                needs[f"/sdn/zones/{zones[to] or 'localnetwork'}/{to}" + (f"/{tag}" if tag else "")] = {"SDN.Use"}
        rights = next((x for x in (to_storages, to_bridges) if isinstance(x, Unread)), None) or await self._rights(rt, needs)

        copying = {r["storage"]: self.peers.still_to_copy(want.cluster, places[r["storage"]], r["avail"]) for r in rows}
        checks = judge(Facts(
            node=node, vmid=vmid, name=name, config=cfg, status=status, to=rt.entry.name, to_node=want.node, to_address=host_of(endpoint), to_vmid=to_vmid, online=online,
            storages=storages, bridges=bridges, taken=taken, reached=reached, fingerprint=mark, snapshots=snapshots, replication=replication, pending=pending, node_status=node_status,
            firewall=firewall, to_cluster=to_cluster, to_status=to_status, to_storages=to_storages, to_bridges=to_bridges, to_firewall=to_firewall, machines=machines, rights=rights,
            needs=needs, twins=twins, to_options=to_options, copying=copying, port=urlsplit(endpoint).port))
        ready = all(c["state"] in ("ok", "warn") for c in checks) and None not in (*storages.values(), *bridges.values()) and bool(sent_storages) and bool(sent_bridges)
        takes = [Copying((want.cluster, to_vmid), places[s], n, r["avail"] - copying[s]) for s, n in needed(its_disks, storages).items() for r in rows if r["storage"] == s] if ready else []
        return Plan({
            "source": {"node": node, "vmid": vmid, "name": name, "running": running, "disks": its_disks, "nics": its_nics},
            "target": {"cluster": want.cluster, "node": want.node, "vmid": to_vmid, "storages": [{k: r[k] for k in ("storage", "type", "avail")} for r in rows],
                       "bridges": [{"bridge": b, "kind": "vnet" if z else "bridge"} for b, z in sorted(zones.items())]},
            "storages": storages, "bridges": bridges, "online": online, "checks": checks, "ready": ready, "digest": cfg["digest"]},
            cfg, endpoint, mark if isinstance(mark, str) else None, sent_storages, sent_bridges, self._own_address(ours, node), takes)

    def _own_address(self, rows: Any, node: str) -> str | None:
        ip = next((r.get("ip") for r in rows if isinstance(r, dict) and r.get("type") == "node" and r.get("name") == node), None) if isinstance(rows, list) else None
        return next((e for e in self.ctx.ops.endpoints if same_address(ip, host_of(e))), None)

    @staticmethod
    def _other_cluster(ours: Any, theirs: Any, rt: Any) -> None:
        """Two entries for one cluster are found at the start (app/main.py), but only when both could be read. Here both were read now."""
        a, b = (next((r.get("cluster-id") for r in rows if isinstance(r, dict) and r.get("type") == "cluster"), None) if isinstance(rows, list) else None for rows in (ours, theirs))
        if a and a == b:
            raise WriteRefused(409, "target_not_ready", f"{rt.entry.name}: The same Proxmox cluster as this one")

    @staticmethod
    def _map(what: str, used: set[str], want: dict[str, str] | None, there: list[str]) -> dict[str, str | None]:
        want = want or {}
        if odd := sorted(set(want) - used):
            raise WriteRefused(400, "bad_request", f"The VM uses no {what} {listed(odd)}")
        return {x: to if (to := want.get(x, x)) in there else None for x in sorted(used)}

    # ---- the move ----

    async def move(self, rec: Any, node: str, vmid: int, body: MoveBody, who: Identity) -> tuple[int, dict]:
        mine = {(self.cid, vmid)} | ({(body.cluster, body.vmid)} if self.runtime(body.cluster, who) else set())  # else the plan refuses it: "busy" would tell that it exists
        if busy := mine & self.peers.moving:
            raise WriteRefused(409, "busy", "; ".join(f"The number {n} in {c} is part of a move that goes on" for c, n in sorted(busy)))
        self.peers.moving |= mine
        going = False
        try:
            p = await self.plan(node, vmid, body, who, body.digest)
            d = p.data
            if missing := sorted(set(d["storages"]) - set(body.storages)) + sorted(set(d["bridges"]) - set(body.bridges)):
                raise WriteRefused(400, "bad_request", f"Say where these go: {listed(missing)}")
            if not d["ready"] or p.fingerprint is None:
                unmapped = {what: [k for k, v in d[what].items() if v is None] for what in ("storages", "bridges")}
                why = [c["text"] for c in d["checks"] if c["state"] in ("blocked", "unknown")] + [f"No such {what[:-1]} on the target for {listed(x)}" for what, x in unmapped.items() if x]
                # The texts tell of the target, and the log is read by people who may have no role there.
                ids = [c["id"] for c in d["checks"] if c["state"] in ("blocked", "unknown")] + [what for what, x in unmapped.items() if x]
                logged = (", ".join(dict.fromkeys(ids)) or "no storage or no bridge") if self.ctx.roles.limited else None
                raise WriteRefused(409, "move_blocked", "; ".join(why) or "The target has no storage or no bridge", logged=logged, checks=d["checks"], unmapped=unmapped)
            self.peers.copying += p.takes  # nothing was awaited since the plan's check of the space: of two moves at once, the second one sees the first
            if body.after == "delete":
                cfg = await self.h.confirm_name(node, vmid, body.confirm)
                if str(cfg.get("protection", "0")) == "1":
                    raise WriteRefused(409, "protected", "Protection is on: turn it off in Options first, or keep the original")
            rt = self.other(body.cluster, who)  # asked once more, right before the write
            e = rt.entry
            try:
                upid = await self.ctx.ops.remote_migrate(rec, node, vmid, MoveTo(p.endpoint, p.fingerprint, e.incoming_token_id, e.incoming_token_file), body.vmid,
                                                         storages=p.storages, bridges=p.bridges, online=d["online"], delete=body.after == "delete", only=p.source)
            except ConfigError:
                raise WriteRefused(409, "target_not_ready", f"{e.name}: Its incoming token file is missing or unusable") from None
            status, answer = self.h.task_answer(upid, node)
            job = self._job(rec, p, body, who, upid, node)
            self.jobs.start(job, lambda j: self._follow(j, p, body, rt, mine))
            going = True
            return status, {**answer, "job": job.id}
        finally:
            if not going:
                self.peers.release(mine)

    def _job(self, rec: Any, p: Plan, body: MoveBody, who: Identity, upid: str, node: str) -> Any:
        s, now = p.data["source"], self.ctx.wall()
        src, dst = self._places(p, body)
        chain = Chain(vmid=s["vmid"], name=s["name"], node=node, status="running", steps=[
            Step("check", "Check both clusters", status="ok", started=now, ended=now), Step("move", f"Move to {dst.name}", status="running", upid=upid, node=upid.split(":")[1], started=now),
            Step("confirm", "Look what is where")])
        job = self.jobs.new(kind="move-cluster", title=f"Move {s['name']} to {dst.name}", user=who.user, shown=who.shown, role_from=who.role_from, oid=who.oid, groups=who.groups, chains=[chain], source={
            "vmid": s["vmid"], "node": node, "name": s["name"], "online": p.data["online"], "after": body.after, "outcome": None,
            "target": {"cluster": dst.cluster, "name": dst.name, "node": dst.node, "vmid": dst.vmid},
            "interrupted": f"The API restarted while the VM was being moved, and the task may have gone on. See the tasks of {node}, then look at both: {src}, {dst}"})
        rec.base["target"] = {**rec.base["target"], "job": job.id}
        return job

    def _places(self, p: Plan, body: MoveBody) -> tuple[Where, Where]:
        s, entry = p.data["source"], self.peers.runtimes
        return Where(self.cid, entry[self.cid].entry.name, s["node"], s["vmid"]), Where(body.cluster, entry[body.cluster].entry.name, body.node, body.vmid)

    async def _follow(self, job: Any, p: Plan, body: MoveBody, rt: Any, mine: set) -> None:
        chain = job.chains[0]
        _, moving, last = chain.steps
        try:
            ended, succeeded = True, False
            try:
                exit_ = await self.jobs.wait(moving.node, moving.upid, patient=True)
                phase = phase_of(exit_)
                succeeded = phase != "failed"
                if phase == "failed":
                    self.steps.fail(moving, exit_)
                elif phase == "warnings":
                    moving.status, moving.detail = "warnings", exit_
            except StepFailed as e:
                ended = False
                self.steps.fail(moving, str(e))
            self.steps.done(moving)
            last.status, last.started = "running", self.ctx.wall()
            self.jobs.save()
            src, dst = self._places(p, body)
            for look in range(LOOKS):
                s, t = await asyncio.gather(self.look(self.ctx.client, src, p.config), self.look(rt.client, dst, p.config))
                state, text, commands = verdict(src, dst, s, t, online=p.data["online"], delete=body.after == "delete", ended=ended, succeeded=succeeded)
                if state == "moved" or look == LOOKS - 1:
                    break
                await self.jobs.sleep(self.jobs.poll_seconds)
            job.source["outcome"] = {"state": state, "text": text, "commands": commands}
            if state in ("moved", "not_deleted"):
                self._forget(dst, p.config)
            if state == "not_deleted" or state == "moved" and body.after == "keep":
                self._remember(src, dst, p.config, s.digest, job)
            last.detail = text
            last.status = {"moved": "ok", "not_deleted": "warnings"}.get(state, "failed")
            self.steps.done(last)
            chain.status = "failed" if last.status == "failed" else "ok" if last.status == moving.status == "ok" else "warnings"
            self.h.invalidate_guest(src.vmid)
            rt.app.state.moves.h.invalidate_guest(dst.vmid)
        finally:
            self.peers.release(mine)

    async def look(self, client: Any, at: Where, cfg: dict) -> Side:
        rows = await read("The list of guests", client.get("/cluster/resources"))
        if not isinstance(rows, list) or not rows:
            return Side(why=rows.why if isinstance(rows, Unread) else "the list of guests is empty")
        row = next((r for r in rows if isinstance(r, dict) and r.get("vmid") == at.vmid and r.get("type") in ("qemu", "lxc")), None)
        if row is None:
            return Side()
        if row["type"] == "lxc":
            return Side(there=True, same=False)
        node = str(row.get("node"))
        if not NODE_RE.fullmatch(node):
            return Side(why="its node is not known")
        base = f"/nodes/{node}/qemu/{at.vmid}"
        now, status = await asyncio.gather(read("Its config", client.get(f"{base}/config", {"current": "1"})), read("Its status", client.get(f"{base}/status/current")))
        for x in (now, status):
            if not isinstance(x, dict):
                return Side(why=x.why if isinstance(x, Unread) else "the answer was not understood")
        if status.get("status") not in ("running", "stopped"):
            return Side(why="its status is not known")
        return Side(there=True, same=same_guest(cfg, now), status=status["status"], qmp=status.get("qmpstatus"), lock=now.get("lock") or status.get("lock"), node=node, digest=now.get("digest"))

    # ---- the originals that were kept ----

    def _forget(self, dst: Where, cfg: dict) -> None:
        """The VM came to this cluster: if it was here before, its record would call the newer copy an original."""
        rows, uid = self.store.moves(dst.cluster), identity_of(cfg)
        left = [r for r in rows if (r.get("vmid"), r.get("uid")) != (dst.vmid, uid)]
        if len(left) < len(rows):
            try:
                self.store.save_moves(dst.cluster, left)
            except StateError as e:
                log.warning("the earlier move of VM %s is still remembered: %s", dst.vmid, e)

    def _remember(self, src: Where, dst: Where, cfg: dict, digest: str | None, job: Any) -> None:
        """digest: of the locked original, read after the move."""
        if not (uid := identity_of(cfg)):
            return
        row = {"node": src.node, "vmid": src.vmid, "uid": uid, "to": {"cluster": dst.cluster, "name": dst.name, "node": dst.node, "vmid": dst.vmid}, "time": int(self.ctx.wall()),
               "user": job.shown or job.user, "digest": digest}
        try:
            self.store.save_moves(self.cid, [r for r in self.store.moves(self.cid) if (r.get("vmid"), r.get("uid")) != (src.vmid, uid)] + [row])
        except StateError as e:
            log.warning("the move of VM %s is not remembered: %s", src.vmid, e)

    async def moved(self, node: str, vmid: int, who: Identity) -> dict | None:
        records = [r for r in self.store.moves(self.cid) if r.get("vmid") == vmid]
        if not records:
            return None  # nearly every VM: nothing is asked
        try:
            await self.h.guest(node, vmid)
        except WriteRefused:
            return None
        cfg = await self.h.config(node, vmid)
        record = next((r for r in records if r.get("uid") == identity_of(cfg)), None)
        if record is None or cfg.get("lock") != "migrate" or (self.cid, vmid) in self.peers.moving:
            return None
        # A migration inside the cluster sets the same lock. The original stays as the move left it, and it does not run
        if not record.get("digest") or cfg.get("digest") != record["digest"]:
            return None
        status = await read("Its status", self.ctx.client.get(f"/nodes/{node}/qemu/{vmid}/status/current"))
        if not isinstance(status, dict) or status.get("status") != "stopped":
            return None
        to, rt = record["to"], self.peers.runtimes.get(record["to"]["cluster"])
        if self.ctx.roles.on(who, to["cluster"]) is None:
            rt = None  # it is told where the VM went, and nothing of how it is there now
        t = await self.look(rt.client, Where(to["cluster"], to["name"], to["node"], to["vmid"]), cfg) if rt is not None and rt.state == "ok" else Side(why="not served")
        there = None if t.why else t.there and t.same
        return {**{k: v for k, v in record.items() if k != "digest"}, "node": node, "to": {**to, **({"node": t.node} if there else {})}, "there": there,
                "remove": [x.format(vmid) for x in (UNLOCK, DESTROY)] if there and not t.lock else None}


def register(app: FastAPI, h: WriteHelpers, peers: Peers, prov: Any) -> Moves:
    m = Moves(h.ctx.cluster_id, h, peers, prov)
    look = look_gate(h)

    async def plan_gate(request: Request) -> Identity:
        """A plan changes nothing, and the form asks again as it changes: the write gate with a budget of its own."""
        who = await look(request)
        if h.ctx.ops is None:
            raise WriteRefused(503, "writes_not_configured", h.writes_reason())
        return who

    @app.get("/api/v1/vms/{node}/{vmid}/move/targets")
    async def targets(node: str, vmid: str, who: Identity = Depends(h.check_gate)):
        h.path_vm(node, vmid)
        return {"data": {"clusters": await m.targets(who)}}

    @app.post("/api/v1/vms/{node}/{vmid}/move/plan")
    async def plan(node: str, vmid: str, body: PlanBody, who: Identity = Depends(plan_gate)):
        node, id_ = h.path_vm(node, vmid)
        return {"data": (await m.plan(node, id_, body, who)).data}

    @app.post(ROUTE)
    async def move(request: Request, node: str, vmid: str, body: MoveBody, who: Identity = Depends(h.write_gate)) -> JSONResponse:
        node, id_ = h.path_vm(node, vmid)
        target = {"node": node, "vmid": id_, "to": {"cluster": body.cluster, "node": body.node, "vmid": body.vmid}}
        return await h.audited(request, who, target, body.model_dump(exclude_none=True), lambda rec: m.move(rec, node, id_, body, who), vmid=id_)

    @app.get("/api/v1/vms/{node}/{vmid}/moved")
    async def moved(request: Request, node: str, vmid: str):
        node, id_ = h.path_vm(node, vmid)
        return {"data": await m.moved(node, id_, h.identity(request))}

    return m
