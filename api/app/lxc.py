# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2: the actions for containers, under /api/v1/cts.

Every write goes the way of the VM routes (app/writes.py): the gate before the body, the audit "attempt" line, the checks on fresh data,
one call with the ops token, the "result" line. What is a container's own is the guard (`Containers.guard`): the container must be on that
node, and its running config and the one with the pending changes must pass the policy (app/lxcpolicy.py), else 409 `not_managed` and
nothing is sent. The policy is also applied to what a call would bring in: the config of a snapshot (rollback, clone) and the config inside
a backup (restore), whose text stays in `Containers.backup_config`.

Whether a container runs comes from its own status, not from the cluster's resource list, which can be some seconds old: a rollback
starts it again only when it ran, and a move needs to know whether it restarts. While a task such as a rollback holds a container, Proxmox does
not answer that read (tried: 40 s and more), so a container whose config has a `lock` is not asked, and any other through app/ctstate.py,
which waits a few seconds and does not ask again while the task runs.
Its snapshot list can stay open too, and the config mostly shows no lock meanwhile: what needs the list is refused then (409 `state_unknown`).
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from fastapi import Depends, FastAPI, Request
from pydantic import Field, field_validator, model_validator

from . import lxcpolicy
from .auth import Identity
from .content import BACKUP_VOLID_RE, backup_guest, backup_locations, shape_content
from .ctstate import task_word
from .pve_ops import PveWriteRefused, PveWriteUncertain
from .pve import PveError, PveNoAnswer
from .writes import NODE_RE, STORAGE_ID_RE, BackupBody, DeleteVmBody, Strict, WriteRefused, _confirm, _no_control, _snapname, reasons_text

RESTART_TIMEOUT = 180  # Proxmox's own default for the shutdown of a restart move
SHARED_TYPES = {"nfs", "cifs", "glusterfs", "cephfs", "rbd", "pbs", "iscsi", "iscsidirect"}  # shared without saying so in storage.cfg
MOVES_SNAPSHOTS = {"zfspool", "btrfs"}  # pve-container LXC/Migrate.pm 313-319: the only local storages whose snapshots move
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")
UNREADABLE = "Its disks and snapshots could not be read, so Overvisor cannot say whether it can move"
AFTER_SHUTDOWN = ". It would shut the container down, fail and start it again."
PROTECTED = "Protection is on: turn it off in Options first"
ACCEPT = "Send restart: true to accept that"
# Proxmox's refusals of a restore that are passed on, in our words: its own can quote the backup's config
RESTORE_REFUSED = ((re.compile(r"\b(?:CT|VM) [0-9]+ already exists\b"), "{vmid} already exists: choose a free ID"),
                   (re.compile(r"can't overwrite running container"), "The container runs: shut it down before restoring over it"),
                   (re.compile(r"\bis locked\b"), "The container is locked by another task"))
# and of a create: its message can repeat a parameter, the password's hash among them
CREATE_REFUSED = ((re.compile(r"insufficient free space|no space left", re.IGNORECASE), "The storage does not have enough free space"),
                  (re.compile(r"got timeout"), "Another task keeps Proxmox busy: try again in a moment"))


class CtPowerBody(Strict):
    """POST lxc/{vmid}/status/{action}: `timeout` for shutdown and reboot, the only two that have it. `restart` is ours: the restart of the
    running containers that HA moves by this was accepted."""
    action: Literal["start", "shutdown", "reboot", "stop"]
    timeout: int | None = Field(default=None, ge=1, le=3600)
    confirm: str | None = _confirm()
    restart: bool | None = None

    @model_validator(mode="after")
    def _per_action(self):
        if self.timeout is not None and self.action not in ("shutdown", "reboot"):
            raise ValueError(f"timeout is not a parameter of {self.action}")
        return self


class CtSnapshotBody(Strict):
    """POST lxc/{vmid}/snapshot: as for a VM, without its memory."""
    name: str = Field(min_length=2, max_length=40)
    description: str | None = Field(default=None, max_length=8192)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return _snapname(v)


class CtRollbackBody(Strict):
    """`restart` says that the stop and the new start of a running container were accepted."""
    confirm: str | None = _confirm()
    restart: bool | None = None


class CtMigrateBody(Strict):
    """POST lxc/{vmid}/migrate: `restart` says that the shutdown of a running container was accepted."""
    target: str = Field(min_length=1, max_length=63)
    restart: bool = False
    timeout: int = Field(default=RESTART_TIMEOUT, ge=1, le=3600)

    @field_validator("target")
    @classmethod
    def _target(cls, v: str) -> str:
        if not NODE_RE.fullmatch(v):
            raise ValueError("not a node name")
        return v


@dataclass(frozen=True)
class Container:
    node: str
    vmid: int
    config: dict  # the running one
    state: bool | None  # whether it runs, by its own status; None: not known (`lock`, or no answer in time)
    listed: bool  # whether it runs, by the cluster's list
    template: bool
    held_by: dict | None = None  # the running task that holds it, when `state` is None and the cluster's task list knows it
    pending: dict = field(default_factory=dict)  # the config with the pending changes applied: what the next start makes of it

    def known(self) -> None:
        """409 `state_unknown` when nobody can say whether it runs: what depends on it is not sent."""
        if self.state is None:
            raise state_unknown(self.name, self.config.get("lock"), self.held_by)

    @property
    def running(self) -> bool:
        self.known()
        return bool(self.state)

    @property
    def name(self) -> str:
        return self.config.get("hostname") or f"CT{self.vmid}"  # what Proxmox lists for one without a host name

    @property
    def path(self) -> str:
        return f"/nodes/{self.node}/lxc/{self.vmid}"

    @property
    def protected(self) -> bool:
        return lxcpolicy.switch(self.config.get("protection", 0)) is not False


class CtCloneBody(Strict):
    """POST lxc/{vmid}/clone. `full` is needed for everything but a template."""
    newid: int = Field(ge=100, le=999_999_999)
    hostname: str = Field(min_length=1, max_length=63)
    full: bool = False
    snapname: str | None = Field(default=None, min_length=2, max_length=40)
    storage: str | None = Field(default=None, min_length=2, max_length=64)
    description: str | None = Field(default=None, max_length=8192)

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, v: str) -> str:
        if not HOSTNAME_RE.fullmatch(v):
            raise ValueError("one DNS label: letters, digits and -, not at the ends")
        return v

    @field_validator("snapname")
    @classmethod
    def _snap(cls, v: str | None) -> str | None:
        return v if v is None else _snapname(v)

    @field_validator("storage")
    @classmethod
    def _storage(cls, v: str | None) -> str | None:
        return v if v is None else _storage_id(v)

    @model_validator(mode="after")
    def _full_only(self):
        if self.storage is not None and not self.full:
            raise ValueError("storage is for a full clone: a linked one stays on the template's storage")
        return self


class CtRestoreBody(Strict):
    """POST nodes/{node}/lxc with restore=1: `volid` is its `ostemplate`."""
    volid: str = Field(min_length=10, max_length=255)
    vmid: int = Field(ge=100, le=999_999_999)
    storage: str = Field(min_length=2, max_length=64)
    confirm: str | None = _confirm()

    @field_validator("volid")
    @classmethod
    def _volid(cls, v: str) -> str:
        if not BACKUP_VOLID_RE.fullmatch(v) or ".." in v:
            raise ValueError("a backup volume ID (storage:backup/…)")
        if (backup_guest(v) or ("",))[0] != "lxc":
            raise ValueError("not a backup of a container")
        return v

    @field_validator("storage")
    @classmethod
    def _storage(cls, v: str) -> str:
        return _storage_id(v)


def _storage_id(v: str) -> str:
    if not STORAGE_ID_RE.fullmatch(v):
        raise ValueError("not a storage ID")
    return v


def local_volumes(config: dict, snapshots: dict[str, dict], storages: list[dict]) -> list[dict]:
    """Every volume of the container and of its snapshots, with its storage and the snapshots that hold it. Proxmox's migrate check
    does not list them for a container. `shared` is false when the storage is not known."""
    by_id = {str(s.get("storage")): s for s in storages}
    out: dict[str, dict] = {}
    for name, cfg in [(None, config), *snapshots.items()]:
        for key in sorted(k for k in cfg if k == "rootfs" or k.startswith(("mp", "unused"))):
            volid = lxcpolicy.properties(cfg[key], "volume").get("volume") or ""
            storage, colon, _ = volid.partition(":")
            if not colon or volid.startswith("/"):
                continue
            st = by_id.get(storage, {})
            row = out.setdefault(volid, {"key": key, "volid": volid, "storage": storage, "storage_type": st.get("type"),
                                         "shared": bool(st.get("shared")) or st.get("type") in SHARED_TYPES, "snapshots": []})
            if name is not None:
                row["snapshots"].append(name)
    return list(out.values())


# The causes below are phrases without a full stop: each caller says itself what would happen. Proxmox finds all three only after it has
# shut a running container down.

def snapshot_blockers(volumes: list[dict]) -> list[str]:
    """Snapshots that Proxmox does not move."""
    held: dict[str, set[str]] = {}
    for v in volumes:
        if v["snapshots"] and not v["shared"] and v["storage_type"] not in MOVES_SNAPSHOTS:
            held.setdefault(v["storage"], set()).update(v["snapshots"])
    return [f"Snapshot {', '.join(sorted(names))} on {storage}: Proxmox cannot move a container with snapshots on this storage"
            for storage, names in sorted(held.items())]


def mount_blockers(config: dict) -> list[str]:
    """pve-container LXC/Migrate.pm 66-72: a bind or device mount moves only when it is marked as shared."""
    out = []
    for key in lxcpolicy.volume_keys(config):
        props = lxcpolicy.properties(config[key], "volume")
        kind = lxcpolicy.classify(props.get("volume", ""))
        if kind != "volume" and lxcpolicy.switch(props.get("shared", 0)) is not True:
            out.append(f"{key} is a {'device' if kind == 'device' else 'directory'} of the node that is not shared: Proxmox cannot move the container")
    return out


def missing_storages(volumes: list[dict], storages: list[dict], nodes: list[str]) -> dict[str, list[str]]:
    """{storage: the ones of `nodes` that do not have it}, for the storages that hold a volume of the container."""
    limits = {str(s.get("storage")): str(s["nodes"]).split(",") for s in storages if s.get("nodes")}
    out = {s: [n for n in nodes if n not in limits[s]] for s in sorted({v["storage"] for v in volumes}) if s in limits}
    return {s: gone for s, gone in out.items() if gone}


def ha_ignores(ha_status: list[dict]) -> bool:
    """HA is disarmed in the mode `ignore`: no resource counts as HA-managed then (PVE/HA/Config.pm 369-381)."""
    return any(e.get("type") == "fencing" and e.get("resource_mode") == "ignore" and e.get("armed-state") not in ("armed", "standby")
               for e in ha_status)


def restart_required(detail: str, containers: list[dict] | None = None) -> WriteRefused:
    """A running container would restart and the request does not say that this is accepted."""
    return WriteRefused(409, "restart_required", f"{detail}. {ACCEPT}", **({} if containers is None else {"containers": containers}))


def unknown_text(name: str, lock: Any, held_by: dict | None) -> str:
    """Why nobody can say whether a container runs: the task that holds it, else its lock, else only that Proxmox is silent."""
    if held_by:
        return f"{name} is held by a running task ({task_word(held_by.get('type'))}): wait for it to end"
    return f"{name} is locked ({lock}): wait for its task to end" if lock else \
        f"Proxmox did not answer in time for {name}. Nothing was sent: try again in a moment"


def state_unknown(name: str, lock: Any, held_by: dict | None) -> WriteRefused:
    return WriteRefused(409, "state_unknown", unknown_text(name, lock, held_by))


def restarting(along: list[dict]) -> list[dict]:
    """The running containers among the guests that HA moves along, as {sid, name}."""
    return [{"sid": g["sid"], "name": g["name"]} for g in along if g["running"] and g["sid"].startswith("ct:")]


def not_allowed_text(reasons: Any) -> str:
    """Proxmox's reason why a container cannot move to a node."""
    if not isinstance(reasons, dict):
        return "not allowed"
    rest = {k: v for k, v in reasons.items() if k != "guest-identity-unsupported"}
    out = reasons_text(rest)
    if isinstance(old := reasons.get("guest-identity-unsupported"), dict):
        out.append(f"its Proxmox VE {old.get('version', '')} does not keep the identity of a guest (from {old.get('required-version', '')} on)")
    return "; ".join(out) or "not allowed"


def not_managed(blocks: list[dict], what: str) -> WriteRefused:
    return WriteRefused(409, "not_managed", f"{what} " + " ".join(b["text"] for b in blocks), blocks=blocks)


class Containers:
    """The checks and calls that the routes here share with the HA routes and the maintenance plan."""

    def __init__(self, o):
        self.o = o
        self.client = o.client

    async def find(self, vmid: int) -> dict | None:
        """The guest with this ID in fresh cluster data, a VM or a container."""
        return next((r for r in await self.o.kit.fresh_resources() if r.get("vmid") == vmid and r.get("type") in ("qemu", "lxc")), None)

    async def guard(self, node: str | None, vmid: int) -> Container:
        """The container, managed and on that node (None: wherever it is), or 404 / 409 `moved` / 409 `not_managed`."""
        row = await self.find(vmid)
        if row is None or row["type"] != "lxc":
            raise WriteRefused(404, "not_found", f"No container {vmid} in the cluster" if row is None else f"{vmid} is a VM, not a container")
        actual = str(row.get("node"))
        if node is not None and node != actual:
            raise WriteRefused(409, "moved", f"Container {vmid} moved to {actual}", node=actual)
        base = f"/nodes/{actual}/lxc/{vmid}"
        config, pending = await asyncio.gather(self.client.get(f"{base}/config", {"current": "1"}), self.client.get(f"{base}/config"))
        if blocks := lxcpolicy.blocks(config or {}, pending or {}):
            raise not_managed(blocks, f"Overvisor does not change container {vmid}.")
        config = config or {}
        state = await self.state(actual, vmid, config)
        return Container(actual, vmid, config, state, row.get("status") == "running", bool(row.get("template") or config.get("template")),
                         self.o.ctx.ct_states.holder(vmid) if state is None else None, pending or {})

    async def state(self, node: str, vmid: int, config: dict) -> bool | None:
        """Whether it runs, by its own status. None: a task holds it and it was not asked, or it did not answer in time."""
        states = self.o.ctx.ct_states
        if config.get("lock"):
            await states.look()  # for the name of the task
            return None
        try:
            status = await states.status(node, vmid)
        except PveNoAnswer:
            return None
        return (status or {}).get("status") != "stopped"

    @staticmethod
    def confirm(c: Container, given: str | None) -> None:
        if given != c.name:
            raise WriteRefused(409, "confirm_mismatch", f"Type the container's current name ({c.name}) to confirm")

    async def snapshot_config(self, c: Container, name: str) -> dict:
        """The config a snapshot holds, when the policy allows it: a rollback or a clone would make it the container's."""
        await self.has_snapshot(c, name)
        config = await self.held(f"{c.path}/snapshot/{name}/config", c.name) or {}
        if blocks := lxcpolicy.blocks(config):
            raise not_managed(blocks, f"The snapshot {name} holds settings that Overvisor does not bring back.")
        return config

    async def held(self, path: str, guest: str) -> Any:
        """A read about the snapshots of the container called `guest`, which Proxmox can leave open while a task holds it."""
        try:
            return await self.client.get(path, within=self.client.status_timeout)
        except PveNoAnswer:
            await self.o.ctx.ct_states.look()
            raise state_unknown(guest, None, self.o.ctx.ct_states.holder(int(path.split("/")[4]))) from None

    async def has_snapshot(self, c: Container, name: str) -> None:
        if name not in await self.snapshot_names(c.path, c.name):
            raise WriteRefused(404, "not_found", f"Container {c.vmid} has no snapshot {name}")

    async def snapshot_names(self, path: str, guest: str) -> list[str]:
        rows = await self.held(f"{path}/snapshot", guest) or []
        return [str(r["name"]) for r in rows if isinstance(r, dict) and r.get("name") not in (None, "current")]

    async def backup_config(self, rec, node: str, volid: str) -> dict:
        """The config inside a backup, when the policy allows it. Its text goes no further: neither the reasons nor an error hold any of it."""
        try:
            text = await self.o.ops.call(rec, "GET", f"/nodes/{node}/vzdump/extractconfig", {"volume": volid})
        except PveWriteRefused as e:
            raise PveWriteRefused(e.status, "Proxmox could not read the config inside this backup") from None
        if not isinstance(text, str) or not text.strip():
            raise PveWriteRefused(502, "Proxmox could not read the config inside this backup")
        if lxcpolicy.too_large(text):
            why = f"Its config is larger than {lxcpolicy.MAX_CONFIG // 1024} KiB, so Overvisor does not read it."
            raise not_managed([{"code": "raw_lxc", "key": None, "text": why, "pending": False}], "Overvisor does not restore this backup.")
        config = lxcpolicy.parse_config(text)
        if blocks := lxcpolicy.names_only(config):
            raise not_managed(blocks, "Overvisor does not restore this backup.")
        return config

    async def check_backup(self, rec, node: str, volid: str) -> None:
        """404 unless it is a container's backup that this node sees; 409 when the storage has no key for an encrypted one."""
        storage = volid.partition(":")[0]
        await self.o.storage_on(node, storage, "backup")
        rows = shape_content(await self.o.ops.backup_content(node, storage, backup_guest(volid)[1], rec if self.o.ctx.lists else None))
        row = next((r for r in rows if r.get("volid") == volid and r.get("subtype", "lxc") == "lxc"), None)
        if row is None:
            raise WriteRefused(404, "not_found", f"No container backup {volid} on {storage} (seen from {node})")
        if not row.get("encrypted"):
            return
        seen = [s for s in await self.o.storages() if "backup" in str(s.get("content", "")).split(",") and not s.get("disable")
                and (not s.get("nodes") or node in str(s["nodes"]).split(","))]
        loc = next((x for x in backup_locations(seen, self.o.settings.site.backup_locations) if storage in x["storages"]), None)
        if loc and storage not in loc["decrypts"]:
            via = ", ".join(loc["decrypts"]) or "none of them: add the key to one in Datacenter → Storage"
            raise WriteRefused(409, "no_encryption_key", f"This backup is encrypted and {storage} has no encryption key configured. Restore through {via}")

    async def disks(self, node: str, vmid: int, name: str, config: dict | None = None) -> tuple[dict, list[dict], list[dict]]:
        """(the running config, every volume, the cluster's storages). 409 `state_unknown` when the snapshots do not answer."""
        base = f"/nodes/{node}/lxc/{vmid}"
        names = await self.snapshot_names(base, name)
        config, storages, *held = await asyncio.gather(
            self.client.get(f"{base}/config", {"current": "1"}) if config is None else asyncio.sleep(0, config), self.o.storages(),
            *(self.held(f"{base}/snapshot/{n}/config", name) for n in names))
        return config or {}, local_volumes(config or {}, {n: c or {} for n, c in zip(names, held)}, storages), storages

    async def stays(self, node: str, vmid: int, name: str, targets: list[str]) -> list[str]:
        """Why HA could not move this container to one of `targets`, managed or not. Closed: what cannot be read blocks, and so does a storage
        that only some of them have, because HA does not look at storages when it chooses. 409 `state_unknown` when its snapshots do not answer."""
        try:
            config, volumes, storages = await self.disks(node, vmid, name)
        except PveError:
            return [UNREADABLE]
        return [f"the storage {s}, which holds a volume of it, is not on {', '.join(gone)}, where HA may move it"
                for s, gone in missing_storages(volumes, storages, targets).items()] + mount_blockers(config) + snapshot_blockers(volumes)

    async def along(self, sids: Any, target: str | None) -> tuple[list[dict], list[str]]:
        """What HA moves to `target` with a guest, by `dependent-ha-resources` of Proxmox's check (it merges the keep-together rules):
        ({sid, name, running} of each guest that is not there yet, why the running containers among them cannot move). One that did not say
        whether it runs counts as running, and as one that cannot move."""
        ids = {s for s in sids or [] if isinstance(s, str)} if target else set()
        guests, blockers = [], []
        for r in sorted(await self.o.kit.fresh_resources() if ids else [], key=lambda r: str(r.get("id"))):
            ct, node, vmid = r.get("type") == "lxc", str(r.get("node")), r.get("vmid")
            sid = f"{'ct' if ct else 'vm'}:{vmid}"
            if r.get("type") not in ("qemu", "lxc") or sid not in ids or node == target:
                continue
            g = {"sid": sid, "name": str(r.get("name") or f"{'CT' if ct else 'VM '}{vmid}"),
                 "running": r.get("status") != "stopped"}
            unknown = None
            if ct:
                g["running"], unknown = await self.runs(node, vmid, g["name"])
            guests.append(g)
            if unknown:
                blockers.append(unknown)
            elif ct and g["running"]:
                blockers += [f"HA moves {g['name']} along, and it cannot move: {why}" for why in await self.stays(node, vmid, g["name"], [target])]
        return sorted(guests, key=lambda g: g["sid"]), blockers

    async def runs(self, node: str, vmid: int, name: str) -> tuple[bool, str | None]:
        """(whether it runs, by its own status; why nobody can say, a sentence: a task holds it or it is silent, and nothing may move it). With
        the sentence, and when Proxmox answers with an error, it counts as running."""
        lock = None
        try:
            config = await self.client.get(f"/nodes/{node}/lxc/{vmid}/config", {"current": "1"}, within=self.client.status_timeout) or {}
            lock, state = config.get("lock"), await self.state(node, vmid, config)
        except PveNoAnswer:
            state = None
        except PveError:
            return True, None
        return state is not False, unknown_text(name, lock, self.o.ctx.ct_states.holder(vmid)) if state is None else None

    async def accept_along(self, sids: Any, target: str, restart: bool | None) -> bool:
        """Before HA moves a VM: whether running containers go along (`sids` as for `along`). Each must be able to move (409 `migrate_blocked`)
        and its restart must be accepted (409 `restart_required`)."""
        if not any(isinstance(s, str) and s.startswith("ct:") for s in sids or []):
            return False
        guests, blockers = await self.along(sids, target)
        running = restarting(guests)
        if blockers:
            raise WriteRefused(409, "migrate_blocked", ". ".join(blockers), blockers=blockers, sids=[x["sid"] for x in running])
        if running and restart is not True:
            raise restart_required(f"HA moves {', '.join(x['name'] for x in running)} along with this VM, and it restarts a running container "
                                   "when it moves it", running)
        return bool(running)

    async def ha_state(self, vmid: int) -> str | None:
        """None: not an HA resource; "ignored" (its requested state) or "disarmed" (all of HA, in the mode `ignore`): HA does not move it and
        Proxmox does not count it as HA-managed; else "managed"."""
        row = next((r for r in await self.client.get("/cluster/ha/resources") or [] if r.get("sid") == f"ct:{vmid}"), None)
        if row is None:
            return None
        if row.get("state") == "ignored":
            return "ignored"
        return "disarmed" if ha_ignores(await self.client.get("/cluster/ha/status/current") or []) else "managed"

    async def migrate_check(self, c: Container, raw: Any, target: str | None) -> dict:
        """The answer of the migrate check, from Proxmox's own (`raw`), the config, the snapshots and the storages. Its callers have asked
        `c.known()` before they got `raw`, so a locked container never comes this far."""
        raw = raw if isinstance(raw, dict) else {}
        refused = raw.get("not-allowed-nodes") if isinstance(raw.get("not-allowed-nodes"), dict) else {}
        refused = {str(n): not_allowed_text(v) for n, v in refused.items()}
        allowed = [n for n in raw.get("allowed-nodes") or [] if isinstance(n, str)]
        (config, volumes, storages), state = await asyncio.gather(self.disks(c.node, c.vmid, c.name, c.config), self.ha_state(c.vmid))
        ha = state == "managed"
        blockers = []
        if target == c.node:
            blockers.append(f"The container is already on {target}")
        elif target in refused:
            blockers.append(f"{target}: {refused[target]}")
        elif target is not None and target not in allowed:  # also when Proxmox lists none
            blockers.append(f"{target}: Proxmox does not list it as a node this container may move to")
        if target not in (None, c.node):
            blockers += [f"{target}: it does not have the storage {s}, which holds a volume of this container"
                         for s in missing_storages(volumes, storages, [target])]
        blockers += mount_blockers(config) + [f"{b}{AFTER_SHUTDOWN}" for b in snapshot_blockers(volumes)]
        along, more = await self.along(raw.get("dependent-ha-resources"), target) if ha else ([], [])
        running = c.running or bool(raw.get("running"))
        return {"running": running, "restart": running or bool(restarting(along)), "timeout_default": RESTART_TIMEOUT, "ha": ha, "allowed_nodes": allowed,
                "not_allowed_nodes": refused, "local_volumes": volumes, "along": along, "blockers": blockers + more}

    async def may_move(self, rec, c: Container, target: str, restart: bool | None) -> dict:
        """The check before a move, inside the audited write: 409 `migrate_blocked` when anything blocks it, 409 `restart_required` when a
        running container restarts and the request does not accept that. 409 `state_unknown` comes first, before Proxmox is asked."""
        c.known()
        check = await self.migrate_check(c, await self.call(rec, "GET", f"{c.path}/migrate", {"target": target}), target)
        if check["blockers"]:
            raise WriteRefused(409, "migrate_blocked", "; ".join(check["blockers"]), blockers=check["blockers"])
        if check["restart"] and restart is not True:
            who = "The HA manager" if check["ha"] else "Proxmox"
            others = restarting(check["along"])
            what = f"A running container cannot move live: {who} shuts it down, moves it and starts it on the target"
            if others:
                what += f". HA moves along: {', '.join(x['name'] for x in others)}"
            raise restart_required(what, ([{"sid": f"ct:{c.vmid}", "name": c.name}] if check["running"] else []) + others)
        return check

    async def relocate(self, rec, sid: str, node: str) -> dict:
        """The HA manager moves it: shutdown, move, start. Never `migrate`: a container has no live move."""
        data = await self.call(rec, "POST", f"/cluster/ha/resources/{sid}/relocate", {"node": node})
        data = data if isinstance(data, dict) else {}
        blocking = [{"sid": str(x.get("sid")), "cause": str(x.get("cause"))} for x in data.get("blocking-resources") or [] if isinstance(x, dict)]
        if blocking:
            raise WriteRefused(409, "ha_blocked", "Blocked by HA rules: " + ", ".join(f"{b['sid']} ({b['cause']})" for b in blocking),
                               blocking=blocking)
        return {"requested_node": data.get("requested-node"), "blocking": [], "comigrated": [str(x) for x in data.get("comigrated-resources") or []]}

    async def power(self, rec, node: str, vmid: int, body: CtPowerBody) -> Any:
        """The checks and the call of the power route; the start after a create takes the same way (app/lxccreate.py)."""
        c = await self.guard(node, vmid)
        if c.template:
            raise WriteRefused(409, "template", f"Container {vmid} is a template: it cannot run")
        if c.running == (body.action == "start"):
            raise WriteRefused(409, "wrong_state", f"Container {vmid} is {'already running' if c.running else 'not running'}")
        if body.action == "stop":
            self.confirm(c, body.confirm)
        await self.o.ctx.ha_moves.power(f"ct:{vmid}", body.action, body.restart)
        return await self.call(rec, "POST", f"{c.path}/status/{body.action}", {"timeout": body.timeout})

    async def create(self, rec, node: str, params: dict[str, Any]) -> Any:
        """The create call. Nothing of Proxmox's refusal goes further but the names of parameters that we sent."""
        try:
            return await self.call(rec, "POST", f"/nodes/{node}/lxc", params)
        except PveWriteRefused as e:
            if re.search(r"\b(?:CT|VM) [0-9]+ already exists\b", e.message):
                raise WriteRefused(409, "vmid_taken", f"VM ID {params['vmid']} is already in use") from None
            text = next((text for pattern, text in CREATE_REFUSED if pattern.search(e.message)), "Proxmox refused to create the container")
            raise PveWriteRefused(e.status, text, {k: v for k, v in e.errors.items() if k in lxcpolicy.CREATABLE}) from None

    async def make_template(self, rec, c: Container) -> None:
        """One-way. Proxmox starts the task `vztemplate` and does not say its ID."""
        await self.call(rec, "POST", f"{c.path}/template")

    async def call(self, rec, method: str, path: str, params: dict[str, Any] | None = None, **kw) -> Any:
        """The one call. Proxmox's `errors` repeat the value of a parameter, so only the parameters' names are kept."""
        try:
            return await self.o.ops.call(rec, method, path, params, **kw)
        except PveWriteRefused as e:
            raise PveWriteRefused(e.status, e.message, dict.fromkeys(e.errors, "Proxmox refused this value")) from None


def register(app: FastAPI, o, prov) -> None:
    kit = o.kit
    cts = o.ctx.containers = Containers(o)  # the VM's own move asks it too (app/writes.py)

    def target(node: str, vmid: int, **more: Any) -> dict:
        return {"node": node, "vmid": vmid, **more}

    def snapshot_name(name: str) -> str:
        try:
            _no_control(name, "snapshot name")
            if len(name) > 40:
                raise ValueError("a snapshot name has at most 40 characters")
            return _snapname(name)
        except ValueError as e:
            raise WriteRefused(400, "bad_request", str(e)) from None

    @app.post("/api/v1/cts/{node}/{vmid}/power")
    async def ct_power(request: Request, node: str, vmid: str, body: CtPowerBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            return kit.task_answer(await cts.power(rec, node, id_, body), node)
        return await kit.audited(request, who, target(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.post("/api/v1/cts/{node}/{vmid}/snapshots")
    async def ct_snapshot(request: Request, node: str, vmid: str, body: CtSnapshotBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            c = await cts.guard(node, id_)
            params = {"snapname": body.name, "description": body.description}
            return kit.task_answer(await cts.call(rec, "POST", f"{c.path}/snapshot", params), node)
        return await kit.audited(request, who, target(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.post("/api/v1/cts/{node}/{vmid}/snapshots/{name}/rollback")
    async def ct_rollback(request: Request, node: str, vmid: str, name: str, body: CtRollbackBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        name = snapshot_name(name)

        async def run(rec):
            c = await cts.guard(node, id_)
            c.known()
            await cts.snapshot_config(c, name)
            cts.confirm(c, body.confirm)
            if c.running:
                itself = f"The container runs: it is stopped, rolled back to {name} and started again"
                # the start afterwards is asked about as any start: that 409 has `containers`, the container's own has not
                await o.ctx.ha_moves.power(f"ct:{id_}", "start", body.restart, itself=(itself, c.name))
                if body.restart is not True:
                    raise restart_required(itself)
            # Proxmox stops a running container for the rollback without a question and leaves it stopped, unless start=1
            sent = o.ctx.ct_states.expect(id_) if c.running else lambda upid: None  # its state is not read before the rollback has ended
            try:
                upid = await cts.call(rec, "POST", f"{c.path}/snapshot/{name}/rollback", {"start": True if c.running else None})
            except (PveWriteRefused, PveError) as e:
                if not isinstance(e, PveWriteUncertain):  # nor is it known when the request is cancelled: the rollback may run
                    sent(None)
                raise
            sent(upid)
            status, answer = kit.task_answer(upid, node)
            return status, {**answer, "restarts": c.running}
        return await kit.audited(request, who, target(node, id_, snapshot=name), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.delete("/api/v1/cts/{node}/{vmid}/snapshots/{name}")
    async def ct_delete_snapshot(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        name = snapshot_name(name)

        async def run(rec):
            c = await cts.guard(node, id_)
            c.known()
            await cts.has_snapshot(c, name)
            return kit.task_answer(await cts.call(rec, "DELETE", f"{c.path}/snapshot/{name}"), node)
        return await kit.audited(request, who, target(node, id_, snapshot=name), {}, run, vmid=id_)

    @app.post("/api/v1/cts/{node}/{vmid}/backup")
    async def ct_backup(request: Request, node: str, vmid: str, body: BackupBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            c = await cts.guard(node, id_)
            if body.mode == "stop" and c.running:
                cts.confirm(c, body.confirm)  # vzdump shuts it down for this mode: the typed name, as for a VM
            await o.storage_on(node, body.storage, "backup")
            params = {"vmid": id_, "storage": body.storage, "mode": body.mode, "protected": body.protected, "remove": False,
                      "notes-template": body.notes.replace("\\", "\\\\") if body.notes else None}
            return kit.task_answer(await cts.call(rec, "POST", f"/nodes/{node}/vzdump", params), node)
        return await kit.audited(request, who, target(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.get("/api/v1/cts/{node}/{vmid}/migrate")
    async def ct_migrate_check(node: str, vmid: str, target: str | None = None, who: Identity = Depends(kit.check_gate)):
        node, id_ = kit.path_vm(node, vmid)  # read only and not audited, with the ops token or the person's own sign-in: as for a VM (app/writes.py)
        if target is not None and not NODE_RE.fullmatch(target):
            raise WriteRefused(400, "bad_request", "target is not a node name")
        own = await kit.ctx.reader(who)
        c = await cts.guard(node, id_)
        c.known()
        return {"data": await cts.migrate_check(c, await o.ops.migrate_precondition(node, id_, target, kind="lxc", who=own), target)}

    @app.post("/api/v1/cts/{node}/{vmid}/migrate")
    async def ct_migrate(request: Request, node: str, vmid: str, body: CtMigrateBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)
        await o.ensure_nodes()
        to = o.node(body.target)

        async def run(rec):
            c = await cts.guard(node, id_)
            check = await cts.may_move(rec, c, to, body.restart)
            running = check["running"]
            if check["ha"]:
                return 200, {**await cts.relocate(rec, f"ct:{id_}", to), "restart": running}
            params = {"target": to, "restart": True if running else None, "timeout": body.timeout if running else None}
            status, answer = kit.task_answer(await cts.call(rec, "POST", f"{c.path}/migrate", params), node)
            return status, {**answer, "restart": running}
        return await kit.audited(request, who, target(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.delete("/api/v1/cts/{node}/{vmid}")
    async def ct_delete(request: Request, node: str, vmid: str, body: DeleteVmBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            c = await cts.guard(node, id_)
            if c.running:
                raise WriteRefused(409, "wrong_state", f"Container {id_} is running: shut it down first")
            if c.protected:
                raise WriteRefused(409, "protected", PROTECTED)
            cts.confirm(c, body.confirm)
            await o.ctx.ha_moves.remove(f"ct:{id_}", body.purge, body.restart)
            params = {"purge": body.purge, "destroy-unreferenced-disks": body.destroy_unreferenced_disks}
            return kit.task_answer(await cts.call(rec, "DELETE", c.path, params), node)
        return await kit.audited(request, who, target(node, id_), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.post("/api/v1/cts/{node}/{vmid}/clone")
    async def ct_clone(request: Request, node: str, vmid: str, body: CtCloneBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            c = await cts.guard(node, id_)
            if not c.template and not body.full:
                raise WriteRefused(409, "full_required", f"Container {id_} is not a template: only a full clone is possible")
            if c.running and body.snapname is None:
                raise WriteRefused(409, "snapshot_required", f"Container {id_} is running: clone it from a snapshot")
            if used := await cts.find(body.newid):
                raise WriteRefused(409, "id_taken", f"{body.newid} is in use ({used.get('name')}): pick a free ID")
            if body.snapname is not None:
                await cts.snapshot_config(c, body.snapname)
            if body.storage is not None:
                await o.storage_on(node, body.storage, "rootdir")
            params = {"newid": body.newid, "hostname": body.hostname, "full": True if body.full else None, "snapname": body.snapname,
                      "storage": body.storage, "description": body.description}
            return kit.task_answer(await cts.call(rec, "POST", f"{c.path}/clone", params), node)
        return await kit.audited(request, who, target(node, id_, newid=body.newid), body.model_dump(exclude_none=True), run, vmid=id_)

    @app.post("/api/v1/cts/{node}/restore")
    async def ct_restore(request: Request, node: str, body: CtRestoreBody, who: Identity = Depends(kit.write_gate)):
        await o.ensure_nodes()
        node = o.node(node)

        async def run(rec):
            await cts.check_backup(rec, node, body.volid)
            backup = await cts.backup_config(rec, node, body.volid)
            over = await cts.find(body.vmid)
            if over and over["type"] != "lxc":
                raise WriteRefused(409, "id_is_vm", f"{body.vmid} is the VM {over.get('name')}: a container cannot be restored over it")
            if over:
                c = await cts.guard(node, body.vmid)
                if c.running:
                    raise WriteRefused(409, "wrong_state", f"Container {c.vmid} is running: shut it down before restoring over it")
                if c.protected:
                    raise WriteRefused(409, "protected", PROTECTED)
                cts.confirm(c, body.confirm)
                if (uid := lxcpolicy.guest_uid(backup)) is None or uid != lxcpolicy.guest_uid(c.config):
                    raise WriteRefused(409, "other_guest", "This backup belongs to another container. Restore it to a free ID")
            await o.storage_on(node, body.storage, "rootdir")
            params = {"restore": True, "ostemplate": body.volid, "vmid": body.vmid, "storage": body.storage, "unprivileged": True,
                      "force": True if over else None}
            try:
                upid = await cts.call(rec, "POST", f"/nodes/{node}/lxc", params)
            except PveWriteRefused as e:
                known = next((text for pattern, text in RESTORE_REFUSED if pattern.search(e.message)), "Proxmox refused the restore")
                raise PveWriteRefused(e.status, known.format(vmid=body.vmid), e.errors) from None
            return kit.task_answer(upid, node)
        out = await kit.audited(request, who, target(node, body.vmid, volid=body.volid), body.model_dump(exclude_none=True), run, vmid=body.vmid)
        o.invalidate("backups")
        return out

    from . import lxccreate, lxcedit  # phases 4 and 3: create, and changes. Here and not at the top: they use this module's guard
    lxcedit.register(app, o, cts)
    lxccreate.register(app, o, cts, prov)
