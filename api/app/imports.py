# SPDX-License-Identifier: AGPL-3.0-or-later
"""A VM from elsewhere: an OVA, a disk image, or a VM of an ESXi host. Proxmox reads and converts it; this module shows what Proxmox found.

    GET  /api/v1/nodes/{node}/storage/{storage}/import?volume=<volume ID>    what is in it (read token)
    POST /api/v1/imports/plan                                                what the import would do, without doing it (admin)
    POST /api/v1/imports                                                     POST nodes/{node}/qemu with `import-from` (admin, audited; a job)
    POST /api/v1/imports/batch                                               the same for up to 20 VMs of one ESXi host, one after another in one job
    POST /api/v1/imports/{job}/stop                                          the VMs of that job that have not begun are left out

Everything that Proxmox says about such a file comes out of the file, so it is not trusted: only the keys that are named here are read, each
number and name is checked, and every other text is cut and only ever shown. `volume` must be in the storage's own list at that moment.

`seen` is a hash of the checked description. The plan and the import send it back, and it must still fit: they read the description again, and
take the disks from there. A request names a disk by its key (`scsi0`), never by a volume or a path. The parameters are those of Overvisor's own
create form (app/prov.py), which itself still takes no `import-from`; the disks, the cards and the working storage are added here.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from itertools import islice
from typing import Any, Literal, get_args

from fastapi import Depends, FastAPI, Request
from pydantic import Field, field_validator, model_validator

from .auth import Identity
from .cache import Result
from .hardware import BRIDGE_RE, DISK_BUSES, LIMITS, MAC_RE, NET_MODELS, SCSIHW, EfiDisk, NetValue, TpmState, build_net, split_key
from .inputs import text_problem
from .jobs import Chain, Step, StepFailed, phase_of
from .prov import (JOB_ID_RE, LINKED_IF_QCOW2, MIB, OSTYPES, CreateBody, _label, _pool, _storage, choose_node, create_params, gib,
                   needs_virtio_drivers)
from .pve import PveError, PveHttpError, PveNoAnswer, PveUnauthorized
from .pve_ops import PROXY_LOST, PersonRefused, PveWriteRefused, PveWriteUncertain
from .writes import NODE_RE, Strict, WriteRefused, check_tags

VOLID_MAX = 1024
# A file in the storage's `import` folder, with the characters that Proxmox takes in such a name; and a VM of an ESXi host
FILE_RE = re.compile(r"import/([A-Za-z0-9._+=-]{1,250}\.(ova|ovf|qcow2|raw|vmdk))", re.IGNORECASE | re.ASCII)
GUEST_RE = re.compile(r"[^/]+/[^/]+/(?:[^/]+/)*([^/]+)\.vmx", re.IGNORECASE)
INNER_RE = re.compile(r"[A-Za-z0-9._+= -]{1,250}\.(?:qcow2|raw|vmdk)", re.IGNORECASE | re.ASCII)  # a disk in an OVA: Proxmox takes spaces there
FILE_BASED = LINKED_IF_QCOW2 | {"btrfs"}  # storages with a path, which a working storage must have
MAX_SIZE = 2**53 - 1
MAX_ROWS = 64  # disks, cards and warnings that are read of one description
MAX_NETS = 8
MAX_BATCH = 20
LOOKS = 4  # descriptions that are read at the same time: an ESXi host takes about a second for each
NAME_LESS = "imported-vm"
MODELS = get_args(NET_MODELS)

# Proxmox's warnings: type -> (our code, level, text, fix)
WARNINGS: dict[str, tuple[str, str, str, str | None]] = {
    "guest-is-running": ("guest_running", "stop", "The VM is running on the ESXi host", "Shut it down on ESXi first"),
    "efi-state-lost": ("efi_state_lost", "warn", "The UEFI settings (boot entries, Secure Boot keys) are not copied: the VM gets a new EFI disk",
                       "If it does not start, choose the boot file once in the VM's UEFI menu"),
    "cdrom-image-ignored": ("cdrom_ignored", "warn", "A CD image is not copied", "Attach the ISO on the VM's Hardware tab afterwards"),
    "nvme-unsupported": ("nvme_unsupported", "warn", "A disk is on an NVMe controller, which Proxmox does not import",
                         "Move the disk to a SCSI or SATA controller in VMware and export it again"),
    "serial-port-socket-only": ("serial_ignored", "warn", "A serial port is not copied as it is: Proxmox has serial ports only as sockets", None),
    "ovmf-with-lsi-unsupported": ("lsi_uefi", "warn", "UEFI cannot start from an LSI controller in Proxmox", "Choose another disk controller"),
}


# ---- values out of the file ----

def shown(v: Any, limit: int = 200) -> str:
    """A text of the file for show: one line, no control or invisible character, cut."""
    s = str(v) if isinstance(v, (str, int, float)) else ""
    s = " ".join("".join(" " if text_problem(ch) else ch for ch in s[:4 * limit]).split())
    return s if len(s) <= limit else s[:limit - 1] + "…"


def number(v: Any, low: int, high: int) -> int | None:
    """Proxmox sends the numbers of a description as text."""
    if isinstance(v, bool) or not isinstance(v, (int, str)) or not re.fullmatch(r"[0-9]{1,18}", str(v), re.ASCII):
        return None
    return n if low <= (n := int(v)) <= high else None


def usable(volume: str) -> bool:
    """Whether a volume (without its storage) may stand in a parameter for Proxmox: a comma would begin another option."""
    return (0 < len(volume) <= VOLID_MAX and "," not in volume and ".." not in volume and text_problem(volume) is None
            and not {"", "."} & set(volume.split("/")))


def problem(code: str, text: str, fix: str | None = None, level: str = "warn") -> dict:
    return {"code": code, "level": level, "text": text, "fix": fix}


def vm_name(raw: str) -> str:
    """The name as Overvisor's own form takes it: one DNS label."""
    return re.sub(r"[^A-Za-z0-9-]+", "-", raw)[:63].strip("-") or NAME_LESS


# ---- the description ----

@dataclass
class Description:
    volid: str
    name: str
    kind: str  # ova | disk | esxi
    format: str
    size: int | None
    ctime: int | None = None
    vm: dict | None = None
    disks: list[dict] = field(default_factory=list)  # with `volid`, which is not shown
    nets: list[dict] = field(default_factory=list)
    problems: list[dict] = field(default_factory=list)
    host: dict | None = None  # of an ESXi VM: {server, unchecked_certificate}, from the storage's settings

    def note(self, *args, **kw) -> None:
        if (p := problem(*args, **kw)) not in self.problems:
            self.problems.append(p)

    def seen(self) -> str:
        """Without what belongs to the node (its storages) or to the storage's settings (the host): that may change between two looks. Proxmox gives the warnings in no fixed order."""
        text = json.dumps([self.volid, self.format, self.size, self.ctime, self.vm, self.disks, self.nets,
                           sorted((p["code"], p["text"]) for p in self.problems)], sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    def answer(self, working: list[dict]) -> dict:
        needs = self.kind == "ova"
        problems = list(self.problems)
        if needs and not working and self.vm is not None:
            problems.append(problem("no_working_storage", "Proxmox unpacks an OVA on a file-based storage that takes disk images, and this node has none", (
                "In Proxmox, under Datacenter → Storage, add “Disk image” to the content of a storage of type Directory, NFS or SMB"), "stop"))
        return {"volid": self.volid, "name": self.name, "kind": self.kind, "format": self.format, "size": self.size, "seen": self.seen(), "vm": self.vm,
                "disks": [{k: d[k] for k in ("key", "file", "size")} for d in self.disks], "nets": self.nets, "needs_working": needs, "working": working if needs else [],
                "problems": sorted(problems, key=lambda p: p["level"] != "stop"), **({"host": self.host} if self.host else {})}


def from_row(row: dict, storage: str) -> Description | None:
    """What the storage's list says about it. None: not something that Overvisor imports."""
    volid = row["volid"]
    rest = volid[len(storage) + 1:]
    if m := FILE_RE.fullmatch(rest):
        name, fmt = m[1], m[2].lower()
        kind = "ova" if fmt in ("ova", "ovf") else "disk"
    elif m := GUEST_RE.fullmatch(rest):
        name, fmt, kind = m[1], "vmx", "esxi"
    else:
        return None
    d = Description(volid, shown(name, 128), kind, fmt, number(row.get("size"), 1, MAX_SIZE), number(row.get("ctime"), 0, MAX_SIZE))
    if not usable(rest):
        d.note("not_readable", "Its name has a comma, “..” or another character that Overvisor does not send to Proxmox",
               "Rename the file or the VM's folder", level="stop")
    elif fmt == "ovf":
        d.note("not_readable", "An .ovf alone has no disks in it", "Export the VM as one .ova file", level="stop")
    elif kind == "disk":
        d.disks = [{"key": "disk0", "file": d.name, "size": d.size if fmt == "raw" else None, "volid": volid}]
        if d.disks[0]["size"] is None:
            d.note("disk_size_unknown", "The size of the disk is not known: it can be larger than its file")
    return d


def describe(d: Description, meta: Any, storage: str) -> None:
    """Fills `d` from Proxmox's answer (`import-metadata`)."""
    args = meta.get("create-args") if isinstance(meta, dict) else None
    if not isinstance(args, dict) or meta.get("type") != "vm":
        d.note("not_readable", "Proxmox found no description of a VM in it",
               "Look at the VM on the ESXi host" if d.kind == "esxi" else "Export the VM again as .ova, or upload it once more: the file may be damaged", level="stop")
        return
    disks = _rows(meta.get("disks"), d, "disks")
    efi = "efidisk0" in args or disks.pop("efidisk0", None) is not None
    d.vm = _vm(d, args, efi)
    boot = re.findall(r"[a-z]+[0-9]+", str(args.get("boot"))[:400])
    for key in sorted(disks, key=lambda k: _place(k, boot)):
        _disk(d, storage, key, disks[key])
    if not d.disks:
        d.note("no_disk", "It has no disk that Proxmox can import", "Export the VM again with its disks", level="stop")
    nets = _rows(meta.get("net"), d, "network cards")
    for key in sorted(nets, key=lambda k: _place(k, [])):
        _net(d, key, nets[key])
    if d.vm["bios"] == "ovmf":
        d.note(*_known("efi-state-lost"))
    warnings = meta.get("warnings")
    for w in warnings[:MAX_ROWS] if isinstance(warnings, list) else []:
        if not isinstance(w, dict) or w.get("type") == "ova-needs-extracting":
            continue
        if isinstance(w.get("type"), str) and w["type"] in WARNINGS:
            code, level, text, fix = WARNINGS[w["type"]]
            about = shown(w.get("value") or w.get("key"), 80) if code in ("cdrom_ignored", "nvme_unsupported", "serial_ignored") else ""
            d.note(code, f"{text} ({about})" if about else text, fix, level=level)
        else:
            d.note("other", shown(" ".join(shown(w.get(k)) for k in ("type", "key", "value"))) or "Proxmox gave a warning without a text")


def _known(kind: str) -> tuple[str, str, str | None]:
    code, _level, text, fix = WARNINGS[kind]
    return code, text, fix


def _rows(v: Any, d: Description, what: str) -> dict[str, Any]:
    if not isinstance(v, dict):
        return {}
    if len(v) > MAX_ROWS:
        d.note("unknown_value", f"It has more than {MAX_ROWS} {what}: the rest is left out")
    return {k: v[k] for k in sorted(v, key=lambda k: _place(k, []))[:MAX_ROWS]}


def _place(key: str, boot: list[str]) -> tuple:
    """Proxmox's answer has no order of its own (a hash): the boot disk first, then by controller and number."""
    s = split_key(key)
    buses = (*DISK_BUSES, "net")
    return (boot.index(key) if key in boot else len(boot), buses.index(s[0]) if s and s[0] in buses else len(buses), s[1] if s else 0, key)


def _vm(d: Description, args: dict, efi: bool) -> dict:
    def choice(key: str, allowed, default):
        v = args.get(key)
        if v is None or v in allowed:
            return default if v is None else v
        return strange(key, default)

    def count(key: str, low: int, high: int, default: int) -> int:
        n = number(args.get(key), low, high)
        return strange(key, default) if n is None and args.get(key) is not None else default if n is None else n

    def strange(key: str, default):
        d.note("unknown_value", f"{key}: “{shown(args[key], 60)}” is not a value that Overvisor uses, so {default or 'nothing'} is proposed", "Check it before you import")
        return default

    raw = args.get("name")
    name = vm_name(raw if isinstance(raw, str) else "")
    if raw is not None and name != raw:
        d.note("name_changed", f"“{shown(raw, 80)}” is not allowed as a name here: {name} is proposed", "Letters, digits and - only, at most 63")
    return {"name": name, "ostype": choice("ostype", OSTYPES, "other"), "cores": count("cores", 1, 128, 1), "sockets": count("sockets", 1, 4, 1),
            "memory": count("memory", 16, 4 * MIB, 512), "bios": "ovmf" if efi else choice("bios", ("seabios", "ovmf"), "seabios"),
            "scsihw": choice("scsihw", get_args(SCSIHW), None)}


def _disk(d: Description, storage: str, key: str, value: Any) -> None:
    """`value`: a volume ID, or {volid, size}. The volume must be in this OVA, or on this ESXi host."""
    s = split_key(key)
    volid = value.get("volid") if isinstance(value, dict) else value
    inside = f"{d.volid}/" if d.kind == "ova" else f"{storage}:"
    rest = volid[len(inside):] if isinstance(volid, str) and volid.startswith(inside) else None
    good = rest is not None and usable(rest) and (INNER_RE.fullmatch(rest) if d.kind == "ova" else rest.lower().endswith(".vmdk") and rest.count("/") >= 2)
    if s is None or s[0] not in DISK_BUSES or not good:
        d.note("disk_unsupported", f"The disk {shown(key, 40)} ({shown(volid, 80) or 'without a file'}) is not one that Overvisor can import: it is left out",
               "Rename the disk's file with letters, digits, spaces and . _ + = - only, and export the VM again")
        return
    size = number(value.get("size"), 1, MAX_SIZE) if isinstance(value, dict) else None
    if size is None:
        d.note("disk_size_unknown", f"The size of {key} is not known, so the free space cannot be checked for it", "Make sure that the target storage has room")
    if d.kind == "esxi" and _folder(rest) != _folder(d.volid[len(inside):]):
        d.note("other", f"The disk {key} is in another folder of the ESXi host ({shown('/'.join(rest.split('/')[1:-1]), 120)}): it may be another VM's",
               "Make sure on ESXi that it belongs to this VM, or leave it out")
    d.disks.append({"key": key, "file": shown(rest.rsplit("/", 1)[-1], 128), "size": size, "volid": volid})


def _folder(path: str) -> list[str]:
    """Of `<datacenter>/<datastore>/<folder>/<file>`: a VM may have disks on several datastores, in folders of the same name."""
    return path.split("/")[2:-1]


def _net(d: Description, key: str, value: Any) -> None:
    s = split_key(key)
    if s is None or s[0] != "net" or len(d.nets) >= MAX_NETS:
        d.note("unknown_value", f"The network card {shown(key, 40)} is left out", f"At most {MAX_NETS} cards; add it on the VM's Hardware tab")
        return
    v = value if isinstance(value, dict) else {}
    model, mac = v.get("model"), v.get("macaddr")
    if model is not None and model not in MODELS:
        d.note("unknown_value", f"{key}: the model “{shown(model, 60)}” is not known here", "Choose the model yourself")
    good = isinstance(mac, str) and MAC_RE.fullmatch(mac) and not int(mac[:2], 16) & 1
    if mac is not None and not good:
        d.note("unknown_value", f"{key}: “{shown(mac, 40)}” is not a MAC address that can be kept", "The card gets a new one")
    d.nets.append({"key": key, "model": model if model in MODELS else "unknown", "mac": mac.upper() if good else None})


# ---- the import: request, parameters ----

# The disk controller: (bus of the disks, scsihw)
CONTROLLERS = {"virtio-scsi": ("scsi", "virtio-scsi-single"), "sata": ("sata", "virtio-scsi-single"), "pvscsi": ("scsi", "pvscsi"), "lsi": ("scsi", "lsi")}


class ImportDisk(Strict):
    key: str = Field(min_length=1, max_length=8)
    storage: str | None = Field(default=None, min_length=2, max_length=64)
    take: bool = True

    @field_validator("storage")
    @classmethod
    def v_storage(cls, v):
        return v if v is None else _storage(v)


class ImportNet(Strict):
    key: Literal["net0", "net1", "net2", "net3", "net4", "net5", "net6", "net7"]
    bridge: str = Field(min_length=1, max_length=15)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    model: Literal["virtio", "e1000e", "e1000", "vmxnet3"]
    keep_mac: bool = False

    @field_validator("bridge")
    @classmethod
    def v_bridge(cls, v):
        if not BRIDGE_RE.fullmatch(v):
            raise ValueError("not a bridge name")
        return v


class ImportBody(Strict):
    """The ranges are those of the create form (CreateBody)."""
    node: str = Field(min_length=1, max_length=63)
    storage: str = Field(min_length=2, max_length=64)
    volume: str = Field(min_length=5, max_length=VOLID_MAX + 65)
    seen: str = Field(min_length=64, max_length=64)
    name: str = Field(min_length=1, max_length=63)
    vmid: int | None = Field(default=None, ge=100, le=999_999_999)
    ostype: Literal[OSTYPES]  # type: ignore[valid-type]
    cores: int = Field(ge=1, le=128)
    sockets: int = Field(ge=1, le=4)
    memory: int = Field(ge=16, le=4 * MIB)
    bios: Literal["seabios", "ovmf"]
    controller: Literal["virtio-scsi", "sata", "pvscsi", "lsi"]
    target: str = Field(min_length=2, max_length=64)
    working: str | None = Field(default=None, min_length=2, max_length=64)
    disks: list[ImportDisk] = Field(min_length=1, max_length=MAX_ROWS)
    nets: list[ImportNet] = Field(max_length=MAX_NETS)
    pool: str | None = Field(default=None, max_length=64)
    tags: list[str] = Field(default_factory=list, max_length=32)
    agent: bool

    @field_validator("node")
    @classmethod
    def v_node(cls, v):
        if not NODE_RE.fullmatch(v):
            raise ValueError("a node name")
        return v

    @field_validator("name")
    @classmethod
    def v_name(cls, v):
        return _label(v)

    @field_validator("storage", "target", "working")
    @classmethod
    def v_storage(cls, v):
        return v if v is None else _storage(v)

    @field_validator("seen")
    @classmethod
    def v_seen(cls, v):
        if not re.fullmatch(r"[0-9a-f]{64}", v):
            raise ValueError("`seen` of the description")
        return v

    @field_validator("pool")
    @classmethod
    def v_pool(cls, v):
        return _pool(v)

    @field_validator("tags")
    @classmethod
    def v_tags(cls, v):
        return check_tags(v)

    @model_validator(mode="after")
    def v_together(self):
        for what, rows in (("disk", self.disks), ("network card", self.nets)):
            if len({r.key for r in rows}) != len(rows):
                raise ValueError(f"a {what} is listed twice")
        taken = sum(d.take for d in self.disks)
        if not taken:
            raise ValueError("take at least one disk")
        bus = CONTROLLERS[self.controller][0]
        if taken > LIMITS[bus] + 1:
            raise ValueError(f"at most {LIMITS[bus] + 1} disks fit on {bus.upper()}" + (": choose a SCSI controller, or leave a disk out" if bus == "sata" else ""))
        if self.controller == "lsi" and self.bios == "ovmf":
            raise ValueError("UEFI cannot start from an LSI controller in Proxmox: choose another controller")
        return self

    def audit_params(self) -> dict:
        """The audit log takes out every field whose name looks like a credential, `key` too (app/redact.py)."""
        def named(row):
            return {"slot": row["key"], **{k: v for k, v in row.items() if k != "key"}}
        out = self.model_dump(exclude_none=True)
        return {**out, "disks": [named(d) for d in out["disks"]], "nets": [named(n) for n in out["nets"]]}


class BatchBody(Strict):
    items: list[ImportBody] = Field(min_length=1, max_length=MAX_BATCH)


@contextmanager
def about(index: int | None, body: ImportBody):
    """A refusal inside names the VM of the batch that it is about. index None: there is only this one."""
    try:
        yield
    except WriteRefused as e:
        if index is None:
            raise
        raise WriteRefused(e.status, e.error, f"{body.name}: {e.detail}", **{**e.extra, "index": index}) from None


def check_batch(items: list[ImportBody]) -> None:
    first = items[0]
    seen: dict[tuple, int] = {}
    for i, x in enumerate(items):
        with about(i, x):
            if (x.node, x.storage) != (first.node, first.storage):
                raise WriteRefused(400, "bad_request", f"all VMs of one request come from one ESXi host and go to one node ({first.storage}, {first.node})")
            for what, value in (("VM", x.volume), ("VM ID", x.vmid), ("name", x.name.lower())):
                if value is not None and seen.setdefault((what, value), i) != i:
                    raise WriteRefused(400, "bad_request", f"the same {what} is in the request twice")


def import_params(body: ImportBody, d: Description, working: str | None, vmid: int) -> dict[str, Any]:
    """Everything that the create call sends. The volumes come from `d`, which was read and checked for this call."""
    bus, scsihw = CONTROLLERS[body.controller]
    efi = body.bios == "ovmf"
    p = create_params(CreateBody(
        node=body.node, name=body.name, ostype=body.ostype, cores=body.cores, sockets=body.sockets, cpu="x86-64-v2-AES", memory=body.memory, disks=[], nets=[],
        bios=body.bios, machine="q35" if efi else "pc", scsihw=scsihw, efidisk=EfiDisk(storage=body.target) if efi else None,
        tpm=TpmState(storage=body.target) if efi and body.ostype == "win11" else None, agent=body.agent, start_after=False, as_template=False,
        pool=body.pool, tags=body.tags or None).model_dump(), vmid, None)
    macs = {n["key"]: n["mac"] for n in d.nets}
    for n in body.nets:
        p[n.key] = build_net("", NetValue(model=n.model, bridge=n.bridge, tag=n.vlan, macaddr=macs[n.key] if n.keep_mac else None))
    chosen = {x.key: x.storage or body.target for x in body.disks if x.take}
    for i, disk in enumerate(x for x in d.disks if x["key"] in chosen):
        p[f"{bus}{i}"] = f"{chosen[disk['key']]}:0,import-from={disk['volid']}"
    p["boot"] = f"order={bus}0"
    if working:
        p["import-working-storage"] = working
    return p


# ---- the routes ----

def register(app: FastAPI, o, prov) -> None:
    client = o.client

    async def read(node: str, storage: str, what: str, params: dict[str, str]) -> Any:
        """A read that a damaged file or a silent ESXi host can fail or hold: it says nothing about the cluster."""
        try:
            return await client.node_get(f"/nodes/{node}/storage/{storage}/{what}", params)
        except PveNoAnswer:
            raise WriteRefused(502, "pve_error", f"{node} did not answer in time about {storage}: try again in a moment") from None

    async def listed(node: str, storage: str) -> tuple[dict, list]:
        """The storage's settings, and what can be imported from it now."""
        cfg = await o.storage_on(node, storage, "import")
        rows = await read(node, storage, "content", {"content": "import"})
        return cfg, rows if isinstance(rows, list) else []

    async def look(node: str, storage: str, volume: str, found: tuple[dict, list] | None = None) -> Description:
        """The description as it is now. `found`: the list, when it was read for this request already."""
        if len(volume) > VOLID_MAX + 65 or text_problem(volume):
            raise WriteRefused(400, "bad_request", "volume: not a volume ID")
        cfg, rows = found or await listed(node, storage)
        row = next((r for r in rows if isinstance(r, dict) and r.get("volid") == volume), None)
        d = from_row(row, storage) if row is not None and volume.startswith(f"{storage}:") else None
        if d is None or (d.kind == "esxi") != (cfg.get("type") == "esxi"):
            raise WriteRefused(404, "not_found", f"{storage} has no such file or VM to import (seen from {node})")
        if d.kind == "esxi":
            d.host = {"server": shown(cfg.get("server")), "unchecked_certificate": str(cfg.get("skip-cert-verification") or 0) != "0"}
        if d.kind == "disk" or d.problems:
            return d
        try:
            meta = await read(node, storage, "import-metadata", {"volume": volume[len(storage) + 1:]})
        except PveHttpError as e:
            if e.status >= 590:  # the node was not reached
                raise
            meta = None
        describe(d, meta, storage)
        return d

    async def image_storages(node: str) -> dict[str, dict]:
        """The storages that take disk images and are active on the node, by name, with what is free on them now."""
        rows = await client.get(f"/nodes/{node}/storage", {"content": "images"})
        return {r["storage"]: {"storage": r["storage"], "avail": number(r.get("avail"), 0, 2**63) or 0, "shared": bool(r.get("shared")), "files": r.get("type") in FILE_BASED}
                for r in rows or [] if isinstance(r, dict) and isinstance(r.get("storage"), str) and r.get("active") and r.get("enabled", 1)
                and "images" in str(r.get("content", "")).split(",")}

    def working(images: dict[str, dict]) -> list[dict]:
        return [{k: s[k] for k in ("storage", "avail", "shared")} for _, s in sorted(images.items()) if s["files"]]

    @app.get("/api/v1/nodes/{node}/storage/{storage}/import")
    async def import_look(node: str, storage: str, volume: str = ""):
        await o.ensure_nodes()
        node = o.node(node)
        d = await look(node, storage, volume)
        images = await image_storages(node) if d.kind == "ova" else {}
        return o.envelope(Result(d.answer(working(images)), o.ctx.wall(), stale=False, hit=False))

    # ---- the import ----

    kit, runner, p = o.kit, prov.jobs, prov.shared

    def pick_working(body: ImportBody, d: Description, found: list[dict]) -> str | None:
        names = [w["storage"] for w in found]
        if d.kind != "ova":
            if body.working is not None:
                raise WriteRefused(400, "bad_request", "working: only an OVA needs a working storage; leave it out")
            return None
        if body.working is None and len(names) == 1:
            return names[0]
        if body.working not in names:
            raise WriteRefused(400, "bad_request", f"working: choose one of {', '.join(names)}" + (f"; {body.working} is no file-based storage for disk images on {body.node}" if body.working else ""))
        return body.working

    def check_choices(body: ImportBody, d: Description, kept: dict[str, tuple[str, str]]) -> None:
        """`kept`: the MAC addresses that are kept so far, with the VM and the card; a batch has one for all its VMs."""
        have = {x["key"] for x in d.disks}
        if have != (named := {x.key for x in body.disks}):
            raise WriteRefused(400, "bad_request", f"disks: say of each disk whether to take it ({', '.join(x['key'] for x in d.disks)})"
                               + (f"; it has no {', '.join(sorted(named - have))}" if named - have else ""))
        macs = {n["key"]: n["mac"] for n in d.nets if n["mac"]}
        for n in body.nets:
            if not n.keep_mac:
                continue
            if n.key not in macs:
                raise WriteRefused(400, "bad_request", f"{n.key}: the description has no MAC address to keep")
            if (first := kept.setdefault(macs[n.key], (body.name, n.key))) != (body.name, n.key):
                raise WriteRefused(400, "bad_request", f"{n.key} has the same MAC address as {first[1]} of {first[0]}: keep it for one of them only")

    def check_space(body: ImportBody, d: Description, images: dict[str, dict], working: str | None, used: dict[str, int]) -> tuple[int, int]:
        """(bytes on the targets, bytes on the working storage): the full sizes, and one unpacked disk at a time. `used`: what the VMs before
        this one in a batch take from each storage; this one is added."""
        sizes = {x["key"]: x["size"] or (d.size if d.kind == "disk" else None) or 0 for x in d.disks}
        taken = [x for x in body.disks if x.take]
        largest = max(sizes[x.key] for x in taken) if working else 0
        need: dict[str, int] = {working: largest} if working else {}
        for x in taken:
            need[x.storage or body.target] = need.get(x.storage or body.target, 0) + sizes[x.key]
        for name, bytes_ in need.items():
            before, used[name] = used.get(name, 0), used.get(name, 0) + bytes_
            if used[name] > (avail := images[name]["avail"]):
                raise WriteRefused(409, "no_space", f"{name} has {gib(avail)} free, and this {'and the VMs before it need' if before else 'needs'} {gib(used[name])}: "
                                   "free some space or choose another storage", storage=name, needed=used[name], avail=avail)
        return sum(sizes[x.key] for x in taken), largest

    def warnings(body: ImportBody, d: Description, node: dict) -> list[str]:
        out = []
        if body.memory * MIB > (free := node["maxmem"] - node["mem"]):
            out.append(f"{body.memory} MiB is more than {body.node}'s free memory now ({gib(free)})")
        taken = {x.key for x in body.disks if x.take}
        if unknown := [x["key"] for x in d.disks if x["key"] in taken and x["size"] is None]:
            out.append(f"The size of {', '.join(unknown)} is not known: Overvisor cannot say whether it fits")
        if d.vm and d.vm["bios"] != body.bios:
            out.append(f"The VM was made for {'UEFI' if d.vm['bios'] == 'ovmf' else 'BIOS'}: with the other one it probably does not start")
        bus, scsihw = CONTROLLERS[body.controller]
        if missing := needs_virtio_drivers({"ostype": body.ostype, "scsihw": scsihw, "disks": [{"bus": bus}], "nets": [{"model": n.model} for n in body.nets]}):
            out.append(f"Windows has no driver of its own for the {' or the '.join(missing)}: without the VirtIO drivers installed before, use SATA and E1000E")
        if body.ostype == "win11" and body.bios != "ovmf":
            out.append("Windows 11 and Server 2025 expect UEFI and a TPM 2.0")
        if any(n.keep_mac for n in body.nets):
            out.append("A MAC address is kept: do not run the old VM in the same network at the same time")
        return out

    async def looks(bodies: list[ImportBody], batch: bool) -> list[Description]:
        """The descriptions as they are now, a few at a time. The first that fails ends it."""
        found = await listed(bodies[0].node, bodies[0].storage)
        gate = asyncio.Semaphore(LOOKS)
        out: list[Description | Exception | None] = [None] * len(bodies)

        async def one(i: int) -> None:
            async with gate:
                if not any(isinstance(x, Exception) for x in out):
                    try:
                        with about(i if batch else None, bodies[i]):
                            out[i] = await look(bodies[i].node, bodies[i].storage, bodies[i].volume, found)
                    except (WriteRefused, PveError) as e:
                        out[i] = e
        await asyncio.gather(*(one(i) for i in range(len(bodies))))
        if failed := next((x for x in out if isinstance(x, Exception)), None):
            raise failed
        return out

    async def free_ids(bodies: list[ImportBody], resources: list[dict], batch: bool) -> list[int]:
        """A VM ID for each: the one that was chosen, or free ones one after another. An ID that a running job has for a VM that it has not begun is left to it."""
        kept = {x.vmid for x in bodies} | {c.vmid for j in runner.jobs.values() if j.status == "running" for c in j.chains}
        taken = kept | {r.get("vmid") for r in resources}

        async def after(last: int | None) -> int:
            first = await p.free_vmid(None) if last is None else last + 1
            if last is None and first not in kept:
                return first
            for n in islice((x for x in range(first, 1_000_000_000) if x not in taken), 50):
                try:
                    return await p.free_vmid(n)
                except WriteRefused:  # a VM that the read token does not see
                    continue
            raise WriteRefused(409, "vmid_taken", "No free VM ID was found: choose one")
        out, last = [], None
        for i, body in enumerate(bodies):
            with about(i if batch else None, body):
                if body.vmid is None:
                    last = await after(last)
                out.append(last if body.vmid is None else await p.free_vmid(body.vmid))
        return out

    async def plan(bodies: list[ImportBody], batch: bool = False) -> list[dict]:
        """What each import would do. A batch: VMs of one storage for one node (check_batch), and what they need together is checked."""
        def item(i: int):
            return about(i if batch else None, bodies[i])
        node = bodies[0].node
        await o.ensure_nodes()
        o.node(node)
        resources = await kit.fresh_resources()
        names = p.names_in_use(resources)
        nodes = [n for n in (await p.cluster_view(resources))[0] if n["node"] == node]
        await p.fill_bridges(nodes, any(b.nets for b in bodies))
        for i, body in enumerate(bodies):
            with item(i):
                if body.name.lower() in names:
                    raise WriteRefused(409, "name_taken", f"A guest named {body.name} already exists")
                await p.check_pool(body.pool)
                try:
                    choose_node(p.to_choose(nodes), [], [n.bridge for n in body.nets], body.memory, fixed=node)
                except ValueError as e:
                    raise WriteRefused(400, "no_node", str(e)) from None
        described = await looks(bodies, batch)
        images = await image_storages(node)
        found = working(images)
        kept: dict[str, tuple[str, str]] = {}
        used: dict[str, int] = {}
        out = []
        for i, (body, d) in enumerate(zip(bodies, described)):
            with item(i):
                stops = [x for x in d.answer(found)["problems"] if x["level"] == "stop"]
                running = next((x for x in stops if x["code"] == "guest_running"), None)
                if running is None and d.seen() != body.seen:
                    raise WriteRefused(409, "import_changed", f"{d.name} is not what it was when you looked at it: open it again")
                if stop := running or next(iter(stops), None):
                    raise WriteRefused(409, "not_importable", stop["text"] + (f". {stop['fix']}" if stop["fix"] else ""), code=stop["code"])
                check_choices(body, d, kept)
                for name in {body.target, *(x.storage for x in body.disks if x.storage)}:
                    if name not in images:
                        raise WriteRefused(400, "bad_request", f"{name} is not an active storage for disk images on {node}")
                work = pick_working(body, d, found)
                bytes_, working_bytes = check_space(body, d, images, work, used)
                out.append({"node": node, "bytes": bytes_, "working_bytes": working_bytes, "warnings": warnings(body, d, nodes[0]), "work": work})
        for made, body, d, vmid in zip(out, bodies, described, await free_ids(bodies, resources, batch)):
            params = import_params(body, d, made.pop("work"), vmid)
            made.update(vmid=vmid, params=params, call={"method": "POST", "path": f"/nodes/{node}/qemu", "params": params})
        return out

    async def send(rec, body: ImportBody, made: dict) -> tuple[int, dict]:
        node, vmid, params = made["node"], made["vmid"], made["params"]
        esxi = body.volume.lower().endswith(".vmx")

        def not_allowed(status: int) -> WriteRefused:
            """Datastore.Allocate on the ESXi host's storage is not granted by default: whoever wants this import grants it."""
            return WriteRefused(502, "pve_unauthorized", f"Proxmox answered {status} to Overvisor's write token: it needs "
                                + (f"Datastore.Allocate on {body.storage}, the storage of the ESXi host (docs/PVE-PRIVILEGES.md, “Import from an ESXi host”, has the command), and Datastore.AllocateSpace on the target"
                                   if esxi else "Datastore.AllocateSpace on the target and the working storage, and the right to read the storage of the file"),
                                upstream_status=status)
        try:
            try:
                return kit.task_answer(await o.ops.call(rec, "POST", f"/nodes/{node}/qemu", params), node)
            except PveWriteRefused as e:
                if e.status in PROXY_LOST:
                    raise PveWriteUncertain("Proxmox's proxy lost the node: the import may have begun", e.status) from None
                if esxi and o.ctx.signins is None and "missing privileges" in " ".join((e.message, *e.errors.values())).lower():  # how Proxmox may say it for a disk without an owner
                    raise not_allowed(e.status) from None
                raise
        except PveWriteUncertain as e:
            e.note = f"It was the import as VM {vmid} on {node}, which may be running now."
            raise
        except PersonRefused:
            raise
        except PveUnauthorized as e:
            raise not_allowed(e.status) from None

    @app.post("/api/v1/imports/plan")
    async def import_plan(body: ImportBody, who: Identity = Depends(p.plan_gate)):
        return {"data": (await plan([body]))[0]}

    @app.post("/api/v1/imports")
    async def import_vm(request: Request, body: ImportBody, who: Identity = Depends(kit.write_gate)):
        async def run(rec):
            [made] = await plan([body])
            node, vmid = made["node"], made["vmid"]
            rec.base["target"] = {**rec.base["target"], "vmid": vmid}  # before the call: it may end without an answer
            status, answer = await send(rec, body, made)
            job = runner.new(kind="import", title=f"Import {body.name}", user=who.user, shown=who.shown, role_from=who.role_from, oid=who.oid, groups=who.groups,
                             chains=[Chain(vmid=vmid, name=body.name, node=node, steps=[Step("import", f"Import as VM {vmid}")])])
            rec.base["target"] = {**rec.base["target"], "job": job.id}

            async def work(j):
                j.chains[0].status = "running"
                await follow(j.chains[0], answer["upid"], targets_of(body))
            runner.start(job, work)
            return status, {**answer, "vmid": vmid, "job": job.id, "warnings": made["warnings"]}
        target = {"node": body.node, "volume": body.volume, "vmid": body.vmid, "name": body.name}
        return await kit.audited(request, who, target, body.audit_params(), run, vmid=body.vmid)

    @app.post("/api/v1/imports/batch")
    async def import_batch(request: Request, body: BatchBody, who: Identity = Depends(kit.write_gate)):
        items, first = body.items, body.items[0]

        async def run(rec):
            check_batch(items)
            await o.ensure_nodes()
            cfg = await o.storage_on(o.node(first.node), first.storage, "import")
            if cfg.get("type") != "esxi":
                raise WriteRefused(400, "bad_request", f"{first.storage} is no ESXi host: import files one by one")
            made = await plan(items, batch=True)
            vms = [{"vmid": m["vmid"], "name": x.name, "node": m["node"], "warnings": m["warnings"]} for x, m in zip(items, made)]
            job = runner.new(kind="import", title=f"Import {len(vms)} VM{'' if len(vms) == 1 else 's'} from {first.storage}", user=who.user, shown=who.shown, role_from=who.role_from, oid=who.oid, groups=who.groups,
                             chains=[Chain(vmid=v["vmid"], name=v["name"], node=v["node"], steps=[Step("import", f"Import as VM {v['vmid']}")]) for v in vms])
            rec.base["target"] = {**rec.base["target"], "vmids": [v["vmid"] for v in vms], "job": job.id}
            fixed = [x.model_copy(update={"vmid": v["vmid"]}) for x, v in zip(items, vms)]
            runner.start(job, lambda j: run_batch(j, fixed))
            return 202, {"job": job.id, "vms": vms}
        target = {"node": first.node, "storage": first.storage, "names": [x.name for x in items]}
        return await kit.audited(request, who, target, {"items": [x.audit_params() for x in items]}, run)

    async def run_batch(job, bodies: list[ImportBody]) -> None:
        """One after another. Each is planned again just before it is sent: hours may have passed. A failure does not stop the next ones; but when nobody
        knows whether an import still runs, no other is begun beside it."""
        ended = True

        async def one(rec, body: ImportBody) -> str:
            nonlocal ended
            [made] = await plan([body])
            try:
                return (await send(rec, body, made))[1]["upid"]
            except PveWriteUncertain:
                ended = False
                raise
        for chain, body in zip(job.chains, bodies):
            if chain.status != "pending":  # stopped by a person
                continue
            if not ended:
                skip(chain, "Not run: it is not known whether the import before it still runs. Look at Proxmox's task list")
                continue
            chain.status = "running"
            try:
                upid = await p.step_run(job, chain, chain.steps[0], "POST", chain.node, body.audit_params(), "/api/v1/imports/batch", lambda rec, b=body: one(rec, b), wait=False)
                ended = await follow(chain, upid, targets_of(body))
            except StepFailed:
                chain.status = chain.after_failure()
            runner.save()
        if job.stopped():
            done = sum(c.status in ("ok", "warnings") for c in job.chains)
            job.source["outcome"] = {"text": f"Stopped by {job.source['stopped_by']}: {done} of {len(job.chains)} VMs imported"}

    def skip(chain: Chain, why: str) -> None:
        chain.status = "skipped"
        p.skip_rest(chain, why)
        runner.save()

    @app.post("/api/v1/imports/{job_id}/stop")
    async def import_stop(request: Request, job_id: str, who: Identity = Depends(kit.own_gate)):
        if not JOB_ID_RE.fullmatch(job_id):
            raise WriteRefused(400, "bad_request", "not a job id")

        async def run(rec):
            job = runner.get(job_id)
            if job is None or job.kind != "import" and not any(c.waits for c in job.chains):  # any job can be stopped while it waits for a sign-in
                raise WriteRefused(404, "not_found", "No such import")
            waiting = [c for c in job.chains if c.status == "pending" or c.waits] if job.status == "running" else []
            if not waiting:
                raise WriteRefused(409, "nothing_to_stop", "No VM of this import is waiting any more: the one that runs goes on")
            job.source["stopped_by"] = who.shown
            for c in waiting:
                skip(c, f"Not run: stopped by {who.shown}")
            rec.base["target"] = {**rec.base["target"], "names": [c.name for c in waiting]}
            return 200, {"job": job.id, "skipped": len(waiting)}
        return await kit.audited(request, who, {"job": job_id}, None, run)

    def targets_of(body: ImportBody) -> list[str]:
        return sorted({x.storage or body.target for x in body.disks if x.take} | {body.target})

    async def follow(chain: Chain, upid: str, targets: list[str]) -> bool:
        """Waits for the task and says how it ended. False: nobody could say whether it did."""
        step = chain.steps[0]
        step.status, step.upid, step.node = "running", upid, upid.split(":")[1]
        step.started = step.started or o.ctx.wall()
        runner.save()
        try:
            end = await runner.wait(step.node, upid, patient=True)
        except StepFailed as e:
            p.fail(step, str(e))
            chain.status = "failed"
            return False
        finally:
            kit.invalidate_guest(chain.vmid)
        if phase_of(end) == "failed":
            p.fail(step, f"{shown(end, 250)}. {await left_behind(chain, targets)}")
            chain.status = "failed"
            return True
        if phase_of(end) == "warnings":
            step.status, step.detail = "warnings", f"{shown(end, 100)}: see the task's log"
        p.done(step)
        chain.status = step.status
        return True

    async def left_behind(chain: Chain, targets: list[str]) -> str:
        """After an import that failed. Nothing is removed; the disks themselves are not shown to the read token. The ID is free again after a failure,
        so a guest that has it now can be somebody else's."""
        vmid = chain.vmid
        try:
            there = next((r for r in await kit.fresh_resources() if r.get("vmid") == vmid), None)
        except PveError:
            return f"Whether VM {vmid} is left could not be read"
        if there and (there.get("type"), there.get("node"), there.get("name")) != ("qemu", chain.node, chain.name):
            return (f"VM ID {vmid} now belongs to {shown(there.get('name'), 63) or 'a guest without a name'} on {shown(there.get('node'), 63)}, "
                    "which is not this import: leave it")
        if there:
            return f"VM {vmid} is left, perhaps with disks that are not complete: look at it, and delete it if you do not need it"
        return f"No VM {vmid} is left. The task's log says whether a disk vm-{vmid}-… stayed on {' or '.join(targets)}"
