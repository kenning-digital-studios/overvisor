# SPDX-License-Identifier: AGPL-3.0-or-later
"""PROV-01: create VMs and templates, convert a VM to a template, deploy from a template.

Routes (fixed, validated, admin only for anything that changes something; see api/README.md):

    GET  /api/v1/nextid                               cluster/nextid (read token)
    GET  /api/v1/templates                            templates from cluster/resources + a summary of each config
    GET  /api/v1/pools                                pools (read token), for the pool pickers
    GET  /api/v1/nodes/{node}/network                 bridges of a node (any_bridge), for NIC pickers and subnets
    GET  /api/v1/nodes/{node}/storage/{storage}/content?content=iso   ISO images, for the ISO picker
    POST /api/v1/vms/plan                             what POST /api/v1/vms would do, without doing it
    POST /api/v1/vms                                  POST nodes/{node}/qemu; as_template: a template-build VM (PROV-02),
                                                      or with convert_now also qemu/{vmid}/template (a job)
    POST /api/v1/vms/{node}/{vmid}/template           POST qemu/{vmid}/template (stopped VM, typed name); PROV-02: a
                                                      template-build VM's tag becomes "template" after the task (a job)
    POST /api/v1/vms/{node}/{vmid}/convert-to-vm/plan PROV-02: whether a template can become a VM again, and the call
    POST /api/v1/vms/{node}/{vmid}/convert-to-vm      PROV-02: PUT qemu/{vmid}/config delete=template (digest, typed name)
    POST /api/v1/templates/{node}/{vmid}/deploy/plan  what deploy would do, without doing it
    POST /api/v1/templates/{node}/{vmid}/deploy       clone → config → resize → HA → start, per VM, as one job
    GET  /api/v1/jobs, GET /api/v1/jobs/{id}          the jobs (app/jobs.py)
    GET/POST /api/v1/me/sshkeys, DELETE …/{id}        the signed-in person's saved SSH public keys (app/state.py)

Writes use ACT-01's path: `write_gate` (intent header, Origin, admin, writes configured, rate limit) as a FastAPI
dependency, so it runs before the body is parsed; strict pydantic bodies (unknown keys, coercions and control
characters are 400; every format check is a fullmatch); the audit attempt line before any Proxmox call; guard rails
from fresh cluster data; one ops-token call per Proxmox request; the result line.

Never sent: `cipassword` (deploy configures SSH keys only; there is no field for a password), `skiplock`, raw
`args`, `hostpci`, `import-from`, `archive`. The planning functions here are pure and mirrored in src/lib/prov.js
(the UI's preview and the e2e mock); src/lib/prov.cases.json holds cases both test suites check.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from collections import defaultdict
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import Depends, FastAPI, Request
from pydantic import Field, field_validator, model_validator

from .auth import Identity
from .jobs import Chain, JobRunner, Step, StepFailed, phase_of
from .lxcpolicy import guest_uid
from .pveha import places_container
from .pve import UPID_RE, PveHttpError, PveUnauthorized, PveUnreachable
from .pve_ops import PersonRefused, PveWriteRefused, PveWriteUncertain
from .redact import redact
from . import hardware
from .hardware import (BRIDGE_RE, ISO_VOLID_RE, EfiDisk, NetValue, NewDisk, TpmState, build_net,  # VM-01: one implementation
                       build_new_disk)
from .inputs import MAX_SSH_KEYS, check_ciuser, check_nameservers, check_searchdomains, check_ssh_keys, fingerprint, parse_ssh_key
from .state import KEY_ID_RE, StateError, StateStore
from .audit import AuditError
from .writes import (NODE_RE, STORAGE_ID_RE, TAG_RE, RateLimit, Strict, WriteContext, WriteHelpers,
                     WriteRefused)

log = logging.getLogger("overvisor.prov")

# ---- formats (apidoc, or pve-common where apidoc only names the format) ----

DNS_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")  # one DNS label: the VM name
POOL_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}\Z")  # pve-poolid
CPUTYPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,39}\Z")  # pve-vm-cpu-conf cputype only (no flags)
# apidoc's machine `type` pattern, x86 only (no `virt`), maxLength 40.
# x86 only for a new VM: stricter than VM-01's MACHINE_TYPE_RE, which also takes ARM's `virt`.
MACHINE_RE = re.compile(r"^(?:pc|pc(?:-i440fx)?-\d+(?:\.\d+)+(?:\+pve\d+)?(?:\.pxe)?|q35|pc-q35-\d+(?:\.\d+)+(?:\+pve\d+)?(?:\.pxe)?)\Z")
CONFIGID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]+\Z")  # pve-configid: HA rule ids
DISK_KEY_RE = re.compile(r"^(?:scsi|virtio|sata|ide)\d{1,2}\Z")
JOB_ID_RE = re.compile(r"^[0-9a-f]{16}\Z")

OSTYPES = ("other", "wxp", "w2k", "w2k3", "w2k8", "wvista", "win7", "win8", "win10", "win11", "l24", "l26", "solaris")
BUS_MAX = {"scsi": 31, "virtio": 16, "sata": 6, "ide": 4}
# Storage types whose volumes are thin (discard frees space) and which can hold linked clones. Not in apidoc: from
# pve-storage's plugins (volume_has_feature). File-based storages hold linked clones only for qcow2 base images.
THIN_TYPES = frozenset({"lvmthin", "zfspool", "rbd", "dir", "nfs", "cifs", "btrfs", "glusterfs", "cephfs"})
LINKED_TYPES = frozenset({"lvmthin", "zfspool", "rbd", "btrfs"})
LINKED_IF_QCOW2 = frozenset({"dir", "nfs", "cifs", "glusterfs", "cephfs"})
GIB = 1024 ** 3
MIB = 1024 ** 2
# PROV-02: a VM made by "New template" to be installed and generalised first, then converted. The tag says so (the
# guest page shows the next steps), and Convert to template puts "template" in its place.
BUILD_TAG = "template-build"
VIRTIO_WIN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]:iso/virtio-win[A-Za-z0-9._+-]{0,240}\.iso\Z", re.I)
CONTAINER_RULE = ("This rule also places a container. Deploy without this rule, then add the VM to it on the HA page, which asks before the "
                  "container restarts")
ADVICE_FULL_CLONE = "To get an editable VM from it, use Deploy from template with a full clone"


def is_windows(ostype: str | None) -> bool:
    return bool(ostype) and ostype.startswith("w")


# ---- request bodies ----

def _storage(v: str) -> str:
    if not STORAGE_ID_RE.fullmatch(v):
        raise ValueError("not a storage ID")
    return v


def _label(v: str) -> str:
    if not DNS_LABEL_RE.fullmatch(v):
        raise ValueError(f"{v!r} is not a DNS label: letters, digits and -, 1–63, not starting or ending with -")
    return v


def _tags(v: list[str] | None) -> list[str] | None:
    if v is None:
        return v
    for t in v:
        if not 1 <= len(t) <= 64 or not TAG_RE.fullmatch(t):
            raise ValueError(f"tag {t!r}: letters, digits, _ + . - only, not starting with + . -")
    if len({t.lower() for t in v}) != len(v):
        raise ValueError("a tag is listed twice")
    return v


def deploy_tags(template_tags: str | None, extra: list[str] | None, template_tag: str | None) -> list[str] | None:
    """The tags a clone of a template gets: the template's, minus the site's template tag (site.json
    tags.template; a clone is not one), plus the ones given in the deploy form, each once (case-insensitive).
    None when that is exactly what the clone inherits, so no configure call is needed for it."""
    own = [t for t in re.split(r"[;, ]+", str(template_tags or "")) if t]
    out: list[str] = []
    for t in [t for t in own if t.lower() != template_tag] + list(extra or []):
        if t.lower() not in {x.lower() for x in out}:
            out.append(t)
    return None if out == own else out


def _pool(v: str | None) -> str | None:
    if v is not None and not POOL_RE.fullmatch(v):
        raise ValueError("not a pool id")
    return v


def _node_or_auto(v: str) -> str:
    if v != "auto" and not NODE_RE.fullmatch(v):
        raise ValueError("a node name or \"auto\"")
    return v


class CreateBody(Strict):
    """POST nodes/{node}/qemu. Ranges: apidoc (cores, sockets ≥ 1; memory ≥ 16 MiB; balloon ≥ 0); the upper bounds
    (128 cores, 4 sockets, 4 TiB) are ours. The node's own memory bounds `memory` again when the node is known."""
    node: str = Field(min_length=1, max_length=63)
    vmid: int | None = Field(default=None, ge=100, le=999_999_999)
    name: str = Field(min_length=1, max_length=63)
    ostype: Literal[OSTYPES]  # type: ignore[valid-type]
    iso: str | None = Field(default=None, max_length=300)
    cores: int = Field(ge=1, le=128)
    sockets: int = Field(ge=1, le=4)
    cpu: str = Field(min_length=1, max_length=40)
    memory: int = Field(ge=16, le=4 * 1024 * 1024)
    balloon: int | None = Field(default=None, ge=0, le=4 * 1024 * 1024)
    disks: list[NewDisk] = Field(max_length=16)  # VM-01's models (app/hardware.py): one validation for new disks
    nets: list[NetValue] = Field(max_length=8)
    bios: Literal["seabios", "ovmf"]
    machine: str = Field(min_length=2, max_length=40)
    scsihw: Literal["lsi", "lsi53c810", "virtio-scsi-pci", "virtio-scsi-single", "megasas", "pvscsi"]
    efidisk: EfiDisk | None = None
    tpm: TpmState | None = None
    agent: bool
    start_after: bool
    as_template: bool
    # PROV-02: with as_template, convert in the same job only when this is set ("Convert immediately (disk already
    # prepared)"); otherwise the VM is created to be installed first, tagged template-build, and not converted.
    convert_now: bool = False
    # PROV-02: a second CD drive (ide0) with the virtio-win driver ISO, for Windows on VirtIO SCSI or VirtIO net.
    virtio_iso: str | None = Field(default=None, max_length=300)
    pool: str | None = Field(default=None, max_length=64)
    tags: list[str] | None = Field(default=None, max_length=32)
    description: str | None = Field(default=None, max_length=8192)

    @field_validator("node")
    @classmethod
    def v_node(cls, v):
        return _node_or_auto(v)

    @field_validator("virtio_iso")
    @classmethod
    def _virtio(cls, v):
        if v is not None and not (ISO_VOLID_RE.fullmatch(v) and VIRTIO_WIN_RE.fullmatch(v)):
            raise ValueError("the drivers CD is a virtio-win ISO, like local:iso/virtio-win-0.1.285.iso")
        return v

    @field_validator("name")
    @classmethod
    def v_name(cls, v):
        return _label(v)

    @field_validator("tags")
    @classmethod
    def v_tags(cls, v):
        return _tags(v)

    @field_validator("pool")
    @classmethod
    def v_pool(cls, v):
        return _pool(v)

    @field_validator("iso")
    @classmethod
    def _iso(cls, v):
        if v is not None and not ISO_VOLID_RE.fullmatch(v):
            raise ValueError("an ISO is a volume like local:iso/ubuntu-26.04-live-server-amd64.iso")
        return v

    @field_validator("cpu")
    @classmethod
    def _cpu(cls, v):
        if not CPUTYPE_RE.fullmatch(v):
            raise ValueError("a CPU model name (host, x86-64-v2-AES, …); flags are not set here")
        return v

    @field_validator("machine")
    @classmethod
    def _machine(cls, v):
        if not MACHINE_RE.fullmatch(v):
            raise ValueError("q35, pc, or a versioned pc-q35-X.Y / pc-i440fx-X.Y machine")
        return v

    @model_validator(mode="after")
    def _together(self):
        if self.balloon is not None and self.balloon > self.memory:
            raise ValueError("balloon (minimum memory) cannot be more than memory")
        if self.efidisk is not None and self.bios != "ovmf":
            raise ValueError("an EFI disk needs bios ovmf")
        if self.efidisk is not None and self.efidisk.pre_enrolled_keys and self.efidisk.efitype != "4m":
            raise ValueError("pre-enrolled keys need efitype 4m (apidoc efidisk0)")
        if self.as_template and self.start_after:
            raise ValueError("a template cannot be started: choose as_template or start_after")
        if self.convert_now and not self.as_template:
            raise ValueError("convert_now is for as_template")
        if self.virtio_iso is not None and self.virtio_iso == self.iso:
            raise ValueError("the drivers CD and the install ISO are the same file")
        counts: dict[str, int] = defaultdict(int)
        for d in self.disks:
            counts[d.bus] += 1
        if self.iso:
            counts["ide"] += 1
        if self.virtio_iso:
            counts["ide"] += 1
        for bus, n in counts.items():
            if n > BUS_MAX[bus]:
                raise ValueError(f"at most {BUS_MAX[bus]} {bus} devices")
        return self


class StaticIp(Strict):
    mode: Literal["static"]
    ip: str = Field(min_length=9, max_length=18)  # IPv4/CIDR
    gw: str = Field(min_length=7, max_length=15)

    @model_validator(mode="after")
    def _v4(self):
        try:
            iface = ipaddress.IPv4Interface(self.ip)
            gw = ipaddress.IPv4Address(self.gw)
        except ValueError:
            raise ValueError("ip is an IPv4 address with /prefix (10.20.0.80/24), gw an IPv4 address") from None
        if "/" not in self.ip or not 8 <= iface.network.prefixlen <= 30:
            raise ValueError("ip needs a /prefix between /8 and /30")
        if gw not in iface.network:
            raise ValueError(f"the gateway {gw} is not in {iface.network}")
        return self


class Dhcp(Strict):
    mode: Literal["dhcp"]


class CloudInit(Strict):
    """Cloud-init for the clones: user, SSH public keys, IP config (DHCP or static), DNS. There is no password field:
    this route never sends `cipassword` (SSH keys only). The hostname is the VM's name (Proxmox's cloud-init uses
    `name`; qemu has no separate hostname key)."""
    user: str | None = Field(default=None, min_length=1, max_length=32)
    sshkeys: list[str] = Field(default_factory=list, max_length=MAX_SSH_KEYS)
    ipconfig0: Annotated[Dhcp | StaticIp, Field(discriminator="mode")] | None = None
    nameserver: str | None = Field(default=None, max_length=200)
    searchdomain: str | None = Field(default=None, max_length=253)

    # The rules shared with VM-01's cloud-init edit (app/inputs.py). nameserver and searchdomain are space-separated
    # here, as the qemu config holds them.
    @field_validator("user")
    @classmethod
    def _user(cls, v):
        return v if v is None else check_ciuser(v)

    @field_validator("sshkeys")
    @classmethod
    def _keys(cls, v):
        return check_ssh_keys(v)

    @field_validator("nameserver")
    @classmethod
    def _ns(cls, v):
        if v is not None:
            check_nameservers(v.split(" "))
        return v

    @field_validator("searchdomain")
    @classmethod
    def _sd(cls, v):
        if v is not None:
            check_searchdomains(v.split(" "))
        return v


class Resize(Strict):
    disk: str = Field(min_length=4, max_length=8)
    grow_gb: int = Field(ge=1, le=4096)

    @field_validator("disk")
    @classmethod
    def _disk(cls, v):
        if not DISK_KEY_RE.fullmatch(v):
            raise ValueError("a disk key like scsi0")
        return v


class Ha(Strict):
    """POST cluster/ha/resources `state` (started, stopped, ignored, disabled; apidoc's `enabled` is an alias of
    started) and optionally an existing HA rule to add the VM to (PUT cluster/ha/rules/{rule} `resources`)."""
    state: Literal["started", "stopped", "ignored", "disabled"] | None = None
    rule: str | None = Field(default=None, min_length=2, max_length=64)

    @field_validator("rule")
    @classmethod
    def _rule(cls, v):
        if v is not None and not CONFIGID_RE.fullmatch(v):
            raise ValueError("not an HA rule id")
        return v


class DeployBody(Strict):
    count: int = Field(ge=1, le=10)
    names: list[str] | None = Field(default=None, max_length=10)
    name_pattern: str | None = Field(default=None, min_length=4, max_length=63)
    first: int = Field(default=1, ge=0, le=99_999)
    target_node: str = Field(min_length=1, max_length=63)
    full: bool
    storage: str | None = Field(default=None, min_length=2, max_length=64)
    pool: str | None = Field(default=None, max_length=64)
    cloudinit: CloudInit | None = None
    resize: Resize | None = None
    cores: int | None = Field(default=None, ge=1, le=128)
    memory: int | None = Field(default=None, ge=16, le=4 * 1024 * 1024)
    start_after: bool
    ha: Ha | None = None
    # UI-02: tags the clones get on top of the template's own (minus "template").
    tags: list[str] | None = Field(default=None, max_length=32)

    @field_validator("tags")
    @classmethod
    def v_tags(cls, v):
        return _tags(v)

    @field_validator("target_node")
    @classmethod
    def v_node(cls, v):
        return _node_or_auto(v)

    @field_validator("pool")
    @classmethod
    def v_pool(cls, v):
        return _pool(v)

    @field_validator("storage")
    @classmethod
    def _st(cls, v):
        return v if v is None else _storage(v)

    @model_validator(mode="after")
    def _names(self):
        if (self.names is None) == (self.name_pattern is None):
            raise ValueError("give either names (one per VM) or name_pattern (with {n})")
        if self.names is not None:
            if len(self.names) != self.count:
                raise ValueError(f"{self.count} VMs need {self.count} names")
            for n in self.names:
                _label(n)
        else:
            if self.name_pattern.count("{n}") != 1:
                raise ValueError("name_pattern needs {n} exactly once, e.g. web-{n}")
        out = expand_names(self.count, self.names, self.name_pattern, self.first)
        if len({n.lower() for n in out}) != len(out):
            raise ValueError("two of the new VMs would have the same name")
        if not self.full and self.storage:
            raise ValueError("a linked clone stays on the template's storage; storage is for full clones")
        if self.ha is not None:
            st = self.ha.state or ("started" if self.start_after else "stopped")
            if self.start_after and st != "started":
                raise ValueError("with HA, starting means the requested state started")
            if not self.start_after and st == "started":
                raise ValueError("HA state started starts the VM: tick start_after, or choose another state")
        return self


class ConvertBody(Strict):
    confirm: str | None = Field(default=None, min_length=1, max_length=128)


class SshKeyBody(Strict):
    label: str = Field(min_length=1, max_length=60)
    sshkey: str = Field(min_length=40, max_length=8192)

    @field_validator("sshkey")
    @classmethod
    def _key(cls, v):
        parse_ssh_key(v)
        return v


# ---- pure planning functions (mirrored in src/lib/prov.js; cases in src/lib/prov.cases.json) ----

def expand_names(count: int, names: list[str] | None, pattern: str | None, first: int = 1) -> list[str]:
    if names is not None:
        return list(names)
    out = [pattern.replace("{n}", str(first + i)) for i in range(count)]
    for n in out:
        _label(n)
    return out


def disk_keys(disks: list[dict], iso: bool, virtio: bool = False) -> list[str]:
    """scsi0, scsi1, virtio0 … in the order given; ide2 is the CD-ROM's when an ISO is attached, ide0 the drivers
    CD's when the virtio-win ISO is (PROV-02)."""
    taken = ({2} if iso else set()) | ({0} if virtio else set())
    nxt: dict[str, int] = defaultdict(int)
    keys = []
    for d in disks:
        bus = d["bus"]
        while bus == "ide" and nxt[bus] in taken:
            nxt[bus] += 1
        keys.append(f"{bus}{nxt[bus]}")
        nxt[bus] += 1
    return keys


def is_build(body: dict) -> bool:
    """PROV-02: "New template" without "Convert immediately": a VM to install first, not converted now."""
    return bool(body.get("as_template")) and not body.get("convert_now")


def build_tags(tags: list[str] | None, template_tag: str | None) -> list[str]:
    """The tags of a template-build VM: the form's, without the template tag (it is not one yet), plus template-build."""
    out = [t for t in (tags or []) if t.lower() not in (template_tag, BUILD_TAG)]
    return out + [BUILD_TAG]


def split_tags(s: Any) -> list[str]:
    return [t for t in re.split(r"[;, ]+", str(s or "")) if t]


SIGN_IN_WITHIN = 3600.0  # seconds that a step waits for the sign-in of the job's person to Proxmox
NOT_THE_ONE = "is not the one this job {} any more"


def identity(kind: str, cfg: Any) -> Any:
    """What tells a guest from another one that got its number. A VM: the ids that Proxmox makes anew for each VM. A container has only the
    `uid` in `meta`, from Proxmox VE 9.3 on; before that the digest of its configuration, which any change of it changes too. None: nobody can say."""
    if not isinstance(cfg, dict):
        return None
    if kind == "lxc":
        return guest_uid(cfg) or cfg.get("digest") or None
    uuid = re.search(r"(?:^|,)uuid=([^,]+)", str(cfg.get("smbios1") or ""))
    genid = cfg.get("vmgenid")
    found = (None if str(genid) == "0" else genid, uuid and uuid[1])  # 0: switched off
    return found if any(found) else None


RETAG_HINT = ("It is a template now, still tagged template-build: on its page, the Template banner's "
              "Tag as template button retries the tag")


def template_tags_after_build(tags: list[str], template_tag: str | None) -> list[str] | None:
    """PROV-02: the tags a template-build VM gets when it is converted to a template: template-build becomes
    the site's template tag (once; it just goes when the site has none). None when it has no template-build tag (nothing to change)."""
    if not any(t.lower() == BUILD_TAG for t in tags):
        return None
    out: list[str] = []
    for t in tags:
        x = template_tag if t.lower() == BUILD_TAG else t
        if x and x.lower() not in {y.lower() for y in out}:
            out.append(x)
    return out


def needs_virtio_drivers(body: dict) -> list[str]:
    """What a Windows installer has no driver for in this create body (PROV-02): VirtIO SCSI, VirtIO block, VirtIO
    net. [] when not Windows or nothing VirtIO."""
    if not is_windows(body.get("ostype")):
        return []
    disks = body.get("disks") or []
    out = []
    if any(d.get("bus") == "scsi" for d in disks) and str(body.get("scsihw", "")).startswith("virtio-scsi"):
        out.append("VirtIO SCSI disk")
    if any(d.get("bus") == "virtio" for d in disks):
        out.append("VirtIO block disk")
    if any((n.get("model") or "virtio") == "virtio" for n in body.get("nets") or []):
        out.append("VirtIO network card")
    return out


def create_params(body: dict, vmid: int, template_tag: str | None) -> dict:
    """The exact parameters POST nodes/{node}/qemu gets for a create body (a dict as the API received it)."""
    p: dict[str, Any] = {"vmid": vmid, "name": body["name"], "ostype": body["ostype"]}
    if body.get("iso"):
        p["ide2"] = f"{body['iso']},media=cdrom"
    if body.get("virtio_iso"):
        p["ide0"] = f"{body['virtio_iso']},media=cdrom"
    p["bios"] = body["bios"]
    p["machine"] = body["machine"]
    p["scsihw"] = body["scsihw"]
    # The disk, NIC, EFI and TPM values are built by VM-01's functions from VM-01's models (app/hardware.py).
    if body.get("efidisk"):
        p["efidisk0"] = str(hardware.to_param("efidisk0", EfiDisk.model_validate(body["efidisk"]), {}))
    if body.get("tpm"):
        p["tpmstate0"] = str(hardware.to_param("tpmstate0", TpmState.model_validate(body["tpm"]), {}))
    keys = disk_keys(body.get("disks") or [], bool(body.get("iso")), bool(body.get("virtio_iso")))
    for k, d in zip(keys, body.get("disks") or []):
        p[k] = build_new_disk(NewDisk.model_validate(d))
    p["cores"] = body["cores"]
    p["sockets"] = body["sockets"]
    p["cpu"] = body["cpu"]
    p["memory"] = str(body["memory"])
    if body.get("balloon") is not None:
        p["balloon"] = body["balloon"]
    for i, n in enumerate(body.get("nets") or []):
        p[f"net{i}"] = build_net("", NetValue.model_validate(n))
    # PROV-02: the boot disk (the first), the install ISO and the first NIC; never the drivers CD.
    order = keys[:1] + (["ide2"] if body.get("iso") else []) + (["net0"] if body.get("nets") else [])
    if order:
        p["boot"] = "order=" + ";".join(order)
    if body.get("agent"):
        p["agent"] = "enabled=1"
    if body.get("pool"):
        p["pool"] = body["pool"]
    tags = build_tags(body.get("tags"), template_tag) if is_build(body) else body.get("tags")
    if tags:
        p["tags"] = ";".join(tags)
    if body.get("description"):
        p["description"] = body["description"]
    if body.get("start_after"):
        p["start"] = 1
    return p


def gib(n: float) -> str:
    return f"{n / GIB:.1f} GiB"


def choose_node(nodes: list[dict], need_storages: list[str], need_bridges: list[str], memory_mib: int,
                fixed: str | None = None, only: dict[str, str] | None = None) -> dict:
    """Pick a node. `nodes`: [{node, online, maxmem, mem, storages: [..], bridges: [..] | None, maintenance}].
    `fixed`: the node the person chose (checked, not picked). `only`: {node: reason} limits the candidates (a template
    on local storage can only be cloned on its own node). Returns {chosen, auto, why, candidates} or raises
    ValueError with the reason no node fits."""
    need_storages = sorted(set(need_storages))
    need_bridges = sorted(set(need_bridges))
    rows = []
    for n in sorted(nodes, key=lambda x: x["node"]):
        missing = []
        if not n.get("online"):
            missing.append("offline")
        if n.get("maintenance"):
            missing.append("in maintenance mode")
        if only is not None and n["node"] not in only:
            missing.append(next(iter(only.values())))
        have = set(n.get("storages") or [])
        missing += [f"no storage {s}" for s in need_storages if s not in have]
        if n.get("bridges") is None and need_bridges:
            missing.append("bridges unknown")
        else:
            br = set(n.get("bridges") or [])
            missing += [f"no bridge {b}" for b in need_bridges if b not in br]
        if n.get("maxmem") and memory_mib * MIB > n["maxmem"]:
            missing.append(f"only {gib(n['maxmem'])} of memory")
        free = max(0, int(n.get("maxmem") or 0) - int(n.get("mem") or 0))
        rows.append({"node": n["node"], "free_mem": free, "ok": not missing, "missing": missing})
    what = " and ".join(x for x in (", ".join(need_storages), ", ".join(need_bridges)) if x) or "what it needs"
    if fixed is not None:
        row = next((r for r in rows if r["node"] == fixed), None)
        if row is None:
            raise ValueError(f"{fixed} is not a node of this cluster")
        if not row["ok"]:
            raise ValueError(f"{fixed} cannot take it: {'; '.join(row['missing'])}")
        return {"chosen": fixed, "auto": False, "why": f"{fixed}, as chosen", "candidates": rows}
    ok = sorted((r for r in rows if r["ok"]), key=lambda r: (-r["free_mem"], r["node"]))
    if not ok:
        raise ValueError("No node has " + what + ": " + "; ".join(f"{r['node']}: {', '.join(r['missing'])}" for r in rows))
    best = ok[0]
    if len(ok) == 1 and only is not None and best["node"] in only:
        why = f"{best['node']} is the only node it can go to: {only[best['node']]} ({gib(best['free_mem'])} free)"
    elif len(ok) == 1:
        why = f"{best['node']} is the only node with {what} ({gib(best['free_mem'])} free)"
    else:
        why = f"{best['node']} has the most free memory ({gib(best['free_mem'])}) of the {len(ok)} nodes with {what}"
    return {"chosen": best["node"], "auto": True, "why": why, "candidates": rows}


def parse_volume(value: str) -> dict | None:
    """'local-lvm:vm-901-disk-0,size=12G' → {storage, volume, opts}; None for 'none' or a path."""
    vol, *opts = str(value).split(",")
    if ":" not in vol:
        return None
    storage, volume = vol.split(":", 1)
    o = {}
    for x in opts:
        k, _, v = x.partition("=")
        o[k] = v if _ else "1"
    return {"storage": storage, "volume": volume, "opts": o}


def size_bytes(s: str | None) -> int | None:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]?)", str(s or ""))
    if not m:
        return None
    return int(float(m[1]) * {"": 1, "K": 1024, "M": MIB, "G": GIB, "T": 1024 * GIB}[m[2]])


def template_volumes(cfg: dict) -> list[dict]:
    """Every volume in a config: disks, EFI/TPM state, cloud-init drive, ISO. [{key, storage, volume, kind, size}]."""
    out = []
    for k in sorted(cfg):
        if not (DISK_KEY_RE.fullmatch(k) or k in ("efidisk0", "tpmstate0")):
            continue
        v = parse_volume(cfg[k])
        if v is None:
            continue
        cdrom = v["opts"].get("media") == "cdrom"
        kind = ("cloudinit" if "cloudinit" in v["volume"] else "iso") if cdrom else ("efi" if k == "efidisk0" else "tpm" if k == "tpmstate0" else "disk")
        if kind == "iso" and not v["volume"]:
            continue
        out.append({"slot": k, "storage": v["storage"], "volume": v["volume"], "kind": kind, "size": size_bytes(v["opts"].get("size"))})
    return out


def linked_clone_blockers(volumes: list[dict], storage_types: dict[str, str]) -> list[str]:
    """Why a linked clone of these volumes is impossible ([] = possible). Cloud-init drives and ISOs are copied as
    they are, so they don't matter here."""
    out = []
    for v in volumes:
        if v["kind"] in ("cloudinit", "iso"):
            continue
        t = storage_types.get(v["storage"], "unknown")
        if t in LINKED_TYPES or (t in LINKED_IF_QCOW2 and v["volume"].endswith(".qcow2")):
            continue
        what = f"{t}, {v['volume'].rsplit('.', 1)[-1] if '.' in v['volume'] else 'raw'}" if t in LINKED_IF_QCOW2 else t
        out.append(f"{v['slot']} is on {v['storage']} ({what}), which cannot hold linked clones")
    return out


VOLUME_KEY_RE = re.compile(r"^(?:(?:scsi|virtio|sata|ide)\d{1,2}|efidisk0|tpmstate0|unused\d{1,3})\Z")


def own_volumes(cfg: dict) -> list[dict]:
    """PROV-02: every volume the VM owns: disks, EFI vars, TPM state and unused disks ([{slot, storage, volume}]).
    CD-ROMs (ISOs, the cloud-init drive) are not disks of the VM and are left out; so are paths and `none`."""
    out = []
    for k in sorted(cfg):
        if not VOLUME_KEY_RE.fullmatch(k):
            continue
        v = parse_volume(cfg[k])
        if v is None or v["opts"].get("media") == "cdrom":
            continue
        out.append({"slot": k, "storage": v["storage"], "volume": v["volume"]})
    return out


def base_volume_blockers(vmid: int, cfg: dict, storage_types: dict[str, str]) -> list[str]:
    """PROV-02: why clearing the template flag of `vmid` would leave a VM on base volumes ([] = it would not).
    Every volume must be the VM's own `vm-<vmid>-…` (pve-storage names a base image `base-<vmid>-…`, and a linked
    clone's volume `base-<src>-disk-N/vm-<vmid>-disk-M`)."""
    out = []
    for v in own_volumes(cfg):
        parts = v["volume"].split("/")
        t = storage_types.get(v["storage"], "unknown")
        where = f"{v['slot']} ({v['storage']}:{v['volume']}, {t})"
        if any(x.startswith("base-") for x in parts):
            out.append(f"{where} is a base image: Proxmox made it read-only when the VM became a template, and linked "
                       "clones may share it")
        elif not parts[-1].startswith(f"vm-{vmid}-"):
            out.append(f"{where} is not a volume of VM {vmid}")
    return out


# PROV-02 review R3: the volume keys of a container config (root disk, mount points, unused volumes).
LXC_VOLUME_KEY_RE = re.compile(r"^(?:rootfs|mp\d{1,3}|unused\d{1,3})\Z")


def linked_clone_refs(vmid: int, configs: dict[int, dict | list[dict]]) -> list[int]:
    """PROV-02: the guests whose config uses a `base-<vmid>-…` volume (linked clones of the template). A guest may
    come with several views of its config (review R2: current and pending); any of them counts. QEMU volume keys and
    container ones (rootfs, mpN, unusedN; review R3) are both looked at."""
    pat = re.compile(rf"(?:^|[:/])base-{vmid}-")
    out = []
    for other, views in sorted(configs.items()):
        if other == vmid:
            continue
        for cfg in views if isinstance(views, list) else [views]:
            if any((VOLUME_KEY_RE.fullmatch(k) or LXC_VOLUME_KEY_RE.fullmatch(k)) and pat.search(str(v).split(",")[0])
                   for k, v in (cfg or {}).items()):
                out.append(other)
                break
    return out


def convert_to_vm_params(cfg: dict, template_tag: str | None) -> dict:
    """PROV-02: the PUT qemu/{vmid}/config parameters that make a template a VM again: delete=template, the
    site's template tag dropped (tags rewritten, or deleted when none is left), and the config's digest."""
    tags = split_tags(cfg.get("tags"))
    keep = [t for t in tags if t.lower() != template_tag]
    delete = ["template"]
    p: dict[str, Any] = {}
    if keep != tags:
        if keep:
            p["tags"] = ";".join(keep)
        else:
            delete.append("tags")
    p["delete"] = ",".join(delete)
    if cfg.get("digest"):
        p["digest"] = cfg["digest"]
    return p


def memory_mib(cfg: dict) -> int:
    m = re.fullmatch(r"(?:current=)?(\d+)", str(cfg.get("memory") or "512").split(",")[0])
    return int(m[1]) if m else 512


def nets_of(cfg: dict) -> list[dict]:
    out = []
    for k in sorted((k for k in cfg if re.fullmatch(r"net\d+", k)), key=lambda k: int(k[3:])):
        parts = str(cfg[k]).split(",")
        o = {}
        for x in parts:
            a, _, b = x.partition("=")
            o[a] = b
        model = next((a for a in o if a in ("virtio", "e1000", "e1000e", "vmxnet3", "rtl8139") or a == "model"), None)
        out.append({"slot": k, "model": o.get("model") or model, "bridge": o.get("bridge"),
                    "tag": int(o["tag"]) if str(o.get("tag", "")).isdigit() else None})
    return out


def os_of(cfg: dict, tags: list[str]) -> str:
    t = {x.lower() for x in tags}
    if is_windows(cfg.get("ostype")) or "windows" in t:
        return "windows"
    if "ubuntu" in t:
        return "ubuntu"
    if "debian" in t:
        return "debian"
    return "other"


def ipconfig(ci: dict | None, index: int) -> str | None:
    """ipconfig0 for the index-th VM: dhcp, or the static address plus index (consecutive addresses)."""
    if not ci or not ci.get("ipconfig0"):
        return None
    ip = ci["ipconfig0"]
    if ip["mode"] == "dhcp":
        return "ip=dhcp"
    iface = ipaddress.IPv4Interface(ip["ip"])
    addr = iface.ip + index
    return f"ip={addr}/{iface.network.prefixlen},gw={ip['gw']}"


def check_addresses(ci: dict | None, count: int, subnet: str | None) -> tuple[list[str], list[str]]:
    """(errors, warnings) for the static addresses of `count` VMs against the bridge's subnet when known."""
    if not ci or not ci.get("ipconfig0") or ci["ipconfig0"]["mode"] != "static":
        return [], []
    ip = ci["ipconfig0"]
    iface = ipaddress.IPv4Interface(ip["ip"])
    net = iface.network
    gw = ipaddress.IPv4Address(ip["gw"])
    errors, warnings = [], []
    for i in range(count):
        a = iface.ip + i
        if a not in net or a in (net.network_address, net.broadcast_address):
            errors.append(f"{a} is not a host address of {net}")
        elif a == gw:
            errors.append(f"{a} is the gateway")
    if subnet:
        known = ipaddress.IPv4Network(subnet, strict=False)
        if net != known:
            errors.append(f"{ip['ip']} is not in the bridge's subnet {known}")
    else:
        warnings.append("The bridge's subnet is not known (VLAN tag, or no address on the bridge): the addresses "
                        "were not checked against it")
    return errors, warnings


# ---- the routes ----

@dataclass
class ProvContext:
    w: WriteContext
    h: WriteHelpers
    store: StateStore
    jobs: JobRunner
    plan_limiter: RateLimit
    nets_ttl: float = 60.0
    iso_ttl: float = 30.0
    shared: Any = None  # LXC-01: what app/lxccreate.py uses too: the plan's reads and checks, and the steps of a job


def register(app: FastAPI, ctx: WriteContext, h: WriteHelpers) -> ProvContext:
    s = ctx.settings
    store = StateStore(s.state_dir, wall=ctx.wall, jobs_file=ctx.jobs_file)

    async def read_status(node: str, upid: str) -> dict:
        return await ctx.client.get(f"/nodes/{node}/tasks/{upid}/status") or {}

    runner = JobRunner(store, ctx.wall, poll_seconds=s.job_poll_seconds, task_timeout=s.job_task_timeout,
                       read_status=read_status)
    pc = ProvContext(ctx, h, store, runner, RateLimit(120, clock=ctx.clock))

    # ---- gates ----

    async def plan_gate(request: Request) -> Identity:
        """Planning changes nothing (reads only, not audited) but takes a body: intent header, Origin, admin, and its
        own budget of 120 a minute (the form asks again as it changes)."""
        who = h.identity(request)
        if request.headers.get("x-overvisor-intent") != "1":
            raise WriteRefused(403, "csrf", "Missing X-Overvisor-Intent header")
        origin = request.headers.get("origin")
        if origin is not None and origin != s.origin:
            raise WriteRefused(403, "csrf", "Cross-origin request refused")
        if not who.is_admin:
            raise WriteRefused(403, "forbidden", who.needs_admin)
        if not pc.plan_limiter.allow(who.oid):
            raise WriteRefused(429, "rate_limited", "Too many plans in a minute; wait a moment")
        return who

    # ---- cluster reads used by planning (read token) ----

    async def cached(key: str, ttl: float, fetch):
        async def red():
            return redact(await fetch())
        return (await ctx.cache.get(key, ttl, red)).value

    async def bridges(node: str) -> list[dict] | None:
        try:
            rows = await cached(f"net:{node}", pc.nets_ttl, lambda: ctx.client.get(f"/nodes/{node}/network", {"type": "any_bridge"}))
        except (PveHttpError, PveUnreachable, PveUnauthorized):
            return None
        out = []
        for r in rows or []:
            if not isinstance(r, dict) or r.get("type") not in ("bridge", "OVSBridge"):
                continue
            iface = str(r.get("iface") or "")
            if not BRIDGE_RE.fullmatch(iface):
                continue
            cidr = r.get("cidr") if isinstance(r.get("cidr"), str) else None
            try:
                subnet = str(ipaddress.IPv4Interface(cidr).network) if cidr else None
            except ValueError:
                subnet = None
            out.append({"iface": iface, "type": r.get("type"), "active": bool(r.get("active")), "cidr": cidr,
                        "subnet": subnet, "vlan_aware": bool(r.get("bridge_vlan_aware")),
                        "vids": str(r.get("bridge_vids") or "") or None, "comments": str(r.get("comments") or "")[:200] or None})
        return sorted(out, key=lambda b: b["iface"])

    async def cluster_view(resources: list[dict]) -> tuple[list[dict], dict[str, dict]]:
        """(nodes for choose_node, storage config by name). Bridges are filled in by the caller when needed."""
        try:
            ha = (await ctx.cache.get("ha_status", 5, lambda: ctx.client.get("/cluster/ha/status/current"))).value or []
        except (PveHttpError, PveUnreachable, PveUnauthorized):
            ha = []
        maint = {str(x.get("node")) for x in ha if isinstance(x, dict) and x.get("type") == "lrm"
                 and "maintenance" in str(x.get("status", ""))}
        storage_cfg = {x.get("storage"): x for x in (await ctx.client.get("/storage") or []) if isinstance(x, dict)}
        nodes = []
        for r in resources:
            if r.get("type") != "node" or not NODE_RE.fullmatch(str(r.get("node", ""))):
                continue
            n = r["node"]
            st = {x["storage"]: x for x in resources if x.get("type") == "storage" and x.get("node") == n
                  and x.get("status") == "available"}
            nodes.append({"node": n, "online": r.get("status") == "online", "maxmem": int(r.get("maxmem") or 0),
                          "mem": int(r.get("mem") or 0), "storage": st, "maintenance": n in maint})
        return nodes, storage_cfg

    def known_node(n: str) -> str:
        try:
            return ctx.check_node(n)
        except Exception:  # main.BadRequest: turned into this route's own 400, audited as such
            raise WriteRefused(400, "bad_request", f"{n} is not a node of this cluster") from None

    def storages_with(node: dict, content: str) -> list[str]:
        return [k for k, v in node["storage"].items() if content in str(v.get("content", "")).split(",")]

    def storage_type(storage_cfg: dict[str, dict], name: str) -> str:
        return str((storage_cfg.get(name) or {}).get("type") or "unknown")

    def is_shared(storage_cfg: dict[str, dict], name: str) -> bool:
        c = storage_cfg.get(name) or {}
        return bool(c.get("shared")) or c.get("type") in ("nfs", "cifs", "glusterfs", "cephfs", "rbd", "pbs", "iscsi", "iscsidirect")

    async def free_vmid(vmid: int | None) -> int:
        if vmid is not None:
            try:
                got = await ctx.client.get("/cluster/nextid", {"vmid": str(vmid)})
            except PveHttpError:
                raise WriteRefused(409, "vmid_taken", f"VM ID {vmid} is already in use") from None
            return int(got)
        got = await ctx.client.get("/cluster/nextid")
        try:
            return int(got)
        except (TypeError, ValueError):
            raise WriteRefused(502, "pve_error", "Proxmox did not return a free VM ID") from None

    def names_in_use(resources: list[dict]) -> set[str]:
        return {str(r.get("name") or "").lower() for r in resources if r.get("type") in ("qemu", "lxc")}

    async def pools() -> list[dict]:
        rows = await cached("pools", 60, lambda: ctx.client.get("/pools"))
        return [{"poolid": r.get("poolid"), "comment": r.get("comment")} for r in rows or []
                if isinstance(r, dict) and isinstance(r.get("poolid"), str) and POOL_RE.fullmatch(r["poolid"])]

    async def check_pool(pool: str | None) -> None:
        if pool and pool not in {p["poolid"] for p in await pools()}:
            raise WriteRefused(400, "bad_request", f"No pool {pool}")

    async def iso_volumes(node: str, storage: str) -> list[dict]:
        rows = await cached(f"iso:{node}:{storage}", pc.iso_ttl,
                            lambda: ctx.client.get(f"/nodes/{node}/storage/{storage}/content", {"content": "iso"}))
        return [{"volid": r["volid"], "size": r.get("size"), "ctime": r.get("ctime")} for r in rows or []
                if isinstance(r, dict) and isinstance(r.get("volid"), str) and ISO_VOLID_RE.fullmatch(r["volid"])]

    async def virtio_isos(node: dict) -> list[str]:
        """PROV-02: the virtio-win*.iso volumes on the ISO storages this node reaches, newest name first."""
        out: set[str] = set()
        for st in storages_with(node, "iso"):
            try:
                out |= {v["volid"] for v in await iso_volumes(node["node"], st) if VIRTIO_WIN_RE.fullmatch(v["volid"])}
            except (PveHttpError, PveUnreachable, PveUnauthorized):
                pass
        return sorted(out, reverse=True)

    async def fill_bridges(nodes: list[dict], needed: bool) -> None:
        for n in nodes:
            n["bridges"] = None
            if needed and n["online"]:
                b = await bridges(n["node"])
                n["bridges"] = [x["iface"] for x in b] if b is not None else None

    def to_choose(nodes: list[dict], content: str = "images") -> list[dict]:
        return [{"node": n["node"], "online": n["online"], "maxmem": n["maxmem"], "mem": n["mem"],
                 "storages": list(n["storage"]), "bridges": n.get("bridges"), "maintenance": n["maintenance"]} for n in nodes]

    # ---- create ----

    async def plan_create(body: CreateBody) -> dict:
        res = await h.fresh_resources()
        if body.name.lower() in names_in_use(res):
            raise WriteRefused(409, "name_taken", f"A guest named {body.name} already exists")
        await check_pool(body.pool)
        nodes, storage_cfg = await cluster_view(res)
        img = [d.storage for d in body.disks] + ([body.efidisk.storage] if body.efidisk else []) + ([body.tpm.storage] if body.tpm else [])
        cds = [x for x in (body.iso, body.virtio_iso) if x]  # PROV-02: the install ISO and the drivers CD
        cd_st = [ISO_VOLID_RE.fullmatch(x)[1] for x in cds]
        need_bridges = [n.bridge for n in body.nets]
        await fill_bridges(nodes, bool(need_bridges))
        # Each storage must carry the content it is used for on the chosen node: only images-storages count for
        # disks, only iso-storages for the ISOs (the install ISO and the drivers CD). A storage used for both must have
        # both (UI-03 review F6: an ISO's storage does not stand in for a disk, EFI disk or TPM storage that has no
        # images content).
        cands = []
        for n in nodes:
            imgs, isos = set(storages_with(n, "images")), set(storages_with(n, "iso"))
            have = [x for x in img if x in imgs]
            have += [x for x in cd_st if x in isos and (x not in img or x in imgs)]
            cands.append({**to_choose([n])[0], "storages": have})
        # An ISO on a node-local storage (`local`): only the nodes whose copy of that storage has it.
        only = None
        online = {n["node"] for n in nodes if n["online"]}
        for vol, st in zip(cds, cd_st):
            if is_shared(storage_cfg, st):
                continue
            has = []
            for n in nodes:
                if n["online"] and st in storages_with(n, "iso"):
                    try:
                        if vol in {v["volid"] for v in await iso_volumes(n["node"], st)}:
                            has.append(n["node"])
                    except (PveHttpError, PveUnreachable, PveUnauthorized):
                        pass
            if not has:
                raise WriteRefused(400, "bad_request", f"{vol} is not on {st} of any online node")
            if set(has) != online:
                why = f"{'the ISO' if vol == body.iso else 'the drivers CD'} is on {st} of {', '.join(has)} only"
                if only is None:
                    only = {x: why for x in has}
                else:
                    both = {x: f"{only[x]}; {why}" for x in has if x in only}
                    if not both:
                        raise WriteRefused(400, "no_node", f"No online node has both ISOs: {'; '.join(only.values())}; {why}")
                    only = both
        try:
            placement = choose_node(cands, img + cd_st, need_bridges, body.memory,
                                    fixed=None if body.node == "auto" else known_node(body.node), only=only)
        except ValueError as e:
            raise WriteRefused(400, "no_node", str(e)) from None
        node = placement["chosen"]
        warnings = []
        chosen = next(n for n in nodes if n["node"] == node)
        free = chosen["maxmem"] - chosen["mem"]
        if body.memory * MIB > free:
            warnings.append(f"{body.memory} MiB is more than {node}'s free memory now ({gib(free)})")
        for vol, st in zip(cds, cd_st):
            if vol not in {v["volid"] for v in await iso_volumes(node, st)}:
                raise WriteRefused(400, "bad_request", f"{vol} is not on {st} on {node}")
        vmid = await free_vmid(body.vmid)
        d = body.model_dump()
        params = create_params(d, vmid, s.site.tags.template)
        for disk in body.disks:
            t = storage_type(storage_cfg, disk.storage)
            if disk.discard and t not in THIN_TYPES:
                warnings.append(f"discard on {disk.storage} ({t}) frees nothing: it is not thin")
            if disk.iothread and disk.bus == "scsi" and body.scsihw != "virtio-scsi-single":
                warnings.append("iothread on SCSI disks needs the controller virtio-scsi-single to have an effect")
        if body.bios == "ovmf" and not body.efidisk:
            warnings.append("OVMF without an EFI disk: UEFI settings are lost at every start")
        if is_windows(body.ostype) and not body.tpm and body.ostype in ("win11",):
            warnings.append("Windows 11 and Server 2025 expect a TPM 2.0")
        missing = needs_virtio_drivers(d)
        if missing and not body.virtio_iso:
            found = await virtio_isos(chosen)
            where = (f"{found[0].split('/', 1)[1]} is on {found[0].split(':', 1)[0]} on {node}" if found
                     else f"no virtio-win*.iso is on an ISO storage of {node}: upload one")
            warnings.append(f"Windows setup has no driver for the {' or the '.join(missing)} without the virtio-win "
                            f"ISO: attach it as the drivers CD ({where})")
        if body.as_template and body.convert_now:
            warnings.append("Convert immediately: a template never runs, so nothing can be installed on its disks "
                            "afterwards. New disks are blank: only for a disk that is already prepared")
            if body.iso:
                warnings.append("The ISO stays attached to the template and to every clone of it")
        if not body.disks:
            warnings.append("No disk: the VM can only boot from the ISO or the network")
        build = is_build(d)
        steps = ["create"] + (["template"] if body.as_template and body.convert_now else [])
        return {"vmid": vmid, "node": node, "placement": placement, "params": params, "warnings": warnings,
                "steps": steps, "template_build": build,
                "call": {"method": "POST", "path": f"/nodes/{node}/qemu", "params": params}}

    @app.post("/api/v1/vms/plan")
    async def create_plan(body: CreateBody, who: Identity = Depends(plan_gate)):
        return {"data": await plan_create(body)}

    @app.post("/api/v1/vms")
    async def create_vm(request: Request, body: CreateBody, who: Identity = Depends(h.write_gate)):
        target = {"node": body.node, "vmid": body.vmid, "name": body.name}

        async def run(rec):
            plan = await plan_create(body)
            node, vmid, params = plan["node"], plan["vmid"], plan["params"]
            out = {"node": node, "vmid": vmid, "placement": plan["placement"], "warnings": plan["warnings"]}
            if not (body.as_template and body.convert_now):
                # A VM, or (PROV-02) a template-build VM: one create task; converting comes after the install.
                upid = await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu", params)
                status, ans = h.task_answer(upid, node)
                return status, {**ans, **out, "template_build": plan["template_build"]}
            chain = Chain(vmid=vmid, name=body.name, node=node, steps=[
                Step("create", f"Create VM {vmid}"), Step("template", "Convert to template")])
            job = runner.new(kind="create-template", title=f"Create template {body.name}", user=who.user, shown=who.shown, role_from=who.role_from, oid=who.oid, groups=who.groups,
                             chains=[chain])

            async def work(j):
                c = j.chains[0]
                c.status = "running"
                try:
                    await step_call(j, c, c.steps[0], "POST", f"/nodes/{node}/qemu", params, "/api/v1/vms")
                    done(c.steps[0])
                    await keep_now(c, node, vmid)
                    await step_call(j, c, c.steps[1], "POST", f"/nodes/{node}/qemu/{vmid}/template", {}, "/api/v1/vms")
                    done(c.steps[1])
                    c.status = "warnings" if any(x.status == "warnings" for x in c.steps) else "ok"
                except StepFailed:
                    c.status = "failed"
                    skip_rest(c)
            # The request's audit line records the job; each Proxmox call of the job has its own lines.
            rec.base["target"] = {**rec.base["target"], "job": job.id}
            runner.start(job, work)
            return 202, {"job": job.id, **out}
        return await h.audited(request, who, target, body.model_dump(exclude_none=True), run, vmid=body.vmid)

    # ---- convert to template ----

    @app.post("/api/v1/vms/{node}/{vmid}/template")
    async def convert(request: Request, node: str, vmid: str, body: ConvertBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)

        async def run(rec):
            g = await h.guest(node, id_)
            if g.get("template"):
                raise WriteRefused(409, "already_template", f"VM {id_} is already a template")
            if g.get("status") != "stopped":
                raise WriteRefused(409, "running", f"VM {id_} is {g.get('status')}: shut it down first (converting needs it stopped)")
            cfg = await h.confirm_name(node, id_, body.confirm)
            status, ans = h.task_answer(await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/template", {}), node)
            # PROV-02 review R4: a template-build VM's tag becomes "template" only once the template task has ended
            # well: a job waits for the task, then (its own audited step) PUTs the tags with the digest of a config
            # read at that moment. A refused call (above) or a failed task leaves the VM as it was: an ordinary VM
            # tagged template-build, with its build banner and steps.
            if template_tags_after_build(split_tags(cfg.get("tags")), s.site.tags.template) is None:
                return status, ans
            chain = Chain(vmid=id_, name=str(cfg.get("name") or f"VM {id_}"), node=node, steps=[
                Step("template", "Convert to template"), Step("tags", "Tag template-build → template")])
            keep(chain, node, id_, "qemu", cfg, "started with")
            job = runner.new(kind="convert-template", title=f"Template build {chain.name}: convert, then retag", user=who.user, shown=who.shown,
                             role_from=who.role_from, oid=who.oid, groups=who.groups, chains=[chain])
            upid = ans["upid"]
            ctx.upid_users[upid] = who.shown

            async def work(j):
                c = j.chains[0]
                c.status = "running"
                t, tg = c.steps
                t.status, t.started, t.upid, t.node = "running", ctx.wall(), upid, upid.split(":")[1]
                runner.save()
                try:
                    try:
                        exit_ = await runner.wait(t.node, upid)
                    except StepFailed as e:
                        fail(t, str(e) or "The template task did not end")
                        raise
                    if phase_of(exit_) == "failed":
                        fail(t, exit_)
                        raise StepFailed()
                    if phase_of(exit_) == "warnings":
                        t.status, t.detail = "warnings", exit_
                    done(t)
                    h.invalidate_guest(id_)
                    tg.status, tg.started = "running", ctx.wall()
                    runner.save()
                    await signed_in(j, c, tg)
                    try:
                        now = await h.config(node, id_)
                    except (PveHttpError, PveUnreachable, PveUnauthorized):
                        fail(tg, "Its config could not be read")
                        raise StepFailed() from None
                    tags = template_tags_after_build(split_tags(now.get("tags")), s.site.tags.template)
                    if tags is None:
                        tg.status, tg.detail = "skipped", "It has no template-build tag any more"
                    else:
                        p: dict[str, Any] = {"tags": ";".join(tags)}
                        if now.get("digest"):
                            p["digest"] = now["digest"]
                        await step_call(j, c, tg, "PUT", f"/nodes/{node}/qemu/{id_}/config", p,
                                        "/api/v1/vms/{node}/{vmid}/template")
                    done(tg)
                    c.status = "warnings" if any(x.status == "warnings" for x in c.steps) else "ok"
                except StepFailed:
                    c.status = "failed"
                    if tg.status == "failed" and NOT_THE_ONE.format("started with") not in (tg.detail or ""):
                        # Re-review RR3: it is a template now, still tagged template-build: say how to retry.
                        tg.detail = f"{(tg.detail or 'The tag was not changed').rstrip('.')}. {RETAG_HINT}"
                    skip_rest(c, "Not run: the template task failed, so the VM keeps its tag template-build")
                runner.save()
            rec.base["target"] = {**rec.base["target"], "job": job.id}
            runner.start(job, work)
            return status, {**ans, "job": job.id}
        return await h.audited(request, who, {"node": node, "vmid": id_}, body.model_dump(exclude_none=True), run, vmid=id_)

    async def config_put(rec, node: str, vmid: int, params: dict) -> None:
        try:
            await ctx.ops.call(rec, "PUT", f"/nodes/{node}/qemu/{vmid}/config", params)
        except PveWriteRefused as e:
            if "detected modified configuration" in e.message or "digest" in e.message.lower():
                raise WriteRefused(409, "conflict", f"VM {vmid}'s configuration changed meanwhile (someone else, or "
                                   "another tab): nothing was changed. Look again and retry") from None
            raise

    # ---- convert a template back to a VM (PROV-02) ----

    async def clone_scan(vmid: int) -> tuple[list[str], int]:
        """PROV-02: the blockers from the guests that may use `vmid`'s base volumes (linked clones), and how many
        guests were read. Every other guest of the cluster, QEMU and container (review R3), is read now, each twice:
        its current config (`current=1`) and the one with pending changes applied (review R2: a running linked clone
        with a pending delete of its base-backed disk still runs on it). One that cannot be read is a blocker too: a
        linked clone cannot be ruled out without it."""
        res = await h.fresh_resources()
        others = [r for r in res if r.get("type") in ("qemu", "lxc") and isinstance(r.get("vmid"), int)
                  and r["vmid"] != vmid and NODE_RE.fullmatch(str(r.get("node", "")))]
        sem = asyncio.Semaphore(8)

        async def read(r):
            path = f"/nodes/{r['node']}/{r['type']}/{r['vmid']}/config"
            async with sem:
                try:
                    cur = await ctx.client.get(path, {"current": "1"})
                    pend = await ctx.client.get(path)
                except (PveHttpError, PveUnreachable, PveUnauthorized):
                    return r, None
            return r, [cur or {}, pend or {}] if isinstance(cur or {}, dict) and isinstance(pend or {}, dict) else None
        got = await asyncio.gather(*(read(r) for r in others))
        configs = {r["vmid"]: c for r, c in got if c is not None}
        unreadable = sorted(r["vmid"] for r, c in got if c is None)
        blockers = []
        kind = {r["vmid"]: ("CT" if r["type"] == "lxc" else "VM") for r in others}
        clones = linked_clone_refs(vmid, configs)
        if clones:
            names = {r["vmid"]: r.get("name") for r in others}
            blockers.append("Linked clones use its base images: " + ", ".join(
                f"{kind[c]} {c}" + (f" ({names[c]})" if names.get(c) else "") for c in clones))
        if unreadable:
            blockers.append("The configs of " + ", ".join(f"{kind[x]} {x}" for x in unreadable[:10])
                            + (f" and {len(unreadable) - 10} more" if len(unreadable) > 10 else "")
                            + " could not be read, so linked clones of it cannot be ruled out")
        return blockers, len(configs)

    async def plan_to_vm(node: str, vmid: int) -> dict:
        """Whether template `vmid` can be a VM again, and the exact call. Refusals (409): not a template, not stopped.
        `blockers` (the write refuses with them): a lock, a base volume on any drive, or a guest using one (linked
        clone)."""
        g = await h.guest(node, vmid)
        cfg = await h.config(node, vmid)
        if not g.get("template") and not cfg.get("template"):
            raise WriteRefused(409, "not_template", f"VM {vmid} is not a template")
        if g.get("status") != "stopped":
            raise WriteRefused(409, "running", f"VM {vmid} is {g.get('status')}: a template should never run; stop it first")
        blockers = []
        # Review R1: a lock (a backup, a clone being made from it, a migration …) is something running on it now;
        # Proxmox would refuse the PUT itself, so say so here rather than with a raw error.
        if cfg.get("lock"):
            blockers.append(f"It is locked ({str(cfg['lock'])[:40]}): a backup, clone, migration or snapshot task is "
                            "using it now. Wait until that task ends and try again")
        storage_cfg = {x.get("storage"): x for x in (await ctx.client.get("/storage") or []) if isinstance(x, dict)}
        types = {k: storage_type(storage_cfg, k) for k in storage_cfg}
        blockers += base_volume_blockers(vmid, cfg, types)
        scan, checked = await clone_scan(vmid)
        blockers += scan
        params = convert_to_vm_params(cfg, s.site.tags.template)
        return {"vmid": vmid, "node": node, "name": cfg.get("name") or g.get("name") or f"VM {vmid}",
                "possible": not blockers, "blockers": blockers, "advice": None if not blockers else ADVICE_FULL_CLONE,
                "volumes": own_volumes(cfg), "checked": checked,
                "call": {"method": "PUT", "path": f"/nodes/{node}/qemu/{vmid}/config", "params": params}}

    @app.post("/api/v1/vms/{node}/{vmid}/convert-to-vm/plan")
    async def to_vm_plan(node: str, vmid: str, who: Identity = Depends(plan_gate)):
        node, id_ = h.path_vm(node, vmid)
        return {"data": await plan_to_vm(node, id_)}

    @app.post("/api/v1/vms/{node}/{vmid}/convert-to-vm")
    async def to_vm(request: Request, node: str, vmid: str, body: ConvertBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)

        async def run(rec):
            plan = await plan_to_vm(node, id_)
            if body.confirm != plan["name"]:
                raise WriteRefused(409, "confirm_mismatch", f"Type the template's current name ({plan['name']}) to confirm")
            if plan["blockers"]:
                raise WriteRefused(409, "not_convertible", f"{plan['name']} cannot be converted back to a VM: "
                                   + "; ".join(plan["blockers"]) + f". {ADVICE_FULL_CLONE}.",
                                   reasons=plan["blockers"], advice=ADVICE_FULL_CLONE)
            call = plan["call"]
            # Review L1: a linked clone made between the plan's scan and now does not change the template's digest
            # (cloning does not write its config), so scan again right before the PUT to keep that window short.
            again, _ = await clone_scan(id_)
            if again:
                raise WriteRefused(409, "not_convertible", f"{plan['name']} cannot be converted back to a VM: "
                                   + "; ".join(again) + f". {ADVICE_FULL_CLONE}.", reasons=again, advice=ADVICE_FULL_CLONE)
            await config_put(rec, node, id_, call["params"])
            return 200, {"ok": True, "node": node, "vmid": id_, "call": call}
        return await h.audited(request, who, {"node": node, "vmid": id_}, body.model_dump(exclude_none=True), run, vmid=id_)

    # ---- templates ----

    def summary(r: dict, cfg: dict) -> dict:
        tags = [t for t in re.split(r"[;, ]+", str(r.get("tags") or "")) if t]
        vols = template_volumes(cfg)
        disks = [v for v in vols if v["kind"] == "disk"]
        ci = next((v for v in vols if v["kind"] == "cloudinit"), None)
        meta = dict(x.split("=", 1) for x in str(cfg.get("meta") or "").split(",") if "=" in x)
        created = int(meta["ctime"]) if str(meta.get("ctime", "")).isdigit() else None
        return {
            "vmid": r["vmid"], "node": r["node"], "name": r.get("name") or cfg.get("name") or f"VM {r['vmid']}",
            "tags": tags, "ostype": cfg.get("ostype"), "os": os_of(cfg, tags), "bios": cfg.get("bios") or "seabios",
            "machine": cfg.get("machine"), "cores": int(cfg.get("cores") or 1), "sockets": int(cfg.get("sockets") or 1),
            "memory": memory_mib(cfg), "description": str(cfg.get("description") or "")[:500] or None,
            "disks": [{k: v[k] for k in ("slot", "storage", "volume", "size")} for v in disks],
            "disk_size": sum(v["size"] or 0 for v in disks),
            "volumes": [{k: v[k] for k in ("slot", "storage", "volume", "kind", "size")} for v in vols],
            "nets": nets_of(cfg),
            "cloudinit": ci is not None, "cloudinit_drive": ci["slot"] if ci else None,
            # Named so the redaction rule (app/redact.py) keeps them: they say whether, never what.
            "ciuser": cfg.get("ciuser"), "ci_pass_set": "cipassword" in cfg, "ci_ssh_set": bool(cfg.get("sshkeys")),
            "ipconfig0": cfg.get("ipconfig0"), "agent": str(cfg.get("agent") or "0").split(",")[0] in ("1", "enabled=1"),
            "created": created, "digest": cfg.get("digest"),
        }

    async def template_of(node: str, vmid: int) -> tuple[dict, dict, list[dict]]:
        """(resource, raw config, fresh resources) of a template on that node, or 404/409/400."""
        res = await h.fresh_resources()
        r = next((x for x in res if x.get("vmid") == vmid and x.get("type") in ("qemu", "lxc")), None)
        if r is None:
            raise WriteRefused(404, "not_found", f"No VM {vmid} in the cluster")
        if r.get("type") != "qemu":
            raise WriteRefused(400, "bad_request", "Containers (LXC) are out of scope")
        if r.get("node") != node:
            raise WriteRefused(409, "moved", f"VM {vmid} moved to {r.get('node')}", node=str(r.get("node")))
        if not r.get("template"):
            raise WriteRefused(400, "not_template", f"VM {vmid} is not a template")
        cfg = await h.config(node, vmid)  # raw: cipassword_set is computed from it, nothing secret is returned
        return r, cfg, res

    @app.get("/api/v1/templates")
    async def templates():
        res = (await ctx.cache.get("resources", 5, lambda: _red(ctx.client.get("/cluster/resources")))).value or []
        out = []
        for r in res:
            if r.get("type") != "qemu" or not r.get("template") or not NODE_RE.fullmatch(str(r.get("node", ""))):
                continue
            try:
                cfg = await cached(f"tplcfg:{r['node']}:{r['vmid']}", 15, lambda r=r: _raw_summary(r))
            except PveHttpError:
                cfg = None
            out.append(cfg or {"vmid": r["vmid"], "node": r["node"], "name": r.get("name"), "unreadable": True})
        return {"data": sorted(out, key=lambda t: t["vmid"]), "fetched_at": ctx.wall(), "stale": False}

    async def _red(aw):
        return redact(await aw)

    async def _raw_summary(r: dict) -> dict:
        return summary(r, await ctx.client.get(f"/nodes/{r['node']}/qemu/{r['vmid']}/config") or {})

    # ---- reads for the forms ----

    @app.get("/api/v1/nextid")
    async def nextid():
        return {"data": await free_vmid(None), "fetched_at": ctx.wall(), "stale": False}

    @app.get("/api/v1/pools")
    async def pools_route():
        return {"data": await pools(), "fetched_at": ctx.wall(), "stale": False}

    # ---- deploy ----

    async def plan_deploy(node: str, vmid: int, body: DeployBody) -> dict:
        r, cfg, res = await template_of(node, vmid)
        names = expand_names(body.count, body.names, body.name_pattern, body.first)
        taken = names_in_use(res)
        clash = [n for n in names if n.lower() in taken]
        if clash:
            raise WriteRefused(409, "name_taken", f"Already in use: {', '.join(clash)}")
        await check_pool(body.pool)
        vols = template_volumes(cfg)
        ci_drive = next((v for v in vols if v["kind"] == "cloudinit"), None)
        if body.cloudinit is not None and ci_drive is None:
            raise WriteRefused(400, "no_cloudinit", f"{r.get('name')} has no cloud-init drive: cloud-init settings cannot be applied")
        nodes, storage_cfg = await cluster_view(res)
        types = {k: storage_type(storage_cfg, k) for k in storage_cfg}
        local = sorted({v["storage"] for v in vols if not is_shared(storage_cfg, v["storage"])})
        linked_why = linked_clone_blockers(vols, types)
        if not body.full and linked_why:
            raise WriteRefused(400, "linked_impossible", "A linked clone is not possible: " + "; ".join(linked_why)
                               + ". Use a full clone.", reasons=linked_why)
        if body.full and body.storage:
            need_st = [body.storage] + [v["storage"] for v in vols if v["kind"] in ("cloudinit", "iso")]
        else:
            need_st = [v["storage"] for v in vols]
        tnets = nets_of(cfg)
        need_br = [n["bridge"] for n in tnets if n.get("bridge")]
        await fill_bridges(nodes, bool(need_br))
        only = {node: f"the template's disks are on {', '.join(local)}, local to {node}"} if local else None
        mem = body.memory or memory_mib(cfg)
        fixed = None if body.target_node == "auto" else known_node(body.target_node)
        if body.resize:
            d = next((v for v in vols if v["slot"] == body.resize.disk and v["kind"] == "disk"), None)
            if d is None:
                raise WriteRefused(400, "bad_request", f"{r.get('name')} has no disk {body.resize.disk}")
        warnings: list[str] = []
        if cfg.get("cipassword") is not None:
            warnings.append("The template has a cloud-init password set: every clone inherits it (this form sets SSH keys only)")
        if body.full and body.storage:
            st = storage_cfg.get(body.storage)
            if st is None or "images" not in str(st.get("content", "")).split(","):
                raise WriteRefused(400, "bad_request", f"{body.storage} does not hold VM disks")
        ip_errors, ip_warn = [], []
        cands = to_choose(nodes)
        vms, calls = [], []
        planned_ids: list[int] = []
        start_id = await free_vmid(None)
        used = {int(x["vmid"]) for x in res if isinstance(x.get("vmid"), int)}
        for i, name in enumerate(names):
            try:
                pl = choose_node(cands, need_st, need_br, mem, fixed=fixed, only=only)
            except ValueError as e:
                raise WriteRefused(400, "no_node", str(e)) from None
            tgt = pl["chosen"]
            for c in cands:
                if c["node"] == tgt:
                    c["mem"] = int(c.get("mem") or 0) + mem * MIB
            nid = start_id
            while nid in used or nid in planned_ids:
                nid += 1
            planned_ids.append(nid)
            ipc = ipconfig(body.cloudinit.model_dump() if body.cloudinit else None, i)
            vm = {"index": i, "vmid": nid, "name": name, "node": tgt, "placement": pl, "ipconfig0": ipc,
                  "tags": deploy_tags(cfg.get("tags"), body.tags, s.site.tags.template)}
            vms.append(vm)
            calls.append(deploy_calls(node, vmid, body, vm))
        if body.cloudinit and body.cloudinit.ipconfig0 and body.cloudinit.ipconfig0.mode == "static":
            subnet = None
            br = tnets[0] if tnets else None
            if br and br.get("bridge") and br.get("tag") is None:
                b = await bridges(vms[0]["node"])
                subnet = next((x["subnet"] for x in b or [] if x["iface"] == br["bridge"]), None)
            ip_errors, ip_warn = check_addresses(body.cloudinit.model_dump(), body.count, subnet)
            if ip_errors:
                raise WriteRefused(400, "bad_address", "; ".join(ip_errors), errors=ip_errors)
            warnings += ip_warn
        if body.ha and body.ha.rule:
            rules = await ctx.client.get("/cluster/ha/rules") or []
            if not any(isinstance(x, dict) and x.get("rule") == body.ha.rule for x in rules):
                raise WriteRefused(400, "bad_request", f"No HA rule {body.ha.rule}")
            if places_container(rules, body.ha.rule):
                raise WriteRefused(409, "container_rule", CONTAINER_RULE)
        if body.full:
            need: dict[tuple[str, str], int] = defaultdict(int)
            for vm in vms:
                for v in vols:
                    if v["kind"] == "disk":
                        need[(vm["node"], body.storage or v["storage"])] += (v["size"] or 0)
                if body.resize:
                    need[(vm["node"], body.storage or next(v["storage"] for v in vols if v["slot"] == body.resize.disk))] += body.resize.grow_gb * GIB
            for (n_, st_), want in need.items():
                row = next((x for x in res if x.get("type") == "storage" and x.get("node") == n_ and x.get("storage") == st_), None)
                if row and row.get("maxdisk"):
                    free_ = int(row["maxdisk"]) - int(row.get("disk") or 0)
                    if want > free_:
                        warnings.append(f"{st_} on {n_} has {gib(free_)} free; the full clones there need up to {gib(want)}")
        return {
            "template": {"vmid": vmid, "node": node, "name": r.get("name")},
            "full": body.full, "storage": body.storage, "linked_possible": not linked_why, "linked_blockers": linked_why,
            "template_local": local, "vms": vms, "calls": calls, "warnings": sorted(set(warnings), key=warnings.index),
            "steps": [x for x in ("clone", "configure" if (body.cloudinit or body.cores or body.memory or vms[0]["tags"] is not None) else None,
                                  "resize" if body.resize else None, "ha" if body.ha else None,
                                  "start" if body.start_after else None) if x],
        }

    def deploy_calls(tnode: str, tvmid: int, body: DeployBody, vm: dict) -> list[dict]:
        node, nid = vm["node"], vm["vmid"]
        clone = {"newid": nid, "name": vm["name"], "full": body.full}
        if node != tnode:
            clone["target"] = node
        if body.full and body.storage:
            clone["storage"] = body.storage
        if body.pool:
            clone["pool"] = body.pool
        out = [{"step": "clone", "method": "POST", "path": f"/nodes/{tnode}/qemu/{tvmid}/clone", "params": clone}]
        conf: dict[str, Any] = {}
        ci = body.cloudinit
        if ci:
            if ci.user:
                conf["ciuser"] = ci.user
            if ci.sshkeys:
                conf["sshkeys"] = quote("\n".join(k.strip(" ") for k in ci.sshkeys), safe="")
            if vm["ipconfig0"]:
                conf["ipconfig0"] = vm["ipconfig0"]
            if ci.nameserver:
                conf["nameserver"] = ci.nameserver
            if ci.searchdomain:
                conf["searchdomain"] = ci.searchdomain
        if body.cores:
            conf["cores"] = body.cores
        if body.memory:
            conf["memory"] = str(body.memory)
        if vm.get("tags") is not None:
            # The clone has the template's tags; "template" is dropped, the form's are added (deploy_tags).
            if vm["tags"]:
                conf["tags"] = ";".join(vm["tags"])
            else:
                conf["delete"] = "tags"
        if conf:
            out.append({"step": "configure", "method": "POST", "path": f"/nodes/{node}/qemu/{nid}/config", "params": conf})
        if body.resize:
            out.append({"step": "resize", "method": "PUT", "path": f"/nodes/{node}/qemu/{nid}/resize",
                        "params": {"disk": body.resize.disk, "size": f"+{body.resize.grow_gb}G"}})
        if body.ha:
            st = body.ha.state or ("started" if body.start_after else "stopped")
            out.append({"step": "ha", "method": "POST", "path": "/cluster/ha/resources", "params": {"sid": f"vm:{nid}", "state": st}})
            if body.ha.rule:
                out.append({"step": "ha", "method": "PUT", "path": f"/cluster/ha/rules/{body.ha.rule}",
                            "params": {"resources": f"+vm:{nid}"}})  # the real call carries the rule's full list
        if body.start_after and not body.ha:
            out.append({"step": "start", "method": "POST", "path": f"/nodes/{node}/qemu/{nid}/status/start", "params": {}})
        return out

    @app.post("/api/v1/templates/{node}/{vmid}/deploy/plan")
    async def deploy_plan(node: str, vmid: str, body: DeployBody, who: Identity = Depends(plan_gate)):
        node, id_ = h.path_vm(node, vmid)
        return {"data": await plan_deploy(node, id_, body)}

    @app.post("/api/v1/templates/{node}/{vmid}/deploy")
    async def deploy(request: Request, node: str, vmid: str, body: DeployBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)

        async def run(rec):
            plan = await plan_deploy(node, id_, body)
            labels = {"clone": "Clone", "configure": "Configure (cloud-init, size, tags)", "resize": "Grow disk",
                      "ha": "Add to HA", "start": "Start"}
            chains = []
            for vm in plan["vms"]:
                keys = []
                for c in plan["calls"][vm["index"]]:
                    if c["step"] not in keys:
                        keys.append(c["step"])
                if body.ha and body.start_after:
                    keys.append("start")
                chains.append(Chain(vmid=vm["vmid"], name=vm["name"], node=vm["node"],
                                    steps=[Step(k, labels[k] if not (k == "start" and body.ha) else "Start (through HA)") for k in keys]))
            tname = plan["template"]["name"]
            job = runner.new(kind="deploy", title=f"Deploy {body.count} from {tname}" if body.count > 1 else f"Deploy {plan['vms'][0]['name']} from {tname}",
                             user=who.user, shown=who.shown, role_from=who.role_from, oid=who.oid, groups=who.groups, chains=chains, source=plan["template"])
            rec.base["target"] = {**rec.base["target"], "job": job.id}
            runner.start(job, lambda j: run_deploy(j, node, id_, body, plan))
            return 202, {"job": job.id, "node": plan["vms"][0]["node"], "vms": [{k: v[k] for k in ("vmid", "name", "node")} for v in plan["vms"]],
                         "warnings": plan["warnings"]}
        return await h.audited(request, who, {"node": node, "vmid": id_}, body.model_dump(exclude_none=True), run)

    # ---- running a job ----

    def skip_rest(chain: Chain, why: str | None = None) -> None:
        for st in chain.steps:
            if st.status in ("pending", "waiting"):
                st.status = "skipped"
                st.detail = why or "Not run: an earlier step failed"

    async def step_call(job, chain: Chain, step: Step, method: str, path: str, params: dict, route: str,
                        *, wait: bool = True) -> Any:
        """One Proxmox call of a step: its own audit lines, the ops token, then (for a task) waiting for it to end."""
        node = path.split("/")[2] if path.startswith("/nodes/") else chain.node
        return await step_run(job, chain, step, method, node, params, route, lambda rec: ctx.ops.call(rec, method, path, params), wait=wait)

    def keep(chain: Chain, node: str, vmid: int, kind: str, cfg: Any, how: str = "made") -> None:
        """Remembers the guest that the next steps change, from its configuration as it is now: while a step waits, its number can go to another one."""
        chain.guest = (node, vmid, kind, identity(kind, cfg), how)

    async def config_now(node: str, vmid: int, kind: str) -> Any:
        try:
            return await ctx.client.get(f"/nodes/{node}/{kind}/{vmid}/config")  # not from the cache
        except (PveHttpError, PveUnreachable, PveUnauthorized):
            return None

    async def keep_now(chain: Chain, node: str, vmid: int, how: str = "made") -> None:
        if ctx.signins is not None:  # else no step waits
            keep(chain, node, vmid, "qemu", await config_now(node, vmid, "qemu"), how)

    async def still_the_one(chain: Chain, step: Step) -> None:
        """After a wait. No guest yet: Proxmox itself refuses a number that is taken."""
        if chain.guest is None:
            return
        node, vmid, kind, was, how = chain.guest
        if was is None or identity(kind, await config_now(node, vmid, kind)) != was:
            fail(step, f"{'Container' if kind == 'lxc' else 'VM'} {vmid} {NOT_THE_ONE.format(how)}: nothing was changed")
            raise StepFailed()

    async def signed_in(job, chain: Chain, step: Step) -> None:
        """Where changes are made with each person's own account: the step waits here until the job's person has a good sign-in to Proxmox."""
        if ctx.signins is None:
            return
        waited = 0.0
        while True:
            try:
                await ctx.signins.usable(job.oid, ctx.cluster_id, frozenset(job.groups))
                break
            except PersonRefused as e:
                if e.status != 401:
                    fail(step, e.detail)
                    raise StepFailed() from None
            if step.status != "waiting":
                step.status, step.started, step.detail = "waiting", step.started or ctx.wall(), f"Waits until {job.shown or job.user} signs in to Proxmox"
                runner.save()
            if waited >= SIGN_IN_WITHIN:
                fail(step, f"{job.shown or job.user} did not sign in to Proxmox within an hour, so this step was not sent")
                raise StepFailed()
            await runner.sleep(runner.poll_seconds)
            waited += runner.poll_seconds
            if step.status != "waiting":  # a person stopped it
                raise StepFailed()
        if step.status == "waiting":
            step.status, step.detail = "running", None
            runner.save()
            await still_the_one(chain, step)

    async def step_run(job, chain: Chain, step: Step, method: str, node: str, params: dict, route: str, send, *, wait: bool = True) -> Any:
        """The same for a step with checks of its own (LXC-01): `send` makes them and the call, inside the audit record."""
        if step.status == "pending":
            step.status, step.started = "running", ctx.wall()
            runner.save()
        await signed_in(job, chain, step)
        try:
            rec = ctx.auditor.begin(user=job.user, oid=job.oid, role_from=job.role_from, route=f"{route}#{step.key}", method=method,
                                    target={"node": node, "vmid": chain.vmid, "job": job.id}, params=params, pve_user=ctx.pve_user(job.oid))
            rec.groups = frozenset(job.groups)
        except AuditError:
            fail(step, "The audit log could not be written, so nothing was sent to Proxmox")
            raise StepFailed() from None
        try:
            data = await send(rec)
        except WriteRefused as e:
            rec.finish(e.status, error=f"{e.error}: {e.detail}")
            fail(step, e.detail)
            raise StepFailed() from None
        except PveWriteRefused as e:
            rec.finish(502, error=f"Proxmox {e.status}: {e.message}")
            fail(step, f"Proxmox refused: {e.message}")
            raise StepFailed() from None
        except PveWriteUncertain:
            rec.finish(504, error="sent, no answer")
            fail(step, "Sent, but Proxmox did not answer: not sent again. Check the task list")
            raise StepFailed() from None
        except PersonRefused as e:
            rec.finish(409 if e.status == 401 else 403, error=e.detail)
            if e.status == 401:  # it ended in the meantime, so nothing was done: wait, and ask again with a line of its own
                return await step_run(job, chain, step, method, node, params, route, send, wait=wait)
            fail(step, e.detail)
            raise StepFailed() from None
        except PveUnauthorized as e:
            rec.finish(502, error=f"Proxmox {e.status}: token refused")
            fail(step, "Proxmox refused the write token")
            raise StepFailed() from None
        except (PveUnreachable, PveHttpError) as e:
            rec.finish(503, error=type(e).__name__)
            fail(step, "The cluster could not be reached")
            raise StepFailed() from None
        upid = data if isinstance(data, str) and UPID_RE.fullmatch(data) else None
        rec.finish(202 if upid else 200, upid=upid)
        if upid:
            ctx.upid_users[upid] = job.shown or job.user
            step.upid, step.node = upid, upid.split(":")[1]
            runner.save()
            if wait:
                exit_ = await runner.wait(step.node, upid)
                ph = phase_of(exit_)
                if ph == "failed":
                    fail(step, exit_)
                    raise StepFailed()
                if ph == "warnings":
                    step.status, step.detail = "warnings", exit_
        h.invalidate_guest(chain.vmid)
        return data

    def fail(step: Step, why: str) -> None:
        step.status, step.detail, step.ended = "failed", why[:500], ctx.wall()
        runner.save()

    def done(step: Step) -> None:
        if step.status == "running":
            step.status = "ok"
        step.ended = ctx.wall()
        runner.save()

    async def run_deploy(job, tnode: str, tvmid: int, body: DeployBody, plan: dict) -> None:
        failed = False
        await keep_now(job.chains[0], tnode, tvmid, "started with")  # the template, until there is a VM of the job's own
        template = job.chains[0].guest
        for chain, vm in zip(job.chains, plan["vms"]):
            chain.guest = template
            if failed:
                chain.status = "skipped"
                skip_rest(chain, "Not run: an earlier VM failed")
                runner.save()
                continue
            chain.status = "running"
            steps = {s.key: s for s in chain.steps}
            try:
                await run_chain(job, chain, steps, tnode, tvmid, body, vm)
                chain.status = "warnings" if any(s.status == "warnings" for s in chain.steps) else "ok"
            except StepFailed:
                chain.status = "failed"
                skip_rest(chain)
                failed = True
            runner.save()

    async def run_chain(job, chain: Chain, steps: dict[str, Step], tnode, tvmid, body: DeployBody, vm: dict) -> None:
        # Fresh checks just before the clone: the planned ID and name may have been taken meanwhile.
        clone = steps["clone"]
        clone.status, clone.started = "running", ctx.wall()
        runner.save()
        await signed_in(job, chain, clone)  # before the checks: they are old after an hour
        try:
            res = await h.fresh_resources()
            if vm["name"].lower() in names_in_use(res):
                fail(clone, f"The name {vm['name']} is now taken")
                raise StepFailed()
            try:
                await ctx.client.get("/cluster/nextid", {"vmid": str(chain.vmid)})
            except PveHttpError:
                was = chain.vmid
                chain.vmid = await free_vmid(None)
                clone.detail = f"VM ID {was} was taken meanwhile; using {chain.vmid}"
        except (PveUnreachable, PveUnauthorized):
            fail(clone, "The cluster could not be reached")
            raise StepFailed() from None
        vm = {**vm, "vmid": chain.vmid}
        calls = deploy_calls(tnode, tvmid, body, vm)
        for i, c in enumerate(calls):
            st = steps[c["step"]]
            params = dict(c["params"])
            if c["path"].startswith("/cluster/ha/rules/"):
                await signed_in(job, chain, st)
                params = await rule_params(body.ha.rule, chain.vmid, st)
            await step_call(job, chain, st, c["method"], c["path"], params, "/api/v1/templates/{node}/{vmid}/deploy")
            if i + 1 == len(calls) or calls[i + 1]["step"] != c["step"]:
                done(st)
            if c["step"] == "clone":
                await keep_now(chain, vm["node"], chain.vmid)
        if body.ha and body.start_after:
            await ha_start(chain, steps["start"])

    async def ha_start(chain: Chain, step: Step, kind: str = "vm", task: str = "qmstart") -> None:
        """PROV-01 review L1. Requested state `started` is only a request: the HA manager's LRM starts the VM with a
        `qmstart` task (as root@pam) on whichever node HA chose. The step finds that task in `cluster/tasks` and waits
        for it to end; it is OK only if the task ends OK. HA reporting the service in `error` fails it. Nothing seen
        within `ha_start_timeout`: the step ends with a warning ("requested, not confirmed"), never OK. No write is
        sent here, so there is no audit line: the HA add before it has its own. A container: `ct` and `vzstart`."""
        sid = f"{kind}:{chain.vmid}"
        step.status, step.started = "running", ctx.wall()
        step.detail = "Requested state started: waiting for the HA manager to start it"
        runner.save()
        since = step.started - 120  # node clocks may differ a little from shop1's
        waited, hit = 0.0, None
        while hit is None:
            try:
                rows = await ctx.client.get("/cluster/tasks") or []
                found = [t for t in rows if isinstance(t, dict) and t.get("type") == task
                         and str(t.get("id")) == str(chain.vmid) and isinstance(t.get("upid"), str)
                         and UPID_RE.fullmatch(t["upid"]) and int(t.get("starttime") or 0) >= since]
                if found:
                    hit = max(found, key=lambda t: int(t.get("starttime") or 0))
                    break
                status = await ctx.client.get("/cluster/ha/status/current") or []
                svc = next((x for x in status if isinstance(x, dict) and x.get("sid") == sid), None)
                if svc and svc.get("state") == "error":
                    fail(step, f"HA reports {sid} in state error: the HA manager could not start it. "
                               "See HA status and the node's task list")
                    raise StepFailed()
            except (PveUnreachable, PveUnauthorized, PveHttpError) as e:
                log.warning("deploy: reading tasks/HA status failed (%s); trying again", type(e).__name__)
            if waited >= s.ha_start_timeout:
                step.status, step.ended = "warnings", ctx.wall()
                step.detail = (f"Requested state started, not confirmed: no start by the HA manager seen within "
                               f"{max(1, round(s.ha_start_timeout / 60))} min. Check HA status")
                runner.save()
                return
            await runner.sleep(runner.poll_seconds)
            waited += runner.poll_seconds
        upid = hit["upid"]
        node = upid.split(":")[1]
        step.upid, step.node = upid, node
        step.detail = f"HA placed it on {node}: starting"
        runner.save()
        exit_ = await runner.wait(node, upid)
        ph = phase_of(exit_)
        if ph == "failed":
            fail(step, f"HA placed it on {node}; the start failed: {exit_}")
            raise StepFailed()
        chain.node = node
        step.status = "warnings" if ph == "warnings" else "ok"
        step.detail = f"HA placed it on {node}" + (f" ({exit_})" if ph == "warnings" else "")
        h.invalidate_guest(chain.vmid)
        done(step)

    async def rule_params(rule: str, vmid: int, step: Step) -> dict:
        rules = await ctx.client.get("/cluster/ha/rules") or []
        r = next((x for x in rules if isinstance(x, dict) and x.get("rule") == rule), None)
        if r is None:
            fail(step, f"The HA rule {rule} no longer exists (the VM is HA-managed, but in no rule)")
            raise StepFailed()
        if places_container(rules, rule):  # it can have changed since the plan
            fail(step, f"{CONTAINER_RULE} (the VM is HA-managed, but in no rule)")
            raise StepFailed()
        res = [x for x in str(r.get("resources") or "").split(",") if x]
        params = {"type": r.get("type"), "resources": ",".join(res + [f"vm:{vmid}"])}
        if r.get("digest"):
            params["digest"] = r["digest"]
        return params

    pc.shared = SimpleNamespace(
        plan_gate=plan_gate, cluster_view=cluster_view, storages_with=storages_with, is_shared=is_shared, known_node=known_node, free_vmid=free_vmid,
        names_in_use=names_in_use, check_pool=check_pool, fill_bridges=fill_bridges, to_choose=to_choose, step_run=step_run, fail=fail, done=done, keep=keep,
        skip_rest=skip_rest, ha_start=ha_start, online=lambda nodes: [n for n in nodes if n["online"]])

    # ---- jobs ----

    def job_shown(j, request: Request) -> dict:
        """mine: a step of it that waits for a sign-in to Proxmox waits for whoever asks."""
        return {**j.public(), **({"mine": j.oid == h.identity(request).oid} if ctx.signins is not None else {})}

    async def tend() -> None:
        for oid in {j.oid for j in runner.jobs.values() if j.status == "running"}:
            await ctx.signins.keep(oid, ctx.cluster_id)
    if ctx.signins is not None:
        runner.tend = tend

    @app.get("/api/v1/jobs")
    async def jobs_list(request: Request, since: int | None = None):
        now = ctx.wall()
        since = int(now - 3600) if since is None else since
        if not now - 7 * 86400 <= since <= now + 60:
            raise WriteRefused(400, "bad_request", "since must be within the last 7 days (epoch seconds)")
        return {"data": [job_shown(j, request) for j in runner.recent(since)], "fetched_at": now, "stale": False}

    @app.get("/api/v1/jobs/{job_id}")
    async def job_get(request: Request, job_id: str):
        if not JOB_ID_RE.fullmatch(job_id):
            raise WriteRefused(400, "bad_request", "not a job id")
        j = runner.get(job_id)
        if j is None:
            raise WriteRefused(404, "not_found", "No such job")
        return {"data": job_shown(j, request), "fetched_at": ctx.wall(), "stale": False}

    # ---- saved SSH keys (per user, on the state volume) ----

    @app.get("/api/v1/me/sshkeys")
    async def keys_list(request: Request):
        who = h.identity(request)
        try:
            return {"data": store.listed_keys(who.stored_as)}
        except StateError as e:
            raise WriteRefused(500, "state_failed", str(e)) from None

    @app.post("/api/v1/me/sshkeys")
    async def keys_add(request: Request, body: SshKeyBody, who: Identity = Depends(h.own_gate)):
        async def run(rec):
            try:
                entry = store.add_key(who.stored_as, body.label, body.sshkey)
            except ValueError as e:
                raise WriteRefused(400, "bad_request", str(e)) from None
            except StateError as e:
                raise WriteRefused(500, "state_failed", str(e)) from None
            return 201, entry
        _k, b64, _c = parse_ssh_key(body.sshkey)
        return await h.audited(request, who, {"user": who.user}, {"label": body.label, "sha256": fingerprint(b64)}, run)

    @app.delete("/api/v1/me/sshkeys/{key_id}")
    async def keys_delete(request: Request, key_id: str, who: Identity = Depends(h.own_gate)):
        if not KEY_ID_RE.fullmatch(key_id):
            raise WriteRefused(400, "bad_request", "not a key id")

        async def run(rec):
            try:
                gone = store.delete_key(who.stored_as, key_id)
            except StateError as e:
                raise WriteRefused(500, "state_failed", str(e)) from None
            if not gone:
                raise WriteRefused(404, "not_found", "No such saved key")
            return 200, {"ok": True}
        return await h.audited(request, who, {"user": who.user}, {"id": key_id}, run)

    return pc
