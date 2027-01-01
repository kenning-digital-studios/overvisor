# SPDX-License-Identifier: AGPL-3.0-or-later
"""VM-01: a QEMU VM's hardware, options and cloud-init (the Proxmox "Hardware", "Options" and "Cloud-Init" tabs).

Every route is fixed, admin only and audited, through ACT-01's write path (app/writes.py: `write_gate` runs before
the body is parsed, then the body model, the audit "attempt" line, guard rails from fresh cluster data, the ops token,
the "result" line). Fields, enums, ranges and index limits come from docs/reference/pve-9.3.1-apidoc.js.gz; where
apidoc names a format without defining it, the rule is qemu-server's or pve-common's and says so.

Values are structured, never raw Proxmox property strings: the API builds the property string itself from validated
parts, so no comma, `=` or `;` from a request can add an option Proxmox would accept. Unknown keys and unknown options
are 400. What the VM already has and the request does not mention (a NIC's MAC, a disk's volume and size, CPU options
Overvisor does not edit) is kept from a fresh read of the config.

`cipassword` is write-only: it is sent to Proxmox and nowhere else (not in a response, the audit log, the access log
or an error; the audit line records only that it was set).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal
from urllib.parse import quote

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator, model_validator

from .auth import Identity
from .pve import PveError
from .pve_ops import PveWriteRefused
from .redact import is_sensitive
from .inputs import (MAX_NAMESERVERS, MAX_SEARCHDOMAINS, MAX_SSH_KEYS, check_ciuser, check_nameservers,
                     check_searchdomains, check_ssh_keys)
from .writes import CONFIGID_RE, CONTROL_RE, DIGEST_RE, STORAGE_ID_RE, Strict, WriteRefused, _no_control

# ---- keys ----

# apidoc: scsi[n] "n is 0 to 30", virtio[n] 0-15, sata[n] 0-5, ide[n] 0-3, usb[n] up to 14, serial[n] 0-3; the
# unused[n] enum of move_disk ends at unused255. apidoc gives no range for net[n], ipconfig[n] and hostpci[n]:
# qemu-server's MAX_NETS is 32 and MAX_HOSTPCI_DEVICES 16, and ipconfig[n] follows net[n].
LIMITS = {"scsi": 30, "virtio": 15, "sata": 5, "ide": 3, "net": 31, "ipconfig": 31, "hostpci": 15, "usb": 14,
          "serial": 3, "unused": 255}
INDEXED_RE = re.compile(r"^(scsi|virtio|sata|ide|net|ipconfig|hostpci|usb|serial|unused)(0|[1-9][0-9]{0,2})\Z")
DISK_BUSES = ("scsi", "virtio", "sata", "ide")
CDROM_BUSES = ("scsi", "sata", "ide")  # apidoc: virtio[n] is a "hard disk" only

CPU_KEYS = ("cores", "sockets", "cpu", "numa", "vcpus", "cpulimit", "cpuunits", "affinity")
MEMORY_KEYS = ("memory", "balloon", "shares")
MACHINE_KEYS = ("bios", "machine", "ostype", "scsihw", "vga", "agent", "hotplug", "tablet", "boot")
CLOUDINIT_KEYS = ("ciuser", "citype", "nameserver", "searchdomain", "sshkeys", "ciupgrade", "cipassword")
WRITE_ONLY = frozenset({"cipassword"})
# Keys that may be deleted (back to Proxmox's default, or the device removed). Data disks are not here: they are
# detached (POST …/disks/{disk}/detach) so their volume is kept as unusedN.
DELETABLE_PLAIN = frozenset({"cpu", "numa", "vcpus", "cpulimit", "cpuunits", "affinity", "balloon", "shares", "bios",
                             "machine", "ostype", "scsihw", "vga", "agent", "hotplug", "tablet", "boot", "efidisk0",
                             "tpmstate0", *CLOUDINIT_KEYS})
DELETABLE_INDEXED = frozenset({"net", "ipconfig", "hostpci", "usb", "serial"})

BRIDGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,14}\Z")  # pve-bridge-id; a Linux interface name is ≤ 15 bytes
MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\Z")  # mac-addr
TRUNKS_RE = re.compile(r"^[0-9]{1,4}(?:-[0-9]{1,4})?(?:;[0-9]{1,4}(?:-[0-9]{1,4})?)*\Z")  # apidoc net trunks pattern
CPUSET_RE = re.compile(r"^[0-9]{1,4}(?:-[0-9]{1,4})?(?:,[0-9]{1,4}(?:-[0-9]{1,4})?)*\Z")  # pve-cpuset: 0,5,8-11
CPU_TYPE_RE = re.compile(r"^(?:custom-)?[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}\Z")  # a model name from capabilities/qemu/cpu
CPU_FLAG_RE = re.compile(r"^[+-][A-Za-z0-9_.-]{1,64}\Z")  # qemu-server: ([+-])([a-zA-Z0-9\-_\.]+)
# apidoc machine `type` pattern, anchored.
MACHINE_TYPE_RE = re.compile(r"^(?:pc|pc(?:-i440fx)?-\d+(?:\.\d+)+(?:\+pve\d+)?(?:\.pxe)?|q35|pc-q35-\d+(?:\.\d+)+(?:\+pve\d+)?(?:\.pxe)?"
                             r"|virt(?:-\d+(?:\.\d+)+)?(?:\+pve\d+)?)\Z")
ISO_VOLID_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]):iso/[A-Za-z0-9][A-Za-z0-9_.+-]{0,250}\.(?:iso|img)\Z")
IP4_CHARS_RE = re.compile(r"^[0-9.]{7,15}(?:/[0-9]{1,2})?\Z")  # review M1: the address grammar's characters only
IP6_CHARS_RE = re.compile(r"^[0-9A-Fa-f:.]{2,45}(?:/[0-9]{1,3})?\Z")
PENDING_KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,30}[a-z0-9]\Z")

CACHE = Literal["none", "writethrough", "writeback", "unsafe", "directsync"]  # apidoc disk `cache`
AIO = Literal["native", "threads", "io_uring"]
NET_MODELS = Literal["e1000", "e1000-82540em", "e1000-82544gc", "e1000-82545em", "e1000e", "i82551", "i82557b",
                     "i82559er", "ne2k_isa", "ne2k_pci", "pcnet", "rtl8139", "virtio", "vmxnet3"]
VGA_TYPES = Literal["cirrus", "qxl", "qxl2", "qxl3", "qxl4", "none", "serial0", "serial1", "serial2", "serial3", "std",
                    "virtio", "virtio-gl", "vmware"]
OSTYPES = Literal["other", "wxp", "w2k", "w2k3", "w2k8", "wvista", "win7", "win8", "win10", "win11", "l24", "l26", "solaris"]
SCSIHW = Literal["lsi", "lsi53c810", "virtio-scsi-pci", "virtio-scsi-single", "megasas", "pvscsi"]
HOTPLUG = Literal["network", "disk", "cpu", "memory", "usb", "cloudinit"]
MAX_GB = 65536  # ours: 64 TiB per new disk or per grow
MAX_MIB = 16 * 1024 * 1024  # ours: 16 TiB of RAM


def split_key(key: str) -> tuple[str, int] | None:
    m = INDEXED_RE.fullmatch(key)
    if not m or int(m[2]) > LIMITS[m[1]]:
        return None
    return m[1], int(m[2])


def is_disk_key(key: str) -> bool:
    k = split_key(key)
    return (k is not None and k[0] in DISK_BUSES) or key in ("efidisk0", "tpmstate0")


def parse_props(value: Any, default_key: str) -> dict[str, str]:
    """A Proxmox property string ("virtio=BC:24:..,bridge=vmbr0,tag=20") → ordered dict; the first bare part is
    `default_key`. Values in a VM config never hold a comma (pve-common escapes none of these keys)."""
    out: dict[str, str] = {}
    for i, part in enumerate(str(value or "").split(",")):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            out[k] = v
        elif i == 0:
            out[default_key] = part
    return out


def join_props(props: dict[str, Any], default_key: str | None = None) -> str:
    """The inverse: the default key's value first, bare; booleans as 1/0."""
    parts = []
    for k, v in props.items():
        if v is None:
            continue
        v = ("1" if v else "0") if isinstance(v, bool) else str(v)
        # VM-01 review M1, belt and braces: whatever the field validators let through, a value can never add an
        # option. (Lists inside a value are joined with ";", which is not a separator here.)
        if "," in v or "=" in v or CONTROL_RE.search(v):
            raise WriteRefused(400, "bad_request", f"{k}: a value cannot hold a comma, '=' or a control character")
        parts.append(v if k == default_key else f"{k}={v}")
    return ",".join(parts)


def disk_kind(value: Any) -> str:
    """'cdrom', 'cloudinit', 'disk' or 'none' for a disk key's config value."""
    p = parse_props(value, "file")
    f = p.get("file", "")
    if "cloudinit" in f and p.get("media") == "cdrom":
        return "cloudinit"
    if p.get("media") == "cdrom":
        return "cdrom"
    if not f or f == "none":
        return "none"
    return "disk"


def boot_order(config: dict) -> list[str]:
    """The boot order: `boot: order=scsi0;ide2;net0`, or the legacy `boot: c` + `bootdisk`."""
    p = parse_props(config.get("boot"), "legacy")
    if p.get("order"):
        return [x for x in p["order"].split(";") if x]
    return [config["bootdisk"]] if config.get("bootdisk") else []


def boot_disk(config: dict) -> str | None:
    """The first disk in the boot order that is in the config and holds a disk (not a CD-ROM)."""
    for k in boot_order(config):
        if k in config and is_disk_key(k) and disk_kind(config[k]) == "disk":
            return k
    return None


def nets(config: dict) -> list[str]:
    return sorted((k for k in config if (s := split_key(k)) and s[0] == "net"), key=lambda k: split_key(k)[1])


def is_raw_device(key: str, value: Any) -> bool:
    """A hostpci[n] or usb[n] entry that names a host device directly (no `mapping=`; usb `spice` is not a device).
    Only root@pam may set or change those, so Overvisor shows them and leaves them alone."""
    s = split_key(key)
    if s is None or s[0] not in ("hostpci", "usb"):
        return False
    p = parse_props(value, "host")
    return not p.get("mapping") and bool(p.get("host")) and p["host"].lower() != "spice"


RAW_DEVICE = ("{key} is a raw host device ({host}): only root@pam can change or remove raw device IDs. Overvisor "
              "leaves it as it is; change it in Proxmox as root, or replace it with a cluster mapping there.")


def storage_of(value: Any) -> str | None:
    f = parse_props(value, "file").get("file", "")
    return f.split(":", 1)[0] if ":" in f else None


# ---- value models (one per key family; fields from apidoc) ----

def _storage(v: str) -> str:
    if not STORAGE_ID_RE.fullmatch(v):
        raise ValueError("not a storage ID")
    return v


class DiskOptions(Strict):
    """The options of an existing disk that Overvisor edits (apidoc scsi/virtio/sata/ide format). A field sent as
    null removes that option (Proxmox's default); a field left out is kept as it is."""
    media: Literal["disk"]
    cache: CACHE | None = None
    discard: Literal["ignore", "on"] | None = None
    iothread: bool | None = None
    ssd: bool | None = None
    backup: bool | None = None
    replicate: bool | None = None
    aio: AIO | None = None


class CdromValue(Strict):
    """A CD/DVD drive: an ISO volume (storage:iso/name.iso) or empty (null)."""
    media: Literal["cdrom"]
    iso: str | None = Field(default=None, max_length=300)

    @field_validator("iso")
    @classmethod
    def _iso(cls, v):
        if v is not None and not ISO_VOLID_RE.fullmatch(v):
            raise ValueError("an ISO is storage:iso/name.iso (or .img)")
        return v


class CloudinitDrive(Strict):
    """A cloud-init drive on a storage: `<storage>:cloudinit,media=cdrom`."""
    media: Literal["cloudinit"]
    storage: str = Field(min_length=2, max_length=64)

    @field_validator("storage")
    @classmethod
    def _storage_id(cls, v):
        return _storage(v)


class NewDisk(Strict):
    """A new disk: `<storage>:<size_gb>` on the lowest free index of `bus` (apidoc: STORAGE_ID:SIZE_IN_GiB)."""
    bus: Literal["scsi", "virtio", "sata", "ide"]
    storage: str = Field(min_length=2, max_length=64)
    size_gb: int = Field(ge=1, le=MAX_GB)
    format: Literal["raw", "qcow2", "vmdk"] | None = None
    cache: CACHE | None = None
    discard: Literal["ignore", "on"] | None = None
    iothread: bool | None = None
    ssd: bool | None = None
    backup: bool | None = None


    @field_validator("storage")
    @classmethod
    def _storage_id(cls, v):
        return _storage(v)

    @model_validator(mode="after")
    def _bus_rules(self):
        check_bus_options(self.bus, self.iothread, self.ssd)
        return self


def check_bus_options(bus: str, iothread: bool | None, ssd: bool | None) -> None:
    # qemu-server: iothread is for virtio and scsi only; ssd emulation is not available on virtio-blk.
    if iothread and bus not in ("virtio", "scsi"):
        raise ValueError(f"iothread is for virtio and scsi disks, not {bus}")
    if ssd and bus == "virtio":
        raise ValueError("ssd emulation is not available on virtio disks")


class EfiDisk(Strict):
    """efidisk0, created: `<storage>:1,efitype=4m[,pre-enrolled-keys=1]` (apidoc efidisk0)."""
    storage: str = Field(min_length=2, max_length=64)
    efitype: Literal["2m", "4m"] = "4m"
    pre_enrolled_keys: bool = False

    @field_validator("storage")
    @classmethod
    def _storage_id(cls, v):
        return _storage(v)


class TpmState(Strict):
    """tpmstate0, created: `<storage>:1,version=v2.0` (apidoc tpmstate0; the version cannot be changed later)."""
    storage: str = Field(min_length=2, max_length=64)
    version: Literal["v1.2", "v2.0"] = "v2.0"

    @field_validator("storage")
    @classmethod
    def _storage_id(cls, v):
        return _storage(v)


class NetValue(Strict):
    """net[n] (apidoc format). The MAC is kept from the current config unless `macaddr` is given."""
    model: NET_MODELS
    bridge: str = Field(min_length=1, max_length=15)
    tag: int | None = Field(default=None, ge=1, le=4094)
    firewall: bool | None = None
    link_down: bool | None = None
    macaddr: str | None = None
    mtu: int | None = Field(default=None, ge=1, le=65520)
    queues: int | None = Field(default=None, ge=0, le=64)
    rate: float | int | None = Field(default=None, ge=0, le=100_000)
    trunks: str | None = Field(default=None, max_length=200)

    @field_validator("bridge")
    @classmethod
    def _bridge(cls, v):
        if not BRIDGE_RE.fullmatch(v):
            raise ValueError("not a bridge name")
        return v

    @field_validator("macaddr")
    @classmethod
    def _mac(cls, v):
        if v is None:
            return v
        if not MAC_RE.fullmatch(v):
            raise ValueError("a MAC address is XX:XX:XX:XX:XX:XX")
        if int(v[:2], 16) & 1:
            raise ValueError("a MAC address must be unicast (first byte even)")
        return v.upper()

    @field_validator("trunks")
    @classmethod
    def _trunks(cls, v):
        if v is None:
            return v
        if not TRUNKS_RE.fullmatch(v):
            raise ValueError("trunks: VLAN IDs and ranges separated by ;")
        for part in v.split(";"):
            a, _, b = part.partition("-")
            if not 1 <= int(a) <= 4094 or (b and not int(a) <= int(b) <= 4094):
                raise ValueError("trunks: VLAN IDs are 1 to 4094")
        return v

    @model_validator(mode="after")
    def _virtio_only(self):
        if self.mtu is not None and self.model != "virtio":
            raise ValueError("mtu is for virtio NICs only")
        return self


class CpuValue(Strict):
    """`cpu` (pve-vm-cpu-conf): the model and its flags. Other options already set (hidden, phys-bits, …) are kept."""
    type: str = Field(min_length=1, max_length=70)
    flags: list[str] = Field(default_factory=list, max_length=24)

    @field_validator("type")
    @classmethod
    def _type(cls, v):
        if not CPU_TYPE_RE.fullmatch(v):
            raise ValueError("not a CPU model name")
        return v

    @field_validator("flags")
    @classmethod
    def _flags(cls, v):
        for f in v:
            if not isinstance(f, str) or not CPU_FLAG_RE.fullmatch(f):
                raise ValueError("a CPU flag is +name or -name")
        if len({f[1:] for f in v}) != len(v):
            raise ValueError("a CPU flag is listed twice")
        return v


class MachineValue(Strict):
    """`machine`: type (apidoc pattern) and vIOMMU. aw-bits and the S3/S4 options already set are kept."""
    type: str = Field(min_length=1, max_length=40)
    viommu: Literal["intel", "virtio"] | None = None

    @field_validator("type")
    @classmethod
    def _type(cls, v):
        if not MACHINE_TYPE_RE.fullmatch(v):
            raise ValueError("not a machine type (q35, pc, pc-q35-<version>, pc-i440fx-<version>)")
        return v

    @model_validator(mode="after")
    def _intel_q35(self):
        if self.viommu == "intel" and "q35" not in self.type:
            raise ValueError("Intel vIOMMU needs a q35 machine type")
        return self


class VgaValue(Strict):
    """`vga` (apidoc format)."""
    type: VGA_TYPES
    memory: int | None = Field(default=None, ge=4, le=512)
    clipboard: Literal["vnc"] | None = None


class AgentValue(Strict):
    """`agent` (apidoc format)."""
    enabled: bool
    freeze_fs: bool | None = None
    fstrim_cloned_disks: bool | None = None
    sync_time_on_resume: bool | None = None
    type: Literal["virtio", "isa"] | None = None


class BootValue(Strict):
    """`boot: order=<device[;device...]>` (the legacy form is deprecated in apidoc and not written)."""
    order: list[str] = Field(min_length=1, max_length=40)

    @field_validator("order")
    @classmethod
    def _order(cls, v):
        for k in v:
            s = split_key(k) if isinstance(k, str) else None
            if s is None or s[0] not in (*DISK_BUSES, "net"):
                raise ValueError("boot order: disk, CD-ROM and NIC keys only (scsi0, ide2, net0, …)")
        if len(set(v)) != len(v):
            raise ValueError("boot order: a device is listed twice")
        return v


class HostpciValue(Strict):
    """hostpci[n] through a cluster mapping only: `mapping=<id>[,pcie=1][,rombar=0][,x-vga=1]`. A raw host ID
    (`host`), romfile, mdev and the ID overrides are not accepted: they bypass the mapping's permission check."""
    mapping: str = Field(min_length=2, max_length=64)
    pcie: bool | None = None
    rombar: bool | None = None
    x_vga: bool | None = None

    @field_validator("mapping")
    @classmethod
    def _mapping(cls, v):
        if not CONFIGID_RE.fullmatch(v):
            raise ValueError("not a mapping ID")
        return v


class UsbValue(Strict):
    """usb[n]: a cluster mapping or SPICE redirection, never a raw host device."""
    mapping: str | None = Field(default=None, min_length=2, max_length=64)
    spice: Literal[True] | None = None
    usb3: bool | None = None

    @field_validator("mapping")
    @classmethod
    def _mapping(cls, v):
        if v is not None and not CONFIGID_RE.fullmatch(v):
            raise ValueError("not a mapping ID")
        return v

    @model_validator(mode="after")
    def _one(self):
        if (self.mapping is None) == (self.spice is None):
            raise ValueError("a USB device is a mapping or spice, exactly one")
        return self


class IpConfig(Strict):
    """ipconfig[n] (pve-qm-ipconfig): ip dhcp|CIDR, gw; ip6 dhcp|auto|CIDR, gw6. A gateway needs a static address."""
    ip: str | None = Field(default=None, max_length=50)
    gw: str | None = Field(default=None, max_length=50)
    ip6: str | None = Field(default=None, max_length=60)
    gw6: str | None = Field(default=None, max_length=60)

    @model_validator(mode="after")
    def _check(self):
        # VM-01 review M1: only the characters of the address grammar, before ipaddress sees the value. Python's
        # ipaddress accepts an IPv6 scope ID (`fe80::1%eth0`) holding anything except % and /, commas and = included,
        # which would add options to the property string. No scope IDs: pve-ipv6 has none.
        def grammar(v, version):
            if not (IP4_CHARS_RE if version == 4 else IP6_CHARS_RE).fullmatch(v):
                raise ValueError(f"not an IPv{version} address (only digits{', a-f, :' if version == 6 else ''} and ., "
                                 "then an optional /prefix; no scope ID)")

        def cidr(v, version):
            grammar(v, version)
            try:
                n = ipaddress.ip_interface(v)
            except ValueError:
                raise ValueError(f"not an IPv{version} address with /prefix") from None
            if n.version != version or "/" not in v:
                raise ValueError(f"not an IPv{version} address with /prefix")

        def addr(v, version):
            grammar(v, version)
            try:
                ok = ipaddress.ip_address(v).version == version
            except ValueError:
                ok = False
            if not ok:
                raise ValueError(f"not an IPv{version} address")
        if self.ip is not None and self.ip != "dhcp":
            cidr(self.ip, 4)
        if self.ip6 is not None and self.ip6 not in ("dhcp", "auto"):
            cidr(self.ip6, 6)
        if self.gw is not None:
            addr(self.gw, 4)
            if self.ip in (None, "dhcp"):
                raise ValueError("gw needs a static IPv4 address")
        if self.gw6 is not None:
            addr(self.gw6, 6)
            if self.ip6 in (None, "dhcp", "auto"):
                raise ValueError("gw6 needs a static IPv6 address")
        if not any((self.ip, self.ip6)):
            raise ValueError("give ip or ip6 (dhcp, auto or an address)")
        return self


def _int(lo: int, hi: int):
    return Field(ge=lo, le=hi)


class _Scalars(Strict):
    """The plain keys, one field each (apidoc types and ranges; upper bounds marked 'ours' where apidoc says N)."""
    cores: int = _int(1, 1024)  # apidoc 1-N; the node's CPU count is the real bound (guard rail)
    sockets: int = _int(1, 64)  # apidoc 1-N
    vcpus: int = _int(1, 65536)
    numa: bool
    cpulimit: float | int = Field(ge=0, le=128)
    cpuunits: int = _int(1, 262144)
    affinity: str = Field(min_length=1, max_length=200)
    memory: int = _int(16, MAX_MIB)  # apidoc memory `current` minimum 16 (MiB)
    balloon: int = _int(0, MAX_MIB)
    shares: int = _int(0, 50000)
    bios: Literal["seabios", "ovmf"]
    ostype: OSTYPES
    scsihw: SCSIHW
    tablet: bool
    hotplug: list[HOTPLUG] = Field(max_length=6)
    ciuser: str = Field(min_length=1, max_length=32)
    citype: Literal["configdrive2", "nocloud", "opennebula"]
    nameserver: list[str] = Field(min_length=1, max_length=MAX_NAMESERVERS)  # app/inputs.py: one rule with PROV-01
    searchdomain: list[str] = Field(min_length=1, max_length=MAX_SEARCHDOMAINS)
    sshkeys: list[str] = Field(min_length=1, max_length=MAX_SSH_KEYS)
    ciupgrade: bool
    cipassword: str = Field(min_length=1, max_length=256)
    serial: Literal["socket"]  # apidoc: (/dev/[^,]+|socket); a host device (/dev/...) is root@pam only


SCALAR_FIELDS = _Scalars.model_fields


def _check_scalar(key: str, field: str, v: Any) -> Any:
    """Validate one plain value with the field's rules (strict types, ranges, enums) plus the format checks."""
    from pydantic import TypeAdapter
    from typing import Annotated
    info = SCALAR_FIELDS[field]
    ta = TypeAdapter(Annotated[info.annotation, info], config={"strict": True})
    try:
        v = ta.validate_python(v)
    except Exception as e:  # pydantic ValidationError: the reason, never the value
        errs = getattr(e, "errors", lambda: [])()
        msg = errs[0]["msg"] if errs else "invalid value"
        raise ValueError(f"{key}: {msg}") from None
    if field == "affinity" and not CPUSET_RE.fullmatch(v):
        raise ValueError("affinity: host CPU numbers and ranges, e.g. 0,5,8-11")
    # cloud-init values: the rules shared with PROV-01's deploy (app/inputs.py); messages name the field, not the value
    checks = {"ciuser": check_ciuser, "nameserver": check_nameservers, "searchdomain": check_searchdomains,
              "sshkeys": check_ssh_keys}
    if field in checks:
        try:
            checks[field](v)
        except ValueError as e:
            raise ValueError(f"{field}: {e}") from None
    if field == "cipassword":
        _no_control(v, "cipassword")  # no value in the message
    if field == "hotplug" and len(set(v)) != len(v):
        raise ValueError("hotplug: a feature is listed twice")
    return v


# key family → (model or scalar field name). Disk keys and indexed keys are resolved in `validate_change`.
OBJECT_MODELS = {"cpu": CpuValue, "machine": MachineValue, "vga": VgaValue, "agent": AgentValue, "boot": BootValue,
                 "efidisk0": EfiDisk, "tpmstate0": TpmState}
INDEXED_MODELS = {"net": NetValue, "hostpci": HostpciValue, "usb": UsbValue, "ipconfig": IpConfig}
DISK_VALUE_MODELS = {"disk": DiskOptions, "cdrom": CdromValue, "cloudinit": CloudinitDrive}


def validate_change(key: str, value: Any) -> Any:
    """Structural check of one `changes` entry: its model or scalar rule. Unknown keys are refused. Errors name the
    key and the field ("net0.bridge: not a bridge name"), never the value."""
    from pydantic import ValidationError
    label = key if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", key) else "a key"  # what an error may repeat back
    try:
        return _validate_change(key, value)
    except ValueError as e:
        if isinstance(e, ValidationError):
            raise _named(label, e) from None
        raise ValueError(str(e).replace(key, label, 1) if label != key else str(e)) from None


def _named(key: str, e: Any) -> ValueError:
    """A pydantic ValidationError of one value model → one message naming the key and field."""
    parts = []
    for err in e.errors()[:5]:
        loc = ".".join(str(x) for x in err.get("loc", ()))
        msg = str(err.get("msg", "invalid")).removeprefix("Value error, ")
        parts.append(f"{key}.{loc}: {msg}" if loc else f"{key}: {msg}")
    return ValueError("; ".join(parts))


def _validate_change(key: str, value: Any) -> Any:
    if value is None:
        raise ValueError(f"{key}: use `delete` to remove it")
    if key in OBJECT_MODELS:
        if not isinstance(value, dict):
            raise ValueError(f"{key}: an object")
        return OBJECT_MODELS[key].model_validate(value)
    if key in SCALAR_FIELDS and key != "serial":
        return _check_scalar(key, key, value)
    s = split_key(key)
    if s is None or s[0] == "unused":
        raise ValueError(f"{key}: not a key Overvisor changes")
    family = s[0]
    if family == "serial":
        return _check_scalar(key, "serial", value)
    if family in INDEXED_MODELS:
        if not isinstance(value, dict):
            raise ValueError(f"{key}: an object")
        return INDEXED_MODELS[family].model_validate(value)
    # a disk key: {media: disk|cdrom|cloudinit, ...}
    if not isinstance(value, dict) or value.get("media") not in DISK_VALUE_MODELS:
        raise ValueError(f"{key}: an object with media disk, cdrom or cloudinit")
    model = DISK_VALUE_MODELS[value["media"]].model_validate(value)
    if value["media"] != "disk" and family not in CDROM_BUSES:
        raise ValueError(f"{key}: a CD/DVD drive goes on ide, sata or scsi")
    if isinstance(model, DiskOptions):
        check_bus_options(family, model.iothread, model.ssd)
    return model


class HardwareBody(Strict):
    """PUT /api/v1/vms/{node}/{vmid}/hardware: `changes` (key → value), `delete` (keys), `add_disks`, and the
    `digest` of the config the change was made against (required: Proxmox refuses it if the config changed since).
    `confirm` is the VM's name, needed when the change removes the boot disk or the last NIC."""
    changes: dict[str, Any] = Field(default_factory=dict, max_length=64)
    delete: list[str] = Field(default_factory=list, max_length=64)
    add_disks: list[NewDisk] = Field(default_factory=list, max_length=8)
    digest: str = Field(min_length=1, max_length=40)
    confirm: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        if not DIGEST_RE.fullmatch(v):
            raise ValueError("digest is the config's SHA1 (hex)")
        return v

    @field_validator("changes")
    @classmethod
    def _changes(cls, v):
        return {k: validate_change(k, x) for k, x in v.items()}

    @field_validator("delete")
    @classmethod
    def _delete(cls, v):
        for k in v:
            s = split_key(k) if isinstance(k, str) else None
            if not (k in DELETABLE_PLAIN or (s and (s[0] in DELETABLE_INDEXED or s[0] in DISK_BUSES))):
                raise ValueError(f"delete: {k if isinstance(k, str) and len(k) < 40 else 'a key'} cannot be removed here")
        if len(set(v)) != len(v):
            raise ValueError("delete: a key is listed twice")
        return v

    @model_validator(mode="after")
    def _shape(self):
        both = set(self.changes) & set(self.delete)
        if both:
            raise ValueError(f"changed and deleted at once: {', '.join(sorted(both))}")
        if not (self.changes or self.delete or self.add_disks):
            raise ValueError("nothing to change")
        return self

    def audit_params(self) -> dict:
        """What the audit line records: everything but the write-only values, which are named only."""
        changes = {k: (v.model_dump(exclude_unset=True) if hasattr(v, "model_dump") else v)
                   for k, v in self.changes.items() if k not in WRITE_ONLY}
        out: dict[str, Any] = {"changes": changes, "delete": self.delete,
                               "add_disks": [d.model_dump(exclude_none=True) for d in self.add_disks],
                               "digest": self.digest}
        hidden = sorted(k for k in self.changes if k in WRITE_ONLY)
        if hidden:
            out["write_only_set"] = hidden
        return out


class ResizeBody(Strict):
    """PUT qemu/{vmid}/resize: grow only (`size=+<n>G`; apidoc: "Shrinking disk size is not supported")."""
    grow_gb: int = Field(ge=1, le=MAX_GB)
    digest: str | None = Field(default=None, max_length=40)

    @field_validator("digest")
    @classmethod
    def _digest_hex(cls, v):
        return _digest_or_none(v)


class MoveBody(Strict):
    """POST qemu/{vmid}/move_disk: storage, delete (the source after the copy), format."""
    storage: str = Field(min_length=2, max_length=64)
    delete_source: bool
    format: Literal["raw", "qcow2", "vmdk"] | None = None
    digest: str | None = Field(default=None, max_length=40)

    @field_validator("storage")
    @classmethod
    def _storage_id(cls, v):
        return _storage(v)

    @field_validator("digest")
    @classmethod
    def _digest_hex(cls, v):
        return _digest_or_none(v)


class DetachBody(Strict):
    digest: str | None = Field(default=None, max_length=40)
    confirm: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("digest")
    @classmethod
    def _digest_hex(cls, v):
        return _digest_or_none(v)


class DestroyBody(Strict):
    confirm: str = Field(min_length=1, max_length=128)


class RevertBody(Strict):
    keys: list[str] = Field(min_length=1, max_length=64)

    @field_validator("keys")
    @classmethod
    def _keys(cls, v):
        for k in v:
            if not isinstance(k, str) or not PENDING_KEY_RE.fullmatch(k):
                raise ValueError("keys: config keys only")
        if len(set(v)) != len(v):
            raise ValueError("keys: a key is listed twice")
        return v


def _digest_or_none(v):
    if v is not None and not DIGEST_RE.fullmatch(v):
        raise ValueError("digest is the config's SHA1 (hex)")
    return v


# ---- building Proxmox values ----

def build_disk_options(key: str, current: Any, opts: DiskOptions) -> str:
    props = parse_props(current, "file")
    for f in ("cache", "discard", "iothread", "ssd", "backup", "replicate", "aio"):
        if f in opts.model_fields_set:
            v = getattr(opts, f)
            if v is None:
                props.pop(f, None)
            else:
                props[f] = v
    return join_props(props, "file")


def build_new_disk(d: NewDisk) -> str:
    props: dict[str, Any] = {"file": f"{d.storage}:{d.size_gb}"}
    for f in ("format", "cache", "discard", "iothread", "ssd", "backup"):
        if getattr(d, f) is not None:
            props[f] = getattr(d, f)
    return join_props(props, "file")


def build_net(current: Any, v: NetValue) -> str:
    cur = parse_props(current, "model")
    mac = v.macaddr
    if mac is None:  # keep the MAC: "virtio=BC:24:11:..", or macaddr=
        for model in cur:
            if MAC_RE.fullmatch(cur[model] or ""):
                mac = cur[model]
                break
    props: dict[str, Any] = {v.model: mac} if mac else {"model": v.model}
    props.update({"bridge": v.bridge, "firewall": v.firewall, "link_down": v.link_down, "tag": v.tag, "mtu": v.mtu,
                  "queues": v.queues, "rate": v.rate, "trunks": v.trunks})
    return join_props(props, None if mac else "model")


def build_cpu(current: Any, v: CpuValue) -> str:
    props = parse_props(current, "cputype")
    props.pop("cputype", None)
    props.pop("flags", None)
    out: dict[str, Any] = {"cputype": v.type}
    if v.flags:
        out["flags"] = ";".join(v.flags)
    out.update(props)  # hidden, phys-bits, hv-vendor-id, … as they were
    return join_props(out, "cputype")


def build_machine(current: Any, v: MachineValue) -> str:
    props = parse_props(current, "type")
    props.pop("type", None)
    props.pop("viommu", None)
    out: dict[str, Any] = {"type": v.type, "viommu": v.viommu, **props}
    return join_props(out, "type")


def to_param(key: str, model: Any, config: dict) -> str | int | float | bool:
    """One validated change → the value Proxmox gets for `key`."""
    cur = config.get(key)
    if isinstance(model, DiskOptions):
        return build_disk_options(key, cur, model)
    if isinstance(model, CdromValue):
        return f"{model.iso},media=cdrom" if model.iso else "none,media=cdrom"
    if isinstance(model, CloudinitDrive):
        return f"{model.storage}:cloudinit,media=cdrom"
    if isinstance(model, NetValue):
        return build_net(cur, model)
    if isinstance(model, CpuValue):
        return build_cpu(cur, model)
    if isinstance(model, MachineValue):
        return build_machine(cur, model)
    if isinstance(model, VgaValue):
        return join_props({"type": model.type, "memory": model.memory, "clipboard": model.clipboard}, "type")
    if isinstance(model, AgentValue):
        return join_props({"enabled": model.enabled, "freeze-fs": model.freeze_fs,
                           "fstrim_cloned_disks": model.fstrim_cloned_disks,
                           "sync-time-on-resume": model.sync_time_on_resume, "type": model.type}, "enabled")
    if isinstance(model, BootValue):
        return "order=" + ";".join(model.order)
    if isinstance(model, HostpciValue):
        return join_props({"mapping": model.mapping, "pcie": model.pcie, "rombar": model.rombar, "x-vga": model.x_vga})
    if isinstance(model, UsbValue):
        return join_props({"mapping": model.mapping, "usb3": model.usb3}) if model.mapping else \
            join_props({"host": "spice", "usb3": model.usb3}, "host")
    if isinstance(model, IpConfig):
        return join_props({"ip": model.ip, "gw": model.gw, "ip6": model.ip6, "gw6": model.gw6})
    if isinstance(model, EfiDisk):
        return join_props({"file": f"{model.storage}:1", "efitype": model.efitype,
                           "pre-enrolled-keys": model.pre_enrolled_keys}, "file")
    if isinstance(model, TpmState):
        return join_props({"file": f"{model.storage}:1", "version": model.version}, "file")
    if key == "hotplug":
        return ",".join(model) if model else "0"
    if key in ("nameserver", "searchdomain"):
        return " ".join(model)
    if key == "sshkeys":
        return quote("\n".join(model), safe="")  # apidoc format: urlencoded
    if isinstance(model, bool):
        return model
    return model


# ---- the routes ----

@dataclass
class Helpers:
    """What app/writes.py lends this module: its gate, audit wrapper and fresh reads."""
    write_gate: Callable
    audited: Callable[..., Awaitable[JSONResponse]]
    guest: Callable[[str, int], Awaitable[dict]]
    config: Callable[[str, int], Awaitable[dict]]
    path_vm: Callable[[str, str], tuple[str, int]]
    task_answer: Callable[[Any, str], tuple[int, dict]]
    target_of: Callable[[str, int], dict]


CARD_RE = re.compile(r"net[0-9]+")
CARD_ASKS = ("firewall", "bridge", "tag", "trunks")  # not its MAC address, rate limit, link and the like


async def ask_for_cards(ctx: Any, request: Request, who: Identity, guest: str, body: Any) -> None:
    """A network card that comes, goes or gets another firewall switch, bridge or VLAN needs a fresh sign-in as a change of a firewall does: with it a guest gets
    around its firewall. `guest`: its path at Proxmox; `body`: what was asked for, a VM's or a container's. Before the audit line and any change."""
    if ctx.fresh is not None and ctx.fresh.on and await _cards_ask(ctx.client, guest, body):
        request.state.fresh_at = ctx.fresh.ask(request, who)


async def _cards_ask(client: Any, guest: str, body: Any) -> bool:
    if any(CARD_RE.match(k) for k in (body.keys if isinstance(body, RevertBody) else body.delete)):
        return True
    cards = {} if isinstance(body, RevertBody) else {k: v for k, v in body.changes.items() if CARD_RE.match(k)}
    if not cards:
        return False
    try:
        cfg = await client.get(f"{guest}/config")
    except PveError:
        return True
    # another digest: the change is for another config than the one that was read here
    return not isinstance(cfg, dict) or cfg.get("digest") != body.digest or any(k not in cfg or _other_network(cfg[k], v) for k, v in cards.items())


def _other_network(current: Any, v: Any) -> bool:
    was = parse_props(current, "model")
    new = {"firewall": "1" if v.firewall else "", "bridge": v.bridge, "tag": str(v.tag or ""),
           "trunks": getattr(v, "trunks", was.get("trunks")) or ""}  # a container's body has no trunks: they stay
    return any(("" if k == "firewall" and was.get(k) == "0" else was.get(k, "")) != new[k] for k in CARD_ASKS)


CONFLICT = ("The VM's configuration changed since this page loaded it (someone else, another tab, or Proxmox "
            "itself). Nothing was changed: reload to see the current values, then make the change again.")


def _is_digest_refusal(e: PveWriteRefused) -> bool:
    return "detected modified configuration" in e.message or "digest" in e.message.lower()


def scrub(e: PveWriteRefused, secrets: list[str]) -> PveWriteRefused:
    """A Proxmox error text without any write-only value in it (it should never echo one, but it is not ours)."""
    def clean(s: str) -> str:
        for x in secrets:
            if x:
                s = s.replace(x, "…")
        return s
    if not secrets:
        return e
    return PveWriteRefused(e.status, clean(e.message), {k: clean(v) for k, v in e.errors.items()})


def _free_index(bus: str, taken: set[str]) -> str:
    for i in range(LIMITS[bus] + 1):
        if f"{bus}{i}" not in taken:
            return f"{bus}{i}"
    raise WriteRefused(409, "no_free_slot", f"Every {bus} slot (0 to {LIMITS[bus]}) is in use")


def register(app: FastAPI, ctx: Any, h: Helpers) -> None:
    client = ctx.client

    def is_template(g: dict, cfg: dict) -> bool:
        return bool(g.get("template")) or str(cfg.get("template", "0")) == "1"

    async def vm_and_config(node: str, vmid: int, digest: str | None) -> tuple[dict, dict]:
        g = await h.guest(node, vmid)
        cfg = await h.config(node, vmid)
        if is_template(g, cfg):
            raise WriteRefused(409, "template", "This is a template: its hardware is read-only. Deploy a VM from it "
                               "(Deploy from template) and change that VM instead.")
        if digest is not None and cfg.get("digest") and cfg.get("digest") != digest:
            raise WriteRefused(409, "conflict", CONFLICT, digest=cfg.get("digest"))
        return g, cfg

    def need_confirm(cfg: dict, given: str | None, why: str) -> None:
        name = cfg.get("name") or "VM"
        if given != name:
            raise WriteRefused(409, "confirm_mismatch", f"{why}: type the VM's current name ({name}) to confirm")

    async def storage_for_images(name: str, node: str) -> dict:
        storages = await client.get("/storage") or []
        st = next((x for x in storages if x.get("storage") == name), None)
        if st is None:
            raise WriteRefused(400, "bad_request", f"No storage {name}")
        if "images" not in str(st.get("content", "")).split(",") or st.get("disable"):
            raise WriteRefused(400, "bad_request", f"{name} does not hold VM disks")
        if st.get("nodes") and node not in str(st["nodes"]).split(","):
            raise WriteRefused(400, "bad_request", f"{name} is not available on {node}")
        return st

    async def node_info(node: str) -> dict:
        for n in await client.get("/nodes") or []:
            if n.get("node") == node:
                return n
        raise WriteRefused(409, "node_unknown", f"{node} is not in the node list")

    async def check_node_bounds(node: str, merged: dict, changed: set[str]) -> None:
        n = await node_info(node)
        if changed & {"cores", "sockets", "vcpus"}:
            total = int(merged.get("sockets") or 1) * int(merged.get("cores") or 1)
            if n.get("maxcpu") and total > int(n["maxcpu"]):
                raise WriteRefused(409, "over_node", f"{total} vCPUs (sockets × cores) is more than {node} has "
                                   f"({n['maxcpu']} CPUs)")
            if merged.get("vcpus") and int(merged["vcpus"]) > total:
                raise WriteRefused(400, "bad_request", f"vcpus ({merged['vcpus']}) cannot exceed sockets × cores ({total})")
        if changed & {"memory", "balloon"}:
            mem = int(parse_props(merged.get("memory"), "current").get("current") or 512)
            if n.get("maxmem") and mem * 2**20 > int(n["maxmem"]):
                raise WriteRefused(409, "over_node", f"{mem} MiB is more than {node}'s memory "
                                   f"({int(n['maxmem']) // 2**20} MiB)")
            if merged.get("balloon") not in (None, "") and int(merged["balloon"]) > mem:
                raise WriteRefused(400, "bad_request", "balloon (minimum memory) cannot exceed memory")

    async def check_choices(node: str, changes: dict, adds: list[NewDisk]) -> None:
        """Every choice against the node's live lists: bridges, mappings, CPU models and flags, machine types,
        storages, ISOs."""
        bridges = cpu_models = flags = machines = None
        mappings: dict[str, list] = {}
        isos: dict[str, set] = {}
        for key, m in changes.items():
            if isinstance(m, NetValue):
                if bridges is None:
                    bridges = {b.get("iface"): b for b in await client.get(f"/nodes/{node}/network", {"type": "any_bridge"}) or []}
                b = bridges.get(m.bridge)
                if b is None:
                    raise WriteRefused(400, "bad_request", f"{key}: there is no bridge {m.bridge} on {node}")
                if m.trunks and not b.get("bridge_vlan_aware"):
                    raise WriteRefused(400, "bad_request", f"{key}: trunks need a VLAN-aware bridge; {m.bridge} is not")
            elif isinstance(m, (HostpciValue, UsbValue)) and getattr(m, "mapping", None):
                kind = "pci" if isinstance(m, HostpciValue) else "usb"
                if kind not in mappings:
                    mappings[kind] = await client.get(f"/cluster/mapping/{kind}") or []
                entry = next((x for x in mappings[kind] if x.get("id") == m.mapping), None)
                if entry is None:
                    raise WriteRefused(400, "bad_request", f"{key}: no {kind.upper()} mapping {m.mapping}")
                if not any(parse_props(x, "node").get("node") == node for x in entry.get("map") or []):
                    raise WriteRefused(400, "bad_request", f"{key}: mapping {m.mapping} has no device on {node}")
            elif isinstance(m, CpuValue):
                if cpu_models is None:
                    cpu_models = {c.get("name") for c in await client.get(f"/nodes/{node}/capabilities/qemu/cpu") or []}
                if m.type not in cpu_models:
                    raise WriteRefused(400, "bad_request", f"cpu: {m.type} is not a CPU model on {node}")
                if m.flags:
                    if flags is None:
                        flags = {f.get("name") for f in await client.get(f"/nodes/{node}/capabilities/qemu/cpu-flags") or []}
                    bad = [f for f in m.flags if f[1:] not in flags]
                    if bad:
                        raise WriteRefused(400, "bad_request", f"cpu: flags not offered for VMs on {node}: {', '.join(bad)}")
            elif isinstance(m, MachineValue):
                if machines is None:
                    machines = {x.get("id") for x in await client.get(f"/nodes/{node}/capabilities/qemu/machines") or []}
                if m.type not in ("q35", "pc") and m.type not in machines:
                    raise WriteRefused(400, "bad_request", f"machine: {m.type} is not available on {node}")
            elif isinstance(m, CdromValue) and m.iso:
                st = ISO_VOLID_RE.fullmatch(m.iso)[1]
                if st not in isos:
                    storages = await client.get("/storage") or []
                    conf = next((x for x in storages if x.get("storage") == st), None)
                    if conf is None or "iso" not in str(conf.get("content", "")).split(",") or conf.get("disable") \
                            or (conf.get("nodes") and node not in str(conf["nodes"]).split(",")):
                        raise WriteRefused(400, "bad_request", f"{key}: {st} holds no ISOs on {node}")
                    isos[st] = {x.get("volid") for x in await client.get(f"/nodes/{node}/storage/{st}/content", {"content": "iso"}) or []}
                if m.iso not in isos[st]:
                    raise WriteRefused(400, "bad_request", f"{key}: {m.iso} is not on {st}")
            elif isinstance(m, (CloudinitDrive, EfiDisk, TpmState)):
                await storage_for_images(m.storage, node)
        for d in adds:
            await storage_for_images(d.storage, node)

    def merged_config(cfg: dict, changes: dict, params: dict, delete: list[str]) -> dict:
        out = {k: v for k, v in cfg.items() if k not in delete}
        out.update(params)
        return out

    @app.put("/api/v1/vms/{node}/{vmid}/hardware")
    async def hardware(request: Request, node: str, vmid: str, body: HardwareBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)
        await ask_for_cards(ctx, request, who, f"/nodes/{node}/qemu/{id_}", body)
        secrets = [v for k, v in body.changes.items() if k in WRITE_ONLY and isinstance(v, str)]

        async def run(rec):
            _g, cfg = await vm_and_config(node, id_, body.digest)
            # Per key: what the key holds now decides what may be written there.
            for key, m in body.changes.items():
                cur = cfg.get(key)
                if isinstance(m, DiskOptions):
                    if cur is None or disk_kind(cur) != "disk":
                        raise WriteRefused(409, "not_a_disk", f"{key} holds no disk to change; add disks with add_disks")
                elif isinstance(m, (CdromValue, CloudinitDrive)):
                    if cur is not None and disk_kind(cur) == "disk":
                        raise WriteRefused(409, "slot_in_use", f"{key} holds a disk: detach it first, or use a free slot")
                    if isinstance(m, CloudinitDrive) and any(disk_kind(v) == "cloudinit" for k, v in cfg.items()
                                                             if is_disk_key(k) and k != key):
                        raise WriteRefused(409, "slot_in_use", "The VM already has a cloud-init drive")
                elif isinstance(m, (EfiDisk, TpmState)) and cur is not None:
                    raise WriteRefused(409, "slot_in_use", f"{key} exists: remove it first to create a new one")
            for key in [*body.changes, *body.delete]:
                if key in cfg and is_raw_device(key, cfg[key]):
                    raise WriteRefused(409, "raw_device", RAW_DEVICE.format(key=key, host=parse_props(cfg[key], "host")["host"]))
            for key in body.delete:
                if key not in cfg:
                    raise WriteRefused(409, "conflict", f"{key} is not in the config (any more): reload", digest=cfg.get("digest"))
                if split_key(key) and split_key(key)[0] in DISK_BUSES and disk_kind(cfg[key]) == "disk":
                    raise WriteRefused(400, "bad_request", f"{key} holds a disk: detach it (it becomes unused) instead")
            await check_choices(node, body.changes, body.add_disks)

            params: dict[str, Any] = {k: to_param(k, m, cfg) for k, m in body.changes.items()}
            taken = {k for k in cfg if is_disk_key(k)} | set(params)
            added: dict[str, str] = {}
            for d in body.add_disks:
                key = _free_index(d.bus, taken)
                taken.add(key)
                params[key] = build_new_disk(d)
                added[key] = d.bus
            merged = merged_config(cfg, body.changes, params, body.delete)
            changed = set(body.changes) | set(body.delete)
            await check_node_bounds(node, merged, changed)
            # The boot order may name only devices the VM will have.
            if "boot" in body.changes:
                missing = [k for k in body.changes["boot"].order if k not in merged]
                if missing:
                    raise WriteRefused(400, "bad_request", f"boot order: {', '.join(missing)} not in the config")
            # Guard rails: the boot disk and the last NIC.
            bd = boot_disk(cfg)
            if bd and bd in body.delete:
                need_confirm(cfg, body.confirm, f"{bd} is the boot disk")
            if nets(cfg) and not nets(merged):
                need_confirm(cfg, body.confirm, "This removes the VM's last network device")

            if body.delete:
                params["delete"] = ",".join(body.delete)
            params["digest"] = body.digest
            try:
                upid = await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/config", params)
            except PveWriteRefused as e:
                if _is_digest_refusal(e):
                    raise WriteRefused(409, "conflict", CONFLICT) from None
                raise scrub(e, secrets) from None
            if upid is None:
                return 200, {"ok": True, "added": added}
            status, out = h.task_answer(upid, node)
            return status, {**out, "added": added}
        return await h.audited(request, who, h.target_of(node, id_), body.audit_params(), run, vmid=id_)

    def disk_path(disk: str, *, unused: bool = False) -> str:
        s = split_key(disk)
        ok = (s is not None and (s[0] in DISK_BUSES or (unused and s[0] == "unused"))) or disk in ("efidisk0", "tpmstate0")
        if not ok:
            raise WriteRefused(400, "bad_request", "not a disk key")
        return disk

    def existing_disk(cfg: dict, disk: str) -> str:
        cur = cfg.get(disk)
        if cur is None:
            raise WriteRefused(404, "not_found", f"{disk} is not in the config")
        if is_disk_key(disk) and disk not in ("efidisk0", "tpmstate0") and disk_kind(cur) != "disk":
            raise WriteRefused(409, "not_a_disk", f"{disk} is a CD/DVD drive, not a disk")
        return cur

    @app.put("/api/v1/vms/{node}/{vmid}/disks/{disk}/resize")
    async def resize(request: Request, node: str, vmid: str, disk: str, body: ResizeBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)
        disk = disk_path(disk)

        async def run(rec):
            _g, cfg = await vm_and_config(node, id_, body.digest)
            existing_disk(cfg, disk)
            params = {"disk": disk, "size": f"+{body.grow_gb}G", "digest": body.digest}
            try:
                upid = await ctx.ops.call(rec, "PUT", f"/nodes/{node}/qemu/{id_}/resize", params)
            except PveWriteRefused as e:
                if _is_digest_refusal(e):
                    raise WriteRefused(409, "conflict", CONFLICT) from None
                raise
            return h.task_answer(upid, node)
        return await h.audited(request, who, {**h.target_of(node, id_), "disk": disk}, body.model_dump(exclude_none=True), run, vmid=id_)

    @app.post("/api/v1/vms/{node}/{vmid}/disks/{disk}/move")
    async def move(request: Request, node: str, vmid: str, disk: str, body: MoveBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)
        disk = disk_path(disk, unused=True)

        async def run(rec):
            _g, cfg = await vm_and_config(node, id_, body.digest)
            cur = existing_disk(cfg, disk)
            if storage_of(cur) == body.storage:
                raise WriteRefused(400, "bad_request", f"{disk} is already on {body.storage}")
            await storage_for_images(body.storage, node)
            params = {"disk": disk, "storage": body.storage, "delete": body.delete_source, "format": body.format,
                      "digest": body.digest}
            return h.task_answer(await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/move_disk", params), node)
        return await h.audited(request, who, {**h.target_of(node, id_), "disk": disk}, body.model_dump(exclude_none=True), run, vmid=id_)

    @app.post("/api/v1/vms/{node}/{vmid}/disks/{disk}/detach")
    async def detach(request: Request, node: str, vmid: str, disk: str, body: DetachBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)
        disk = disk_path(disk)

        async def run(rec):
            _g, cfg = await vm_and_config(node, id_, body.digest)
            existing_disk(cfg, disk)
            if boot_disk(cfg) == disk:
                need_confirm(cfg, body.confirm, f"{disk} is the boot disk")
            params = {"delete": disk, "digest": body.digest}
            try:
                upid = await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/config", params)
            except PveWriteRefused as e:
                if _is_digest_refusal(e):
                    raise WriteRefused(409, "conflict", CONFLICT) from None
                raise
            return (200, {"ok": True}) if upid is None else h.task_answer(upid, node)
        return await h.audited(request, who, {**h.target_of(node, id_), "disk": disk}, body.model_dump(exclude_none=True), run, vmid=id_)

    @app.delete("/api/v1/vms/{node}/{vmid}/disks/{disk}")
    async def destroy(request: Request, node: str, vmid: str, disk: str, body: DestroyBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)
        s = split_key(disk)
        if s is None or s[0] != "unused":
            raise WriteRefused(400, "bad_request", "Only an unused disk (unusedN) can be destroyed: detach it first")

        async def run(rec):
            _g, cfg = await vm_and_config(node, id_, None)
            if disk not in cfg:
                raise WriteRefused(404, "not_found", f"{disk} is not in the config")
            if str(cfg.get("protection", "0")) == "1":
                raise WriteRefused(409, "protected", "Protection is on: turn it off in Options first")
            need_confirm(cfg, body.confirm, f"Destroying {disk} deletes its data")
            # apidoc unlink: "Unlink of unused[n] always cause physical removal."
            await ctx.ops.call(rec, "PUT", f"/nodes/{node}/qemu/{id_}/unlink", {"idlist": disk, "force": True})
            return 200, {"ok": True}
        return await h.audited(request, who, {**h.target_of(node, id_), "disk": disk}, body.model_dump(), run, vmid=id_)

    @app.post("/api/v1/vms/{node}/{vmid}/cloudinit/regenerate")
    async def regenerate(request: Request, node: str, vmid: str, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)

        async def run(rec):
            _g, cfg = await vm_and_config(node, id_, None)
            if not any(is_disk_key(k) and disk_kind(v) == "cloudinit" for k, v in cfg.items()):
                raise WriteRefused(409, "no_cloudinit", "The VM has no cloud-init drive")
            await ctx.ops.call(rec, "PUT", f"/nodes/{node}/qemu/{id_}/cloudinit", {})
            return 200, {"ok": True}
        return await h.audited(request, who, h.target_of(node, id_), {}, run, vmid=id_)

    @app.post("/api/v1/vms/{node}/{vmid}/pending/revert")
    async def revert(request: Request, node: str, vmid: str, body: RevertBody, who: Identity = Depends(h.write_gate)):
        node, id_ = h.path_vm(node, vmid)
        await ask_for_cards(ctx, request, who, f"/nodes/{node}/qemu/{id_}", body)

        async def run(rec):
            await vm_and_config(node, id_, None)
            pending = {p.get("key") for p in await client.get(f"/nodes/{node}/qemu/{id_}/pending") or []
                       if isinstance(p, dict) and ("pending" in p or p.get("delete"))}
            missing = [k for k in body.keys if k not in pending]
            if missing:
                raise WriteRefused(409, "not_pending", f"Nothing pending for {', '.join(missing)}")
            upid = await ctx.ops.call(rec, "POST", f"/nodes/{node}/qemu/{id_}/config", {"revert": ",".join(body.keys)})
            return (200, {"ok": True}) if upid is None else h.task_answer(upid, node)
        return await h.audited(request, who, h.target_of(node, id_), body.model_dump(), run, vmid=id_)


def sanitize_pending(rows: Any) -> list[dict]:
    """GET qemu/{vmid}/pending → rows for the UI. A write-only key's value is never returned: only whether one is
    set or pending."""
    out = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or not isinstance(r.get("key"), str):
            continue
        row = {k: r[k] for k in ("key", "value", "pending", "delete") if k in r}
        if is_sensitive(row["key"]):
            row = {"key": row["key"], "set": "value" in r, **({"pending_set": True} if "pending" in r else {}),
                   **({"delete": r["delete"]} if r.get("delete") else {})}
        out.append(row)
    return out
