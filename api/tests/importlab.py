# SPDX-License-Identifier: AGPL-3.0-or-later
"""Things to import on the mocked cluster: what Proxmox's list and `import-metadata` answer for them. The form of a real 9.3.1 answer, where the
numbers of an OVA are texts; every name, number and address is invented."""
from __future__ import annotations

import copy
import re

MIB, GIB = 2**20, 2**30
LOCAL = "local:import/"
ESX = "esx-lab:lab-dc/fast-ds/"


def ova(file: str, disks: dict[str, tuple[str, int | None]], *, warnings=(), net=None, **args) -> dict:
    return {"type": "vm", "source": "esxi",
            "create-args": {"name": "shop-app", "cores": "2", "sockets": "1", "memory": "2048", "ostype": "l26", "scsihw": "pvscsi", "boot": "order=scsi0", **args},
            "disks": {k: {"volid": f"{LOCAL}{file}/{inner}", **({} if size is None else {"size": str(size)})} for k, (inner, size) in disks.items()},
            "net": {"net0": {"model": "vmxnet3"}} if net is None else net,
            "warnings": [{"type": "ova-needs-extracting"}, *warnings]}


def esxi(folder: str, disks: dict[str, tuple[str, int | None]], *, warnings=(), **args) -> dict:
    return {"type": "vm", "source": "esxi",
            "create-args": {"name": "print-server", "cores": 4, "sockets": 1, "memory": 8192, "ostype": "win10", "bios": "ovmf", "scsihw": "pvscsi", **args},
            "disks": {k: {"volid": f"{ESX}{folder}/{inner}", "size": size} for k, (inner, size) in disks.items()},
            "net": {"net0": {"model": "e1000e", "macaddr": "00:50:56:0a:0b:0c"}}, "warnings": list(warnings)}


def real_esxi(name: str, size: int = 3 * GIB, **args) -> dict:
    """The form of a real answer for a VM of a host with ESXi 8: `efidisk0` is a number, `cores` is not there, `memory` is a text and `sockets` is not."""
    folder = f"{ESX}{name}/{name}"
    return {"create-args": {"bios": "ovmf", "boot": "order=scsi0", "memory": "512", "name": name.replace(" ", "-"), "ostype": "l26", "scsihw": "pvscsi", "sockets": 2,
                            "smbios1": "uuid=564d0000-0000-4000-8000-000000000001", **args},
            "disks": {"efidisk0": 1, "scsi0": {"size": size, "volid": f"{folder}.vmdk"}}, "net": {"net0": {"model": "vmxnet3"}},
            "source": "esxi", "type": "vm", "warnings": [{"key": "bios", "type": "efi-state-lost", "value": "ovmf"}]}


EFI_LOST = {"type": "efi-state-lost", "key": "bios", "value": "ovmf"}
LONG = "x" * 5000
# volume ID -> (size in the list, the description or an HTTP status)
THINGS: dict[str, tuple[int, object]] = {
    LOCAL + "one-disk.ova": (700 * MIB, ova("one-disk.ova", {"scsi0": ("one-disk-disk1.vmdk", 16 * GIB)})),
    LOCAL + "two-disks.ova": (900 * MIB, ova("two-disks.ova", {"scsi1": ("data disk 2.vmdk", 40 * GIB), "scsi0": ("system.vmdk", 20 * GIB)},
                                             net={"net1": {"model": "e1000"}, "net0": {"model": "vmxnet3", "macaddr": "00:50:56:01:02:03"}})),
    LOCAL + "efi.ova": (800 * MIB, ova("efi.ova", {"scsi0": ("efi.vmdk", 32 * GIB)}, warnings=[EFI_LOST], bios="ovmf", ostype="win11", name="Desk 7.acme.example")),
    LOCAL + "no-disk.ova": (10 * MIB, ova("no-disk.ova", {})),
    LOCAL + "hostile.ova": (5 * MIB, {
        "type": "vm", "source": "esxi", "digest": "secret-looking",
        "create-args": {"name": "bad\x1b[31m\nname,start=1", "cores": "9999", "sockets": "2 ", "memory": "-5", "ostype": "l26,args=-S", "bios": "uefi", "scsihw": LONG,
                        "args": "-monitor stdio", "hookscript": "local:snippets/x.pl", "hostpci0": "0000:01:00.0", "boot": "order=" + LONG},
        "disks": {"scsi0": {"volid": f"{LOCAL}hostile.ova/ok.vmdk", "size": "1073741824"},
                  "scsi1": {"volid": f"{LOCAL}hostile.ova/a.vmdk,format=raw", "size": "1"},
                  "scsi2": {"volid": f"{LOCAL}hostile.ova/../other.ova/a.vmdk", "size": "1"},
                  "scsi3": {"volid": "san-vm:vm-214-disk-0", "size": "1"},
                  "scsi4": {"volid": f"{LOCAL}hostile.ova/a\n.vmdk", "size": "1"},
                  "scsi5": {"volid": f"{LOCAL}hostile.ova/{LONG}.vmdk", "size": "1"},
                  "scsi6": {"volid": "/etc/shadow", "size": "1"},
                  "scsi7": {"volid": f"{LOCAL}hostile.ova/sub/a.vmdk", "size": "1"},
                  "scsi8": {"volid": ["x"]},
                  "nvme0,x=1": {"volid": f"{LOCAL}hostile.ova/n.vmdk"},
                  "sata0": {"volid": f"{LOCAL}hostile.ova/big.vmdk", "size": "99999999999999999999"}},
        "net": {"net0": {"model": "virtio,bridge=vmbr9", "macaddr": "01:00:5e:00:00:01"}, "net9,x": {"model": "e1000"}, "net1": "junk"},
        "warnings": [{"type": "brand-new", "key": "\u202ekey", "value": LONG}, {"type": ["x"]}, "junk", {}]}),
    LOCAL + "damaged.ova": (3 * MIB, 500),
    LOCAL + "lonely.ovf": (9000, 500),
    LOCAL + "disk.vmdk": (300 * MIB, 500),  # "invalid format": a plain disk image has no description
    LOCAL + "disk.raw": (4 * GIB, 500),
    LOCAL + "two..dots.ova": (MIB, 500),
    ESX + "print server/print server.vmx": (0, esxi("print server", {"scsi0": ("print server.vmdk", 60 * GIB)}, warnings=[EFI_LOST])),
    ESX + "busy/busy.vmx": (0, esxi("busy", {"scsi0": ("busy.vmdk", 60 * GIB)}, warnings=[{"type": "guest-is-running"}, {"type": "cdrom-image-ignored", "key": "sata0", "value": "tools.iso"}],
                                    name="busy", bios="seabios")),
}


class Lab:
    """`upstream.override` for the tests; `things` and `images` can be changed."""

    def __init__(self):
        self.things = copy.deepcopy(THINGS)
        self.images = [{"storage": "san-vm", "type": "lvm", "content": "rootdir,images", "active": 1, "enabled": 1, "shared": 1, "avail": 500 * GIB},
                       {"storage": "files-smb", "type": "cifs", "content": "images", "active": 1, "enabled": 1, "shared": 1, "avail": 200 * GIB}]
        self.asked: list[str] = []  # the volumes whose description was read
        self.content_status = 200
        self.esxi_cfg = {"storage": "esx-lab", "type": "esxi", "content": "import", "server": "10.20.0.90", "username": "importer"}

    def row(self, volid: str) -> dict:
        size = self.things[volid][0]
        return {"volid": volid, "content": "import", "format": volid.rsplit(".", 1)[-1], "size": size, "ctime": 1_791_000_000}

    def __call__(self, path: str, params: dict):
        from tests import pvemock
        if path == "/storage":
            return 200, {"data": [*pvemock.load("storage_cfg"), self.esxi_cfg]}
        if m := re.fullmatch(r"/nodes/node\d/storage/([\w-]+)/content", path):
            if params.get("content") != "import":
                return None
            if self.content_status != 200:
                return self.content_status, {"data": None}
            return 200, {"data": [self.row(v) for v in self.things if v.startswith(m[1] + ":")]}
        if m := re.fullmatch(r"/nodes/node\d/storage/([\w-]+)/import-metadata", path):
            self.asked.append(f"{m[1]}:{params['volume']}")
            got = self.things[self.asked[-1]][1]
            return (got, {"data": None, "message": "invalid format\n"}) if isinstance(got, int) else (200, {"data": got})
        if re.fullmatch(r"/nodes/node\d/storage", path) and params.get("content") == "images":
            return 200, {"data": self.images}
        return None
