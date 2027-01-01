# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 §4 and §5: storage content (ISOs, container templates, backups) and restore.

Reads (read token; backups with the ops token, see below):
    GET /api/v1/nodes/{node}/storage/{storage}/content?content=iso|vztmpl|backup|import[&vmid=]
    GET /api/v1/vms/{node}/{vmid}/backups              the VM's backups on every backup location the node can see

`import` is what a VM can be made from: files in a storage's `import` folder, and the VMs of an ESXi host that is a storage
of type esxi. Both come from outside, so a row is made of checked parts only (import_rows).

On a cluster where each person signs in to Proxmox, app/backuplists.py reads the backups instead, for the person who asks: `unread` says what was not shown.

Backups (UI-02b): Proxmox lists a backup volume only to a token with VM.Backup and
Datastore.AllocateSpace, which PVEAuditor (the read token) lacks: it sees none. So the content=backup GETs, and only
they, are made with the ops token: read only, never audited as writes, cached 60 s and single-flight. Without an ops
token they fall back to the read token and say why the list is empty.
Storages of the same type, server, datastore and namespace (say one with and one without an
encryption key) are one backup location: each snapshot is listed once, "via" each of them. An encrypted snapshot is
restored through a storage of its location that has an encryption key configured (the storage config's
`encryption-key` is present: read with the read token, only its presence is used, the key is never shown).
Writes (admin, audited, ops token):
    POST   /api/v1/nodes/{node}/storage/{storage}/upload?content=&filename=[&checksum=&checksum_algorithm=]
           the request body is the file itself (Content-Length required, 16 GiB at most). It is streamed to
           storage/{s}/upload as multipart, chunk by chunk: the API holds a few hundred KB at a time, never the file.
    POST   /api/v1/nodes/{node}/storage/{storage}/download-url   https only; a checksum is required for ISOs and import files
    DELETE /api/v1/nodes/{node}/storage/{storage}/content        {volume, confirm}: ISOs, templates and import files only (never a
           VM of an ESXi host, and nothing is written to such a storage), the file name typed to confirm (Datastore.Allocate,
           which the script grants only on ISO/template storages)
    POST   /api/v1/vms/{node}/restore                            POST nodes/{node}/qemu with `archive`

Restore: to a new VM id (the default) or over an existing VM (`overwrite`, force=1), which needs the VM's name typed
and is refused while the VM runs or is protected. `unique` is on by default (new MAC addresses).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Literal
from urllib.parse import quote, urlsplit

from fastapi import Depends, FastAPI, Request
from pydantic import Field, field_validator, model_validator
from starlette.requests import ClientDisconnect

from .auth import Identity
from .cache import Result
from .inputs import text_problem
from .pve import PveError, PveHttpError, PveNoAnswer
from .pve_ops import UploadIncomplete
from .writes import STORAGE_ID_RE, Strict, WriteRefused

UPLOAD_MAX = 16 * 2**30
CONTENT_TYPES = ("iso", "vztmpl", "backup", "import")
FILE_RE = {
    "iso": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(iso|img)\Z"),
    "vztmpl": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(tar\.gz|tar\.xz|tar\.zst|tgz)\Z"),
    # Proxmox's characters for an import file, and at most 250 of them (an .ovf is only a description: not on its own)
    "import": re.compile(r"^(?=.{1,250}\Z)(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._+=-]*\.(ova|qcow2|raw|vmdk)\Z"),
}
FILE_RULE = {
    "iso": "letters, digits, . _ + -, ending in .iso or .img",
    "vztmpl": "letters, digits, . _ + -, ending in .tar.gz, .tar.xz, .tar.zst or .tgz",
    "import": "at most 250 letters, digits, . _ + = -, ending in .ova, .qcow2, .raw or .vmdk",
}
# The file name of a download is part of its task's ID, where pve.UPID allows only these: with another name the download would run,
# and nobody could follow it.
TASK_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
CHECKSUM_LEN = {"md5": 32, "sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96, "sha512": 128}
HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}\Z")
# A backup volume: file backups (vzdump-qemu-…) or PBS snapshots (backup/vm/<id>/<time>).
BACKUP_VOLID_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]):backup/([A-Za-z0-9._:+/-]{1,240})\Z")
TEMPLATE_VOLID_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]):(iso|vztmpl)/([A-Za-z0-9][A-Za-z0-9._+-]{0,250})\Z")
# What a storage lists as `import`, after "<storage>:": a file (Proxmox's own characters for its name), or a VM of an ESXi host as
# <datacenter>/<datastore>/<path>.vmx, where every part may have spaces and other letters.
IMPORT_FILE_RE = re.compile(r"^import/([A-Za-z0-9._+=-]{1,250}\.(ova|ovf|qcow2|raw|vmdk))\Z", re.IGNORECASE | re.ASCII)
IMPORT_VM_RE = re.compile(r"^[^/]+/[^/]+/(?:[^/]+/)*([^/]+)\.vmx\Z", re.IGNORECASE)
IMPORT_VOLID_MAX = 1024
# The import files that can be deleted: also one that somebody put there with another first character.
IMPORT_VOLID_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]):(import)/([A-Za-z0-9._+=-]{1,250}\.(?:ova|qcow2|raw|vmdk))\Z")
CONTENT_KEYS = ("volid", "format", "size", "ctime", "content", "vmid", "notes", "protected", "subtype", "encrypted")
URL_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z")
URL_RE = re.compile(r"^https://[!#-~]{1,2040}\Z")  # printable ASCII, no space, quote or control character
LOCAL_SUFFIXES = (".local", ".lan", ".internal", ".home.arpa", ".localdomain", ".localhost", ".invalid", ".test")


NUMERIC_LABEL_RE = re.compile(r"^(?:[0-9]+|0[xX][0-9A-Fa-f]*)\Z")  # a part inet_aton reads as a number


def inet_aton(host: str) -> ipaddress.IPv4Address | None:
    """The IPv4 address glibc's inet_aton (and so getaddrinfo, which wget, curl and LWP use on the node) reads in
    `host`, or None. Like glibc: 1 to 4 dot-separated parts; each decimal, octal with a leading 0, or hex with 0x
    (0x needs a digit); the last part fills the remaining bytes (a.b.c.d, a.b.c with c ≤ 0xffff, a.b with b ≤ 0xffffff,
    a ≤ 0xffffffff). So 127.1, 10.1, 10.20.22, 0x7f.0.0.1, 10.024.0.026 and 169082902 are all addresses."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for p in parts:
        if not NUMERIC_LABEL_RE.fullmatch(p):
            return None
        if p[:2] in ("0x", "0X"):
            if len(p) == 2:
                return None
            n = int(p[2:], 16)
        elif len(p) > 1 and p[0] == "0":
            if not set(p) <= set("01234567"):
                return None
            n = int(p, 8)
        else:
            n = int(p)
        nums.append(n)
    *head, last = nums
    if any(n > 255 for n in head) or last >= 1 << (8 * (4 - len(head))):
        return None
    value = 0
    for n in head:
        value = value << 8 | n
    return ipaddress.IPv4Address(value << (8 * (4 - len(head))) | last)


def _refuse_address(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    mapped = getattr(addr, "ipv4_mapped", None)
    for a in (addr, mapped) if mapped else (addr,):
        if (not a.is_global or a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
                or a.is_unspecified or a in ipaddress.ip_network("100.64.0.0/10")):
            raise ValueError("a private, loopback, link-local, shared (CGNAT), multicast or reserved address is not allowed")


def check_url(url: str) -> str:
    """download-url's `url`: https only, a public-looking host name or address, no credentials. Proxmox fetches it
    from the node (apidoc: it "allows one to probe the (local!) host network"), so LAN addresses and names are refused.

    The host is read the way the node's resolver will read it (review M1): any host made only of numeric parts
    (decimal, octal, 0x hex) is an IPv4 address to glibc, so it must be a canonical dotted quad (192.0.2.1, not 127.1,
    0x7f.0.0.1, 10.024.0.026 or 169082902) and a public one. A name whose last label is numeric is refused too
    (no top-level domain is). A public name that resolves to a LAN address cannot be caught here; see the report."""
    if not URL_RE.fullmatch(url):
        raise ValueError("an https:// URL of printable characters, without spaces")
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None or "@" in u.netloc:
        raise ValueError("https://host/path only, no user name or password")
    host = u.hostname.rstrip(".").lower()
    if host.startswith("[") or ":" in host:
        try:
            addr6 = ipaddress.IPv6Address(host.strip("[]"))
        except ValueError:
            raise ValueError("not a valid IPv6 address") from None
        _refuse_address(addr6)
    elif all(NUMERIC_LABEL_RE.fullmatch(p) for p in host.split(".")):
        addr4 = inet_aton(host)
        if addr4 is None or str(addr4) != host:
            raise ValueError("a numeric host must be a plain dotted-quad IPv4 address (like 192.0.2.10)")
        _refuse_address(addr4)
    elif (not URL_HOST_RE.fullmatch(host) or host == "localhost" or host.endswith(LOCAL_SUFFIXES)
          or NUMERIC_LABEL_RE.fullmatch(host.rsplit(".", 1)[-1])):
        raise ValueError("the host must be a public DNS name")
    if u.port is not None and u.port != 443 and not 1024 <= u.port <= 65535:
        raise ValueError("port 443 or a port above 1023")
    return url


def check_checksum(algorithm: str | None, checksum: str | None, required: bool) -> None:
    if (algorithm is None) != (checksum is None):
        raise ValueError("checksum and checksum_algorithm go together")
    if algorithm is None:
        if required:
            raise ValueError("an ISO or an import file downloaded from a URL needs its checksum")
        return
    if algorithm not in CHECKSUM_LEN:
        raise ValueError("checksum_algorithm is md5, sha1, sha224, sha256, sha384 or sha512")
    if not HEX_RE.fullmatch(checksum) or len(checksum) != CHECKSUM_LEN[algorithm]:
        raise ValueError(f"a {algorithm} checksum is {CHECKSUM_LEN[algorithm]} hex digits")


class DownloadBody(Strict):
    """POST storage/{s}/download-url: url (https), filename, content iso|vztmpl|import, checksum + checksum-algorithm.
    verify-certificates is never sent (Proxmox's default, 1) and compression is not offered."""
    url: str = Field(min_length=12, max_length=2048)
    filename: str = Field(min_length=5, max_length=255)
    content: Literal["iso", "vztmpl", "import"]
    checksum: str | None = Field(default=None, max_length=128)
    checksum_algorithm: Literal["md5", "sha1", "sha224", "sha256", "sha384", "sha512"] | None = None

    @field_validator("url")
    @classmethod
    def _url(cls, v):
        return check_url(v)

    @model_validator(mode="after")
    def _rest(self):
        if not FILE_RE[self.content].fullmatch(self.filename):
            raise ValueError(f"filename: {FILE_RULE[self.content]}")
        if self.content == "import" and not TASK_NAME_RE.fullmatch(self.filename):
            raise ValueError("filename: for a download at most 64 letters, digits, . _ -, without + and =: choose another name, it does not have to be the one in the URL")
        check_checksum(self.checksum_algorithm, self.checksum, required=self.content != "vztmpl")
        return self


class DeleteContentBody(Strict):
    """DELETE storage/{s}/content/{volume}: an ISO, a template or an import file, with its file name typed to confirm."""
    volume: str = Field(min_length=5, max_length=320)
    confirm: str | None = Field(default=None, min_length=1, max_length=255)


class RestoreBody(Strict):
    """POST nodes/{node}/qemu with archive (maxLength 255), vmid (pve-vmid), storage, unique, start, force."""
    archive: str = Field(min_length=10, max_length=255)
    vmid: int = Field(ge=100, le=999_999_999)
    storage: str | None = Field(default=None, min_length=2, max_length=64)
    unique: bool = True
    start: bool = False
    overwrite: bool = False
    confirm: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("archive")
    @classmethod
    def _archive(cls, v):
        m = BACKUP_VOLID_RE.fullmatch(v)
        if not m or ".." in v:
            raise ValueError("a backup volume ID (storage:backup/…)")
        return v

    @field_validator("storage")
    @classmethod
    def _storage(cls, v):
        if v is not None and not STORAGE_ID_RE.fullmatch(v):
            raise ValueError("not a storage ID")
        return v


def shape_content(rows) -> list[dict]:
    out = []
    for x in rows or []:
        if not isinstance(x, dict):
            continue
        row = {k: x.get(k) for k in CONTENT_KEYS if k in x}
        if isinstance(x.get("verification"), dict):
            row["verification"] = x["verification"].get("state")
        if "encrypted" in row:
            row["encrypted"] = bool(row["encrypted"])
        if "size" not in row and isinstance(x.get("approximate-size"), int):
            row["size"] = x["approximate-size"]
        out.append(row)
    return sorted(out, key=lambda r: (-(r.get("ctime") or 0), str(r.get("volid"))))


def _count(v) -> int | None:
    """A size or a time from Proxmox, which sends some numbers as text. None when it is not one a browser can hold."""
    if isinstance(v, bool) or not isinstance(v, (int, str)) or not re.fullmatch(r"[0-9]{1,16}", str(v), re.ASCII):
        return None
    return n if (n := int(v)) < 2**53 else None


def import_rows(rows, storage: str) -> list[dict]:
    """content=import: volid, name, format, size (0: not known), ctime. A row whose volume ID is not one of the two forms, or
    is of another storage, is left out: its ID could not be used, and a shortened one would name something else."""
    out = []
    for x in rows if isinstance(rows, list) else []:
        volid = x.get("volid") if isinstance(x, dict) else None
        if (not isinstance(volid, str) or len(volid) > IMPORT_VOLID_MAX or not volid.startswith(f"{storage}:")
                or text_problem(volid)):
            continue
        rest = volid[len(storage) + 1:]
        if any(part in (".", "..") for part in rest.split("/")):
            continue
        if m := IMPORT_FILE_RE.fullmatch(rest):
            name, fmt = m[1], m[2].lower()
        elif m := IMPORT_VM_RE.fullmatch(rest):
            given = x.get("name")
            name = given if isinstance(given, str) and given.strip() and not text_problem(given) else m[1]
            name, fmt = name[:128], "vmx"
        else:
            continue
        out.append({"volid": volid, "name": name, "format": fmt, "size": _count(x.get("size")) or 0, "ctime": _count(x.get("ctime"))})
    return sorted(out, key=lambda r: (-(r["ctime"] or 0), r["name"], r["volid"]))


def backup_location_id(st: dict) -> tuple:
    """Storages that reach the same backups: PBS by server, port, datastore and namespace; anything else is itself."""
    if st.get("type") == "pbs":
        return ("pbs", str(st.get("server", "")).lower(), str(st.get("port") or 8007), str(st.get("datastore", "")),
                str(st.get("namespace") or ""))
    return ("storage", st.get("storage"))


def backup_locations(storages: list[dict], named: tuple[tuple[str, tuple[str, ...]], ...] = ()) -> list[dict]:
    """The backup storages grouped by location, in config order. `decrypts`: the location's storages with an
    encryption key configured (only whether the config has `encryption-key`; its value is never read out).
    `named` is site.json's backup_locations: PBS storages the site says reach the same datastore although their config
    spells the server differently (a name and an address, say). It never groups anything but PBS storages."""
    site_of = {sid: name for name, sids in named for sid in sids}
    out: dict[tuple, dict] = {}
    for st in storages:
        name = site_of.get(st.get("storage")) if st.get("type") == "pbs" else None
        lid = ("site", name) if name else backup_location_id(st)
        loc = out.setdefault(lid, {"id": lid, "type": st.get("type"), "storages": [], "decrypts": [],
                                   **({"server": st.get("server"), "datastore": st.get("datastore"),
                                       "namespace": st.get("namespace") or None} if st.get("type") == "pbs" else {})})
        loc["storages"].append(st["storage"])
        if st.get("encryption-key"):
            loc["decrypts"].append(st["storage"])
    return list(out.values())


def one_backup(r: dict, loc: dict, prefer: str | None = None) -> dict:
    """One snapshot of a location: the storage to restore through (an encrypted one: a storage with the key; else
    `prefer` or the first), with every storage it is reachable via."""
    rest = str(r.get("volid", "")).split(":", 1)[1]
    names = loc["storages"]
    enc = bool(r.get("encrypted"))
    if enc and loc["decrypts"]:
        via = prefer if prefer in loc["decrypts"] else loc["decrypts"][0]
    else:
        via = prefer if prefer in names else names[0]
    return {**r, "encrypted": enc, "volid": f"{via}:{rest}", "storage": via, "storages": list(names),
            "decrypts": list(loc["decrypts"]) if enc else [], "volids": {n: f"{n}:{rest}" for n in names},
            "pbs": loc.get("type") == "pbs"}


def backup_guest(volid: str) -> tuple[str, int] | None:
    """(qemu or lxc, VMID) of the guest a backup is of, from its volume ID."""
    m = re.search(r"(?:backup/(vm|ct)/|vzdump-(qemu|lxc)-)([0-9]{3,9})(?:[/-]|\Z)", volid)
    return ("lxc" if "ct" in m.groups() or "lxc" in m.groups() else "qemu", int(m[3])) if m else None


def of_container(volid: str) -> bool:
    """A container's backup: by its place on a backup server or its file name, also when the ID in it cannot be read."""
    rest = volid.partition(":")[2].removeprefix("backup/")
    return rest.startswith("ct/") or "vzdump-lxc-" in rest


def backup_vmid(volid: str) -> int | None:
    guest = backup_guest(volid)
    return guest[1] if guest else None


def register(app: FastAPI, o) -> None:
    from . import backuplists  # it uses what is here
    kit = o.kit
    client = o.client
    lists = kit.ctx.lists

    async def check_node(node: str) -> str:
        await o.ensure_nodes()
        return o.node(node)

    async def list_content(node: str, storage: str, content: str, vmid: int | None = None) -> list[dict]:
        params = {"content": content}
        if vmid is not None:
            params["vmid"] = str(vmid)
        path = f"/nodes/{node}/storage/{storage}/content"
        if content == "import":  # an ESXi host that is off fails or holds this read: that says nothing about the cluster
            try:
                return import_rows(await client.node_get(path, params) or [], storage)
            except (PveNoAnswer, PveHttpError) as e:
                if isinstance(e, PveHttpError) and e.status != 500:
                    raise
                raise WriteRefused(502, "pve_error", f"{storage} did not answer. If it is an ESXi host, check that it is on and that {node} reaches it") from None
        rows = await client.get(path, params) or []
        # only volumes of this storage (as VM-01's isos route since PROV-01's L2)
        return shape_content([r for r in rows if isinstance(r, dict) and str(r.get("volid", "")).startswith(f"{storage}:")])

    @app.get("/api/v1/nodes/{node}/storage/{storage}/content")
    async def content_list(request: Request, node: str, storage: str, content: str = "iso", vmid: str | None = None):
        node = await check_node(node)
        if content not in CONTENT_TYPES:
            raise WriteRefused(400, "bad_request", "content is iso, vztmpl, backup or import")
        id_ = kit.ctx.check_vmid(vmid) if vmid is not None else None
        st = await o.storage_on(node, storage, content)
        if content == "backup":
            # with the ops token (see the module docstring); the other storages of its location are named on each row
            loc = next((x for x in backup_locations(await backup_storages(node), o.settings.site.backup_locations) if storage in x["storages"]), None)
            r, unread = await listed(request, node, st, id_)
            # each row stays this storage's volume; `restore_via` is where a restore of it would read it through
            rows = [{**(b := one_backup(x, loc, prefer=storage)), "volid": x["volid"], "storage": storage,
                     "restore_via": b["storage"]} for x in r.value] if loc else r.value
            return {**o.envelope(Result(rows, r.fetched_at, r.stale, r.hit)), **({"unread": unread} if lists else {})}
        key = f"content:{node}:{storage}:{content}:{id_ or ''}"
        return o.envelope(await o.cached(key, 15, lambda: list_content(node, storage, content, id_)))

    async def backup_storages(node: str) -> list[dict]:
        return [s for s in await o.storages() if "backup" in str(s.get("content", "")).split(",") and not s.get("disable")
                and (not s.get("nodes") or node in str(s["nodes"]).split(","))]

    async def local_elsewhere(node: str) -> list[dict]:
        """BKP-01: the backup storages other nodes have for themselves. What a guest left there before it moved is not in
        this node's listing; the Backups page has it."""
        out = []
        for s in await o.storages():
            if "backup" not in str(s.get("content", "")).split(",") or s.get("disable") or s.get("shared") or s.get("type") == "pbs":
                continue
            on = str(s["nodes"]).split(",") if s.get("nodes") else sorted(o.known_nodes)
            if others := [n for n in on if n != node]:
                out.append({"storage": s["storage"], "nodes": others})
        return out

    async def listed(request: Request, node: str, st: dict, vmid: int | None) -> tuple[Result, list[dict]]:
        """(the backups on a storage, what of them this person does not see)."""
        if lists is None:
            return await cached_backups(node, st["storage"], vmid), []
        try:
            r, state = await lists.read(await lists.signins.asking(kit.identity(request), kit.ctx.cluster_id), node, st, vmid)
        except backuplists.ServerUnread as e:
            raise WriteRefused(502, "backup_server", f"{st['storage']} could not be read: {e}") from None
        unread = [backuplists.entry(st["storage"], state)] if state else []
        return (Result([], kit.ctx.wall(), False, False) if r is None else Result(ours(r.value, st["storage"]), r.fetched_at, r.stale, r.hit)), unread

    def ours(rows: list, storage: str) -> list[dict]:
        return shape_content([r for r in rows if isinstance(r, dict) and str(r.get("volid", "")).startswith(f"{storage}:")])

    async def read_backups(node: str, storage: str, vmid: int | None = None, rec=None) -> list[dict]:
        """content=backup of one storage, with the ops token (read only, not audited); the read token without one. `rec`: a restore's, which on a cluster where
        each person signs in to Proxmox reads it with the ticket of the one who restores."""
        if o.ops is not None:
            rows = await o.ops.backup_content(node, storage, vmid, rec if lists else None) or []
        else:
            params = {"content": "backup", **({"vmid": str(vmid)} if vmid is not None else {})}
            rows = await client.get(f"/nodes/{node}/storage/{storage}/content", params) or []
        return ours(rows, storage)

    async def cached_backups(node: str, storage: str, vmid: int | None = None) -> Result:
        return await o.cached(f"backups:{node}:{storage}:{vmid or ''}", 60, lambda: read_backups(node, storage, vmid))

    def listed_with() -> dict:
        if lists is not None:
            return {"listed_with": "person", "note": None}
        if o.ops is not None:
            return {"listed_with": "ops", "note": None}
        return {"listed_with": "read", "note": "Backups are listed with the ops token, which is not installed: Proxmox "
                                              "shows backup volumes only to a token with VM.Backup and "
                                              "Datastore.AllocateSpace, which the read token (PVEAuditor) lacks."}

    @app.get("/api/v1/vms/{node}/{vmid}/backups")
    async def vm_backups(request: Request, node: str, vmid: str):
        node, id_ = await check_node(node), kit.ctx.check_vmid(vmid)
        # LXC-01: an ID can have been a container's and be a VM's now, or the reverse. Only the backups of the guest's own kind are
        # its own. When the kind is not known (no guest has the ID, or the list of guests cannot be read), both kinds are listed, each
        # row with its `subtype`, and `errors` says so.
        kind, errors = None, []
        try:
            res = (await o.cached("resources", 5, lambda: client.get("/cluster/resources"))).value or []
            kind = next((r["type"] for r in res if r.get("vmid") == id_ and r.get("type") in ("qemu", "lxc")), None)
            why = "GuestNotListed"
        except PveError as e:
            why = type(e).__name__
        if kind is None:
            errors.append({"storage": "guest list", "error": why})  # the UI prints `storage`; no storage's name has a space
        kinds = ("qemu", "lxc") if kind is None else (kind,)
        out, oldest, stale, hit = [], None, False, True
        storages = await backup_storages(node)
        locs, by, unread = backup_locations(storages, o.settings.site.backup_locations), {s["storage"]: s for s in storages}, []
        for loc in locs:
            got = None
            if lists is not None:  # the one that a backup server set up here is known by comes first
                loc["storages"].sort(key=lambda name: lists.server(by[name]) is None)
            for name in loc["storages"]:  # one read per location: the same snapshots are behind each storage
                try:
                    got, more = await listed(request, node, by[name], id_)
                    unread += more
                    break
                except WriteRefused as e:
                    errors.append({"storage": name, "error": e.detail})
                except PveError as e:
                    errors.append({"storage": name, "error": backuplists.of(e)})
            if got is None or any(u["state"] == backuplists.SIGN_IN for u in more):
                continue
            oldest = got.fetched_at if oldest is None else min(oldest, got.fetched_at)
            stale, hit = stale or got.stale, hit and got.hit
            for r in got.value:
                of = backup_guest(str(r.get("volid")))
                if of and of[0] in kinds and of[1] == id_:
                    out.append(row := one_backup(r, loc))
                    row.setdefault("subtype", of[0])
        body = {"backups": sorted(out, key=lambda r: (-(r.get("ctime") or 0), r["volid"])), "errors": errors,
                "locations": [{k: v for k, v in loc.items() if k != "id"} for loc in locs],
                "elsewhere": await local_elsewhere(node), **listed_with(), **({"unread": unread} if lists else {})}
        return o.envelope(Result(body, oldest if oldest is not None else kit.ctx.wall(), stale, hit))

    def done(node: str | None = None) -> None:
        o.invalidate("content", "backups", "storage_cfg", "live")
        # BKP-01: the Backups page and the cluster tile read their own listing
        kit.ctx.cache.invalidate(lambda k: k.startswith(("storage:", "view:backups")) or k == "view:overview")

    async def takes_files(node: str, storage: str, content: str) -> None:
        """storage_on, and not an ESXi host: that one holds `import` too, but Proxmox only reads from it."""
        if (await o.storage_on(node, storage, content)).get("type") == "esxi":
            raise WriteRefused(400, "bad_request", f"{storage} is an ESXi host: Proxmox only reads from it. Use a storage that holds files")

    async def exists(node: str, storage: str, content: str, name: str) -> bool:
        return any(str(r.get("volid")) == f"{storage}:{content}/{name}" for r in await list_content(node, storage, content))

    # ---- upload: the body is the file ----

    @app.post("/api/v1/nodes/{node}/storage/{storage}/upload")
    async def upload(request: Request, node: str, storage: str, content: str = "", filename: str = "",
                     checksum: str | None = None, checksum_algorithm: str | None = None,
                     who: Identity = Depends(kit.write_gate)):
        node = await check_node(node)
        if content not in FILE_RE:
            raise WriteRefused(400, "bad_request", "content is iso, vztmpl or import")
        if not FILE_RE[content].fullmatch(filename):
            raise WriteRefused(400, "bad_request", f"filename: {FILE_RULE[content]}")
        try:
            check_checksum(checksum_algorithm, checksum, required=False)
        except ValueError as e:
            raise WriteRefused(400, "bad_request", str(e)) from None
        if "transfer-encoding" in request.headers:
            raise WriteRefused(411, "length_required", "Send the file with a Content-Length")
        try:
            length = int(request.headers.get("content-length") or "0")
        except ValueError:
            length = 0
        if not 0 < length <= UPLOAD_MAX:
            raise WriteRefused(413 if length > UPLOAD_MAX else 400, "bad_request", "An upload is 1 byte to 16 GiB")
        if not STORAGE_ID_RE.fullmatch(storage):
            raise WriteRefused(400, "bad_request", "not a storage ID")
        params = {"content": content, "filename": filename, "size": length}
        if checksum:
            params.update(checksum=checksum.lower(), checksum_algorithm=checksum_algorithm)

        async def source():
            try:
                async for chunk in request.stream():
                    if chunk:
                        yield chunk
            except ClientDisconnect:
                raise ValueError("the browser went away") from None

        async def run(rec):
            await takes_files(node, storage, content)
            if await exists(node, storage, content, filename):
                raise WriteRefused(409, "exists", f"{storage} already has {filename}: delete it first or pick another name")
            fields = {"content": content}
            if checksum:
                fields.update({"checksum-algorithm": checksum_algorithm, "checksum": checksum.lower()})
            prefer = await o.node_endpoint(node, required=False)
            try:
                upid = await o.ops.upload(rec, f"/nodes/{node}/storage/{storage}/upload", fields, filename, length,
                                          source(), prefer=prefer)
            except UploadIncomplete:
                raise WriteRefused(400, "upload_incomplete", "The upload ended before the last byte; Proxmox keeps "
                                                             "nothing of a partial upload") from None
            return kit.task_answer(upid, node)
        out = await kit.audited(request, who, {"node": node, "storage": storage}, params, run)
        done()
        return out

    @app.post("/api/v1/nodes/{node}/storage/{storage}/download-url")
    async def download_url(request: Request, node: str, storage: str, body: DownloadBody,
                           who: Identity = Depends(kit.write_gate)):
        node = await check_node(node)

        async def run(rec):
            await takes_files(node, storage, body.content)
            if await exists(node, storage, body.content, body.filename):
                raise WriteRefused(409, "exists", f"{storage} already has {body.filename}")
            p = {"url": body.url, "filename": body.filename, "content": body.content}
            if body.checksum:
                p.update({"checksum": body.checksum.lower(), "checksum-algorithm": body.checksum_algorithm})
            return kit.task_answer(await o.ops.call(rec, "POST", f"/nodes/{node}/storage/{storage}/download-url", p), node)
        out = await kit.audited(request, who, {"node": node, "storage": storage}, body.model_dump(exclude_none=True), run)
        done()
        return out

    @app.delete("/api/v1/nodes/{node}/storage/{storage}/content")
    async def delete_content(request: Request, node: str, storage: str, body: DeleteContentBody,
                             who: Identity = Depends(kit.write_gate)):
        node = await check_node(node)
        m = TEMPLATE_VOLID_RE.fullmatch(body.volume) or IMPORT_VOLID_RE.fullmatch(body.volume)
        if not m or m[1] != storage or ".." in body.volume:
            raise WriteRefused(400, "bad_request", f"Only ISOs, templates and import files (.ova, .qcow2, .raw, .vmdk) on {storage} can be "
                                                   f"deleted here ({storage}:iso/…, {storage}:vztmpl/… or {storage}:import/…)")
        kind, name = m[2], m[3]

        async def run(rec):
            await takes_files(node, storage, kind)
            if not await exists(node, storage, kind, name):
                raise WriteRefused(404, "not_found", f"No {body.volume}")
            if body.confirm != name:
                raise WriteRefused(409, "confirm_mismatch", f"Type the file name ({name}) to confirm")
            path = f"/nodes/{node}/storage/{storage}/content/{quote(body.volume, safe='')}"
            return kit.task_answer(await o.ops.call(rec, "DELETE", path), node)
        out = await kit.audited(request, who, {"node": node, "storage": storage, "volume": body.volume},
                                body.model_dump(exclude_none=True), run)
        done()
        return out

    # ---- restore ----

    @app.post("/api/v1/vms/{node}/restore")
    async def restore(request: Request, node: str, body: RestoreBody, who: Identity = Depends(kit.write_gate)):
        node = await check_node(node)
        src_storage = BACKUP_VOLID_RE.fullmatch(body.archive)[1]

        async def run(rec):
            if of_container(body.archive):  # LXC-01: the policy and the guest's identity are checked there
                raise WriteRefused(409, "container_backup", f"This is a backup of a container: restore it with POST /api/v1/cts/{node}/restore")
            await o.storage_on(node, src_storage, "backup")
            vmid_of_archive = backup_vmid(body.archive)
            rows = await read_backups(node, src_storage, vmid_of_archive, rec)  # fresh, with the ops token (read only)
            row = next((r for r in rows if r.get("volid") == body.archive), None)
            if row is None:
                raise WriteRefused(404, "not_found", f"No backup {body.archive} on {src_storage} (seen from {node})")
            if row.get("encrypted"):
                loc = next((x for x in backup_locations(await backup_storages(node), o.settings.site.backup_locations) if src_storage in x["storages"]), None)
                if loc and src_storage not in loc["decrypts"]:
                    via = ", ".join(loc["decrypts"]) or "none of them: add the key to one in Datacenter → Storage"
                    raise WriteRefused(409, "no_encryption_key", f"This backup is encrypted and {src_storage} has no "
                                                                 f"encryption key configured. Restore through {via}")
            if body.storage is not None:
                await o.storage_on(node, body.storage, "images")
            existing = next((r for r in await kit.fresh_resources()
                             if r.get("vmid") == body.vmid and r.get("type") in ("qemu", "lxc")), None)
            params = {"vmid": body.vmid, "archive": body.archive, "storage": body.storage, "unique": body.unique,
                      "start": body.start}
            if body.overwrite:
                if existing is None:
                    raise WriteRefused(404, "not_found", f"No VM {body.vmid} to restore over")
                g = await kit.guest(node, body.vmid)  # a VM on this node, else 409 moved / 400 container
                if g.get("status") != "stopped":
                    raise WriteRefused(409, "running", f"VM {body.vmid} is {g.get('status')}: shut it down before "
                                                       "restoring over it")
                cfg = await kit.confirm_name(node, body.vmid, body.confirm)
                if str(cfg.get("protection", "0")) == "1":
                    raise WriteRefused(409, "protected", "Protection is on: turn it off in Options first")
                params["force"] = True
            elif existing is not None:
                raise WriteRefused(409, "exists", f"VM id {body.vmid} is taken ({existing.get('name')}); pick a free "
                                                  "id, or restore over it on purpose")
            return kit.task_answer(await o.ops.call(rec, "POST", f"/nodes/{node}/qemu", params), node)
        out = await kit.audited(request, who, {"node": node, "vmid": body.vmid, "archive": body.archive},
                                body.model_dump(exclude_none=True), run, vmid=body.vmid)
        done()
        return out
