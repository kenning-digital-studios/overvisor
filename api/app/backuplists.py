# SPDX-License-Identifier: AGPL-3.0-or-later
"""The backups on a cluster where each person signs in to Proxmox (`person_signin`): the ops token reads none there.

- A storage on a backup server of site.json is read from that server, with Overvisor's own read-only token (app/pbs.py), for everybody. The rows are those that
  Proxmox would give (`as_proxmox`). That holds only when all of them belong to the user of the storage: Overvisor's token sees the backups of others there too, such
  as those of another cluster's guest with the same number, and whether Proxmox sees them cannot be known. Then the storage is one of the next kind.
- Any other storage is read with the ticket of the person who looks, and kept only for that sign-in. Without one it is not read. Proxmox leaves out what an account may
  not see without saying so, so a list counts as whole only when the person's rights show it (personpve.all_backups).

What was not read, or not whole, is said in `unread` of the answers: {storage, state: sign_in|part, text}. A read that failed is an error, as everywhere.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Callable

from .backupcopies import matches, may_audit, need, number, rows, server_of
from .cache import Cache, Result
from .pbs import ACL_PATH_MAX, DATASTORE_RE, NS_RE, TTL_SNAPSHOTS, PbsError, PbsReader
from .personpve import SignIns, all_backups
from .pve import PveClient, PveError
from .pve_ops import Asking, PersonRefused, PveOpsClient
from .site import PBS_PORT

TTL_OWN = 60  # seconds a person's own list, with the rights it was read with, is kept
SIGN_IN, PART = "sign_in", "part"
TEXT = {SIGN_IN: "{}: sign in to Proxmox to see its backups", PART: "{}: not all shown. Your Proxmox account may not see every backup on it"}
UNKNOWN = {SIGN_IN: "{} was not read (sign in to Proxmox)", PART: "{} was read only in part (your Proxmox account may not see every backup on it)"}


class ServerUnread(PveError):
    """A backup server that gave no list. The message is for the page."""


def entry(storage: str, state: str) -> dict:
    return {"storage": storage, "state": state, "text": TEXT[state].format(storage)}


def not_known(unread: list[dict], errors: list[dict]) -> str | None:
    """Why nothing can be said about a guest that looks late; None: everything was read."""
    said = [UNKNOWN[u["state"]].format(u["storage"]) for u in unread]
    said += [f"{s} was not read" for s in dict.fromkeys(e["storage"] for e in errors)]
    return f"not known: {'; '.join(said)}" if said else None


def of(e: PveError) -> str:
    """A failed read in the words of the page."""
    return e.detail if isinstance(e, PersonRefused) else str(e) if isinstance(e, ServerUnread) else type(e).__name__


def as_proxmox(data: Any) -> tuple[list[dict], set[Any]]:
    """A backup server's snapshots as Proxmox's own listing makes them (PVE/Storage/PBSPlugin.pm, list_volumes), but for the storage before the volume ID. Its
    `encrypted` is also set by a fingerprint alone, and a snapshot without a size has the size 1. Second: who the
    snapshots belong to."""
    out, owners = [], set()
    for s in rows(data):
        kind, id_, at = s.get("backup-type"), s.get("backup-id"), s.get("backup-time")
        need(isinstance(kind, str) and isinstance(id_, str) and number(at) is not None and at < 1 << 36)
        if kind not in ("vm", "ct") or not re.fullmatch(r"[0-9]{1,9}", id_):
            continue
        owners.add(s.get("owner"))
        files = [f.get("crypt-mode") for f in s.get("files") or [] if isinstance(f, dict) and f.get("filename") not in ("client.log.blob", "index.json.blob")]
        encrypted = s.get("fingerprint") or ("1" if files and all(m == "encrypt" for m in files) else None)
        out.append({"volid": f"backup/{kind}/{id_}/{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at))}", "format": f"pbs-{kind}", "size": s["size"] if s.get("size") is not None else 1,
                    "content": "backup", "vmid": int(id_), "ctime": at, "subtype": "qemu" if kind == "vm" else "lxc",
                    **({"verification": s["verification"]} if s.get("verification") is not None else {}), **({"notes": s["comment"]} if s.get("comment") is not None else {}),
                    **({"protected": 1} if s.get("protected") else {}), **({"encrypted": encrypted} if encrypted else {})})
    return out, owners


def theirs(owners: set[Any], user: Any) -> bool:
    """Whether everything belongs to the storage's user, as the backup server compares them: a user has what its tokens made, too."""
    return isinstance(user, str) and all(isinstance(o, str) and (o == user or o.startswith(f"{user}!")) for o in owners)


@dataclass
class BackupLists:
    """Of one cluster."""
    cid: str
    signins: SignIns
    ops: PveOpsClient
    client: PveClient
    servers: list[PbsReader]
    clock: Callable[[], float]
    wall: Callable[[], float]

    def __post_init__(self):
        self.own = Cache(clock=self.clock, wall=self.wall)  # of persons, by their sign-in: never the cluster's cache
        self.age = 0  # another one: the servers' lists from before are old

    def forget(self) -> None:
        self.own.invalidate(lambda key: True)
        self.age += 1

    def server(self, st: dict) -> tuple[PbsReader, str, str] | None:
        """(the server, datastore, namespace) of a storage on a backup server that is set up in site.json."""
        reader = server_of(self.servers, st.get("server"), st.get("port") or PBS_PORT) if st.get("type") == "pbs" else None
        store, ns = st.get("datastore"), st.get("namespace") or ""
        return (reader, store, ns) if reader is not None and matches(DATASTORE_RE, store) and matches(NS_RE, ns) else None

    async def kept(self, who: Asking, key: str, fetch: Callable, ttl: float = TTL_OWN) -> Result:
        """What this person's own sign-in gave, for that sign-in alone. What is over goes first."""
        self.own.drop_expired()
        return await self.own.get(f"{who.signin} {key}", ttl, fetch)

    async def read(self, who: Asking | None, node: str, st: dict, vmid: int | None = None) -> tuple[Result | None, str | None]:
        """(the backups on a storage as Proxmox lists them, None or why this is not all). No result: it was not read. PveError: the read failed."""
        sid = st["storage"]
        if (at := self.server(st)) is not None:
            r = await self._from_server(*at)
            found, owners = r.value
            if theirs(owners, st.get("username")):
                return Result([{**x, "volid": f"{sid}:{x['volid']}"} for x in found if vmid in (None, x["vmid"])], r.fetched_at, r.stale, r.hit), None
        if who is None:
            return None, SIGN_IN

        async def both() -> tuple[Any, bool]:  # kept together, and the rights second: when they shrink in between, the list does not count as whole
            return await self.ops.backup_content(node, sid, vmid, who), await self._whole(who, sid)
        try:
            r = await self.kept(who, f"{node}:{sid}:{vmid or ''}", both)
        except PersonRefused as e:
            if e.status == 401:
                return None, SIGN_IN
            raise
        found, whole = r.value
        return Result(found, r.fetched_at, r.stale, r.hit), None if whole else PART

    async def _from_server(self, reader: PbsReader, store: str, ns: str) -> Result:
        where = f"{store}/{ns}" if ns else store
        try:
            if len(f"/datastore/{where}") > ACL_PATH_MAX:
                raise PbsError("Whether the backup server shows every backup there cannot be asked: the namespace is too long")
            if (await may_audit(reader, where)).value is None:
                raise PbsError("The backup server's token has no Datastore.Audit there, so it does not see every backup")
            return await reader.read(f"/admin/datastore/{store}/snapshots", as_proxmox, ns=ns, ttl=TTL_SNAPSHOTS, mark=f"lists {self.cid} {self.age}")
        except PbsError as e:
            raise ServerUnread(str(e)) from None

    async def _whole(self, who: Asking, storage: str) -> bool:
        async def entries() -> set[str] | None:
            try:
                return {str(x["path"]) for x in await self.client.get("/access/acl")}
            except (PveError, TypeError, KeyError):
                return None
        perms, listed = await self.signins.permissions(who), await entries()
        return perms is not None and listed is not None and all_backups(perms, listed, storage)
