# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: changing zones, VNets and subnets. Admin only, ops token (SDN.Allocate on /sdn, the role OvervisorSdn), audited, and only with `sdn_config: true` in the cluster's entry of
clusters.json. The contract is in api/README.md.

    POST         /api/v1/network/sdn/check                                   what a change would do, and whether it is refused; changes nothing
    POST         /api/v1/network/sdn/zones, …/vnets, …/vnets/{vnet}/subnets  stages a new one
    PUT, DELETE  /api/v1/network/sdn/zones/{id}, …                           stages a change, or that it goes
    GET, DELETE  /api/v1/network/sdn/staged                                  what waits, by whomever; throws all of it away
    POST         /api/v1/network/sdn/apply                                   puts it in force on every node at once (app/sdnwatch.py looks afterwards)

The order of a write, inside the one turn that all changes of the cluster's networks share (app/netreads.py):

1. no apply is being watched; the lists of SDN are read, never from the cache: still as the page showed them (409 `changed`)?
2. Proxmox's lock (`Lock`). From here on nobody else can stage anything;
3. everything is read again under the lock, compared again, and judged by app/sdnguard.py (409 `refused`);
4. one call, with the lock's token. A lost answer is 504 and is never sent again;
5. the lists are read once more: 502 `staged_differs` when anything but the one object changed. Nothing is taken back then;
6. the lock is released, whatever happened. When Proxmox does not take that, the answer says so (`lock_left`), and it is tried again in the background.

For the apply every node's network is compared once more right before the call, and the watch's record is written before it."""

from __future__ import annotations

import asyncio
import functools
import ipaddress
import logging
import re
import time
from dataclasses import dataclass
from typing import Annotated, Any, Awaitable, Callable, Literal

from fastapi import Depends, FastAPI, Request
from pydantic import AfterValidator, Field

from . import netcarry, netguard, netreads, netstate, netwatch, netwrite, pve_ops, sdnguard, sdnmodel, sdnstate
from .audit import AuditError
from .auth import Identity
from .fwguard import NODE_RE
from .fwview import VNET_RE, error_word
from .fwwatch import BY_ITSELF
from .fwwrite import NOT_KNOWN, STALE
from .netcarry import natural
from .netreads import FIREWALL, Everything, body_of
from .netwrite import SHORTEST, Applied, Confirmed, Digest, Remove, Shape, invalid, parse
from .pve import UPID_RE, PveError, PveHttpError, PveUnauthorized, PveUnreachable
from .pve_ops import SDN_ID, SDN_TOKEN, PersonRefused, PveWriteRefused, PveWriteUncertain
from .sdnguard import row
from .sdnmodel import Obj, Side
from .state import StateError
from .writes import NEEDS_LOCK, WriteRefused

log = logging.getLogger("overvisor.pve")

SCRIPT = "scripts/overvisor-token.sh ops --sdn-config"
FREE = "pvesh delete /cluster/sdn/lock --force 1"
OFF = "Changing SDN is turned off for this cluster. It is turned on with sdn_config in clusters.json."
READS = 8  # at a time
TRIES = 3  # to release the lock


# ---- values ----

def _id(v: str) -> str:
    if not SDN_ID.fullmatch(v):
        raise ValueError("2 to 8 letters and digits, a letter first")
    return v


def _nodes(v: list[str]) -> list[str]:
    if not v or len(set(v)) != len(v) or not all(NODE_RE.fullmatch(n) for n in v):
        raise ValueError("names of nodes, each once, at least one; null for all nodes")
    return sorted(v, key=natural)


def _peers(v: list[str]) -> list[str]:
    out = []
    for p in v:
        ip = netcarry.address(p) if re.fullmatch(r"[0-9A-Fa-f.:]{2,45}", p) else None
        if ip is None or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise ValueError("addresses of the nodes, without a prefix")
        out.append(str(ip))
    if len(set(out)) != len(out) or len(out) < 2:
        raise ValueError("at least two addresses, each once")
    return out


def _alias(v: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_ ()*+,\-./:;<=>?@\[\]^]{1,256}", v) or v != v.strip():
        raise ValueError("1 to 256 letters, digits, spaces and ()*+,-./:;<=>?@[]^_, without a space at either end")
    if netstate.comment_of({"comments": v}) != v:
        raise ValueError("this looks like a password or a command, which Overvisor would not show: put it in other words")
    return v


def _cidr(v: str) -> str:
    try:
        if not re.fullmatch(r"[0-9A-Fa-f.:]{2,45}/[0-9]{1,3}", v):
            raise ValueError
        net = ipaddress.ip_network(v)
        if net.is_loopback or net.is_link_local or net.is_multicast or net.version == 6 and net.network_address.ipv4_mapped or net.version == 4 and net.network_address in ipaddress.ip_network("0.0.0.0/8"):
            raise ValueError
    except ValueError:
        raise ValueError("a network with its prefix, like 10.20.50.0/24") from None
    if not SHORTEST[net.version] <= net.prefixlen <= net.max_prefixlen - 2:
        raise ValueError(f"a prefix from /{SHORTEST[net.version]} to /{net.max_prefixlen - 2}")
    return str(net)


def _gateway(v: str) -> str:
    ip = netcarry.address(v) if re.fullmatch(r"[0-9A-Fa-f.:]{2,45}", v) else None
    if ip is None:
        raise ValueError("an address, without a prefix")
    return str(ip)


Name = Annotated[str, AfterValidator(_id)]
Tag = Annotated[int, Field(ge=1, le=4094)]


class Zone(Shape):
    nodes: Annotated[list[Annotated[str, Field(max_length=63)]], Field(max_length=64), AfterValidator(_nodes)] | None
    mtu: Annotated[int, Field(ge=1280, le=65520)] | None


class Simple(Zone):
    pass


class Vlan(Zone):
    bridge: netwrite.Iface


class Qinq(Vlan):
    tag: Annotated[int, Field(ge=2, le=4094)]
    vlan_protocol: Literal["802.1q", "802.1ad"] | None


class Vxlan(Zone):
    peers: Annotated[list[Annotated[str, Field(max_length=45)]], Field(max_length=64), AfterValidator(_peers)]


class Vnet(Shape):
    zone: Name
    tag: Annotated[int, Field(ge=1, le=16777215)] | None
    alias: Annotated[str, AfterValidator(_alias)] | None
    vlanaware: bool
    isolate_ports: bool


class Subnet(Shape):
    cidr: Annotated[str, AfterValidator(_cidr)]
    gateway: Annotated[str, AfterValidator(_gateway)] | None
    snat: bool


ZONES: dict[str, type[Zone]] = {"simple": Simple, "vlan": Vlan, "qinq": Qinq, "vxlan": Vxlan}
OPTIONAL = {"nodes": None, "mtu": None, "vlan_protocol": None, "tag": None, "alias": None, "vlanaware": False, "isolate_ports": False, "gateway": None, "snat": False}
FIELDS = {k for m in (*ZONES.values(), Vnet, Subnet) for k in m.model_fields}
Type = Literal["simple", "vlan", "qinq", "vxlan"]


class Check(Shape):
    digest: Digest
    op: Literal["create", "change", "delete"]
    kind: Literal["zone", "vnet", "subnet"]
    id: Annotated[str, Field(max_length=60)] | None = None
    vnet: Name | None = None
    type: Type | None = None
    values: dict[str, Any] | None = None


class NewZone(Shape):
    digest: Digest
    id: Name
    type: Type
    values: dict[str, Any]


class NewVnet(Shape):
    digest: Digest
    id: Name
    values: dict[str, Any]


class Change(Shape):
    digest: Digest
    values: dict[str, Any]


def values_for(model: type[Shape], raw: dict | None, new: bool) -> dict:
    if raw is None:
        raise invalid({"values": "is required"})
    # only what may be left out: a QinQ zone's tag may not
    rest = {k: v for k, v in OPTIONAL.items() if k in model.model_fields and (k, model) != ("tag", Qinq)} if new else {}
    out = parse(model, {**rest, **raw}).model_dump()
    if model is Subnet and (gateway := out["gateway"]):
        net, ip = ipaddress.ip_network(out["cidr"]), ipaddress.ip_address(gateway)
        if ip.version != net.version or ip not in net or ip == net.network_address or net.version == 4 and ip == net.broadcast_address:
            raise invalid({"gateway": f"a host's address in {net}"})
    if model is Subnet and out["snat"] and not out["gateway"]:
        raise invalid({"snat": "only with a gateway"})
    return out


def tag_fits(zone: Obj, values: dict) -> None:
    tag = values["tag"]
    if zone.type == "simple" and tag is not None:
        raise invalid({"tag": "a VNet in a Simple zone has none"})
    if zone.type != "simple" and (tag is None or zone.type != "vxlan" and tag > 4094):
        raise invalid({"tag": f"is required, 1 to {16777215 if zone.type == 'vxlan' else 4094}"})


# ---- what is read ----

@dataclass
class Survey:
    """SDN, read now."""
    reads: dict  # as sdnguard.world takes them
    digest: str | None

    @property
    def waits(self) -> bool:
        rows = [*self.reads["zones"].get("data", []), *self.reads["vnets"].get("data", []), *(r for got in self.reads["subnets"].values() for r in got.get("data", []))]
        return any(netcarry.waits(r) for r in rows) or any(self.reads[k].get("data") for k in sdnstate.OTHERS)


@dataclass
class Kit:
    net: netreads.Reader
    helpers: Any  # writes.WriteHelpers
    on: bool  # `sdn_config` of clusters.json
    watch: netwatch.Watch
    look_gate: Any
    store: Any  # StateStore
    auditor: Any
    cluster: str
    firewall: Callable[[list[dict]], Awaitable[Any]]  # fwview.View.everything
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    pause: Callable[[float], Awaitable[None]] = asyncio.sleep  # between two tries in the background
    spawn: Callable[[Any], Any] | None = None  # main.py sets it


@dataclass
class Wanted:
    op: str
    kind: str
    id: str
    vnet: str | None  # of a subnet
    type: str | None
    values: dict | None
    old: Obj | None
    after: Side


# ---- Proxmox's lock ----

AGAIN = "It was not sent again: look at what waits before you try again."
LOST = f"If nobody else is changing SDN now, this may be a lock of Overvisor's own that it could not release. On a node's console: {FREE}"
STAYS = f"Overvisor still holds Proxmox's lock on SDN and could not release it, so nobody can change SDN now. It tries again every 30 seconds. On a node's console: {FREE}"
MAYBE = f"Overvisor asked for Proxmox's lock on SDN and got no answer, so it may hold it. {LOST}"
EVERY = 30.0


def lock_left(text: str | None) -> dict:
    """What an answer has beside its own when a lock is left."""
    return {"lock_left": text, "lock_command": FREE} if text else {}


class Lock:
    """Proxmox lets one change SDN at a time: whoever has the token. **What Overvisor holds is in a file before it is used**, and also that it asks for one, so that a lost answer or a restart leaves a trace:
    a lock that nobody releases stops every change of SDN, in Proxmox too. Never with force: another one's lock is theirs.

    **A token that could not be released is never forgotten**: no other lock is asked for while there is one, and it is tried again in the background until it is gone. That does no harm at any time: Proxmox
    refuses a token that is not the one of the lock, and takes one that nobody holds any more (tried)."""

    def __init__(self, k: Kit):
        self.k = k
        self.working = False  # a write is at it, so the token in the file is no lock that is left
        self.token: str | None = None  # one that is left and could not be written down
        self.stale = False  # what the file says is of a lock that is gone, and the file could not be written
        self.keeping = False
        self.rec: Any = None  # the audit's record of the tries in the background: one for all of them

    def record(self) -> dict | None:
        return None if self.stale else self.k.store.sdn_lock(self.k.cluster)

    def held(self) -> str | None:
        """The token of a lock that is left."""
        token = self.token or (self.record() or {}).get("token")
        return token if token is not None and SDN_TOKEN.fullmatch(token) else None

    def stands(self) -> str | None:
        """What to say while Overvisor surely holds a lock that nobody uses: the page offers no change until it is gone."""
        return STAYS if not self.working and self.held() else None

    def edit(self) -> dict:
        """For the page: `lock_left` and `lock_command`, null while nothing is left."""
        text = self.stands() or (MAYBE if not self.working and self.record() is not None else None)
        return {"lock_left": text, "lock_command": FREE if text else None}

    def save(self, token: str | None) -> None:
        self.k.store.save_sdn_lock(self.k.cluster, {"token": token, "since": time.time()})
        self.stale = False

    def clear(self) -> None:
        self.token = None
        try:
            self.k.store.save_sdn_lock(self.k.cluster, None)
            self.stale = False
        except StateError as e:  # the token in it is of a lock that is gone: a later try to release it does no harm
            self.stale = True
            log.error("%s: %s; the record of a released lock stays", self.k.cluster, e)

    async def left(self, rec: Any) -> str | None:
        """Before a write: one of an earlier write that could not be released. None: there is none any more. Else what to say."""
        token = self.held()
        return await self.release(rec, token, 1) if token else None

    async def take(self, rec: Any, waits: bool, look: Callable[[], Awaitable[None]]) -> str:
        """look: raises when SDN is not as it was read before. Only after `left`: this writes over the record."""
        k, was = self.k, self.record()

        def back() -> None:  # nothing was locked: as it was before
            try:
                k.store.save_sdn_lock(k.cluster, was)
            except StateError as e:
                log.error("%s: %s; the record of a lock that was not given stays", k.cluster, e)

        def lost() -> WriteRefused:
            return WriteRefused(504, "lock_unknown", f"No answer came to the request for Proxmox's lock on SDN. Nothing was changed, but the lock may be held now. {LOST}", command=FREE)
        try:
            self.save(None)
        except StateError:
            raise WriteRefused(500, "state_failed", "The lock on SDN could not be written down, so nothing was sent to Proxmox.") from None
        try:
            token = await pve_ops.sdn_lock(k.helpers.ctx.ops, rec, waits)
        except PveWriteUncertain:
            raise lost() from None
        except PveWriteRefused as e:
            if e.status in NOT_KNOWN:
                raise lost() from None
            back()
            await look()
            more = {"command": FREE} if was is not None else {}
            raise WriteRefused(409, "locked", f"Proxmox does not give the lock on SDN: {e.message}. Somebody else is changing SDN, or has left a lock. {LOST if more else ''}".strip(), **more) from None
        except (PveUnauthorized, PveUnreachable):
            back()
            raise
        if not isinstance(token, str) or not SDN_TOKEN.fullmatch(token):
            raise lost()
        try:
            self.save(token)
        except StateError:
            stays = await self.release(rec, token)
            raise WriteRefused(500, "state_failed", "The lock on SDN could not be written down, so nothing was changed." + (f" {stays}" if stays else ""), **lock_left(stays)) from None
        return token

    async def release(self, rec: Any, token: str, tries: int = TRIES) -> str | None:
        """None: it is released, or is not Overvisor's any more. Else what to say; then it is tried again in the background.
        Where changes are made with each person's own account, Overvisor itself releases it: it must work when that account's sign-in has ended meanwhile."""
        if self.k.helpers.ctx.signins is None or rec.itself:
            return await self._release(rec, token, tries)
        try:
            own = self.k.auditor.begin(user=BY_ITSELF, oid=BY_ITSELF, route="sdn_unlock", method="TASK", target={"sdn": self.k.cluster, "for": rec.base["user"]}, params=None, itself=True)
        except AuditError:
            return await self._release(None, token, 0)  # nothing is sent without its line: the tries in the background go on
        stays = await self._release(own, token, tries)
        own.finish(200 if stays is None else 502, error=stays)
        return stays

    async def _release(self, rec: Any, token: str, tries: int) -> str | None:
        for i in range(tries):
            if i:
                await self.k.sleep(0.5 * i)
            try:
                await pve_ops.sdn_unlock(self.k.helpers.ctx.ops, rec, token)
            except PveWriteRefused as e:
                if "invalid lock token" not in e.message.lower():
                    continue
            except (PveError, asyncio.TimeoutError):
                continue
            self.clear()
            return None
        if (self.record() or {}).get("token") != token:
            self.token = token
        log.error("%s: Proxmox's lock on SDN could not be released", self.k.cluster)
        self.go_on()
        return STAYS

    def go_on(self) -> None:
        if not self.keeping and self.k.spawn is not None:
            self.keeping = True
            self.k.spawn(self.keep())

    async def again(self) -> None:
        """One more try, when a lock is left: every EVERY seconds, at the end of the watch, and at the start of the API."""
        if self.held() is None or self.k.helpers.ctx.ops is None:
            return
        async with self.k.net.turn:
            token = self.held()
            if token is None:
                return
            if self.rec is None:
                self.rec = self.k.auditor.begin(user=BY_ITSELF, oid=BY_ITSELF, route="sdn_unlock", method="TASK", target={"sdn": self.k.cluster}, params=None, itself=True)
            if await self.release(self.rec, token, 1) is None:
                self.done(200)

    def done(self, status: int, error: str | None = None) -> None:
        rec, self.rec = self.rec, None
        if rec is not None:
            rec.finish(status, error=error)

    async def keep(self) -> None:
        try:
            while self.held() is not None:
                await self.k.pause(EVERY)
                try:
                    await self.again()
                except Exception as e:  # noqa: BLE001  such as an audit that cannot be written: the next try may do
                    log.error("%s: a try to release the lock on SDN failed: %s", self.k.cluster, type(e).__name__)
            self.done(200)  # a write has released it meanwhile
        finally:
            self.keeping = False
            self.done(502, "the lock on SDN could not be released")

    async def resume(self) -> None:
        """At the start of the API. Whatever the first try did, the others follow (an audit that cannot be written ends it before Proxmox is asked)."""
        try:
            await self.again()
        finally:
            if self.held() is not None and self.k.helpers.ctx.ops is not None:
                self.go_on()


def register(app: FastAPI, k: Kit) -> Lock:
    h, ctx, net, look_gate, lock = k.helpers, k.helpers.ctx, k.net, k.look_gate, Lock(k)

    def switched_on() -> None:
        if not k.on:
            raise WriteRefused(403, "sdn_config_off", OFF)
        if ctx.ops is None:
            raise WriteRefused(503, "writes_not_configured", "Writes not configured: the ops token is not installed")

    def forget() -> None:
        ctx.cache.invalidate(lambda key: key.startswith("network:"))

    def told(route: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        """After a conflict the page's next read is fresh, as in app/netwrite.py."""
        @functools.wraps(route)
        async def run(*a: Any, **kw: Any) -> Any:
            try:
                return await route(*a, **kw)
            except WriteRefused as e:
                if e.status in (409, 502):
                    forget()
                raise
        return run

    def changed() -> WriteRefused:
        return WriteRefused(409, "changed", "SDN is not as you saw it any more: somebody else has changed it. Look at it again, then repeat your change.")

    def refused(rows: list[dict], note: dict) -> None:
        if rows:
            note["guard"] = sorted({r["code"] for r in rows})
            raise WriteRefused(409, "refused", " ".join(r["text"] for r in rows), refused=rows)
        note["guard"] = "passes"

    # ---- reading ----

    async def survey() -> Survey:
        """The lists of SDN, with what waits."""
        turns = asyncio.Semaphore(READS)

        async def get(path: str, params: dict, plain: bool = False) -> dict:
            async with turns:
                return await net.get(path, list, params, None if plain else k.net.client.sdn_get)

        async def other(kind: str) -> dict:
            path, params = sdnstate.OTHERS[kind]
            async with turns:
                try:
                    got = await asyncio.wait_for(net.client.sdn_get(path, params), netreads.TIMEOUT)
                    return {"data": sdnstate.count_waiting(kind, got), "mark": sdnguard.mark(got, net.key)}
                except PveHttpError as e:
                    return {"data": 0, "mark": sdnguard.NONE} if e.status == 501 else {"error": error_word(e)}
                except (PveError, asyncio.TimeoutError) as e:
                    return {"error": error_word(e)}
                except ValueError:
                    return {"error": "pve_error"}
        wait = {"pending": "1"}
        zones, vnets, *others = await asyncio.gather(get("/cluster/sdn/zones", wait, True), get("/cluster/sdn/vnets", wait, True), *map(other, sdnstate.OTHERS))
        names = [v for v in sdnstate.names(vnets) if VNET_RE.fullmatch(v)]
        subnets = dict(zip(names, await asyncio.gather(*(get(f"/cluster/sdn/vnets/{v}/subnets", wait) for v in names))))
        again = [v for v in sdnstate.asked_again(vnets, subnets) if VNET_RE.fullmatch(v)]
        runs = dict(zip(again, await asyncio.gather(*(get(f"/cluster/sdn/vnets/{v}/subnets", {"running": "1"}) for v in again))))
        reads = {"zones": zones, "vnets": vnets, "subnets": subnets, "runs": runs, **dict(zip(sdnstate.OTHERS, others))}
        return Survey(reads, sdnguard.digest(reads, net.key))

    async def same(digest: str) -> Survey:
        s = await survey()
        if s.digest != digest:
            raise changed()
        return s

    async def world_of(s: Survey, firewall: bool) -> tuple[Everything, sdnguard.World]:
        """Everything that the guard asks for. firewall: something goes, so the rules of the whole cluster are read too."""
        e = await net.everything()
        e.reads |= {"zones": s.reads["zones"], "vnets": s.reads["vnets"]}
        state = None
        if firewall and "data" in e.reads["resources"]:
            try:
                state = (await k.firewall(e.reads["resources"]["data"])).state
            except (PveError, asyncio.TimeoutError):
                state = None  # refuses
        facts = {n: net.seen(e, n).facts for n, raw in e.raw.items() if raw is not None}
        return e, sdnguard.world({**s.reads, "resources": e.reads["resources"]}, e.states, facts, state)

    def staged_side(s: Survey) -> Side:
        return sdnguard.world({**s.reads, "resources": {"data": []}}, {}, {}).staged

    # ---- the calls ----

    async def send(call: Callable[[], Awaitable[Any]]) -> Any:
        try:
            return await call()
        except PersonRefused:
            raise
        except PveUnauthorized as e:
            if e.status != 403:
                raise
            raise WriteRefused(403, "sdn_privilege", f"The ops token may not change SDN. Give it the role OvervisorSdn: {SCRIPT}", command=SCRIPT) from None
        except PveWriteRefused as e:
            if e.status in NOT_KNOWN:
                raise PveWriteUncertain("the outcome is not known", e.status, f"Proxmox answered {e.status}: it is not known whether it was saved. {AGAIN}") from None
            if STALE in e.message:
                raise changed() from None
            raise
        except PveWriteUncertain as e:
            raise PveWriteUncertain(str(e), None, f"The request reached Proxmox but no answer came back: it is not known whether it was saved. {AGAIN}") from None
        finally:
            forget()

    async def locked(rec: Any, digest: str, waits: bool, note: dict, work: Callable[[str], Awaitable[dict]]) -> dict:
        """`work` with the lock. Its answer has `released` True when Proxmox has released it with the call."""
        async def look() -> None:
            await same(digest)
        lock.working, stays = True, None
        try:
            if stays := await lock.left(rec):
                note["lock_left"] = True
                raise WriteRefused(409, "locked", f"Nothing was changed. {stays}", command=FREE, **lock_left(stays))
            if why := await ctx.undo_problem("/sdn", "SDN.Allocate", NEEDS_LOCK):
                raise WriteRefused(409, "no_own_token", why)
            token = await send(lambda: lock.take(rec, waits, look))
            released = False
            try:
                out = await work(token)
                released = out.pop("released", False)
            finally:
                if released:
                    lock.clear()
                else:
                    stays = await asyncio.shield(lock.release(rec, token))
                    if stays:
                        note["lock_left"] = True
        except WriteRefused as e:
            e.extra |= lock_left(stays)
            raise
        except PveError as e:
            e.more = lock_left(stays)
            raise
        finally:
            lock.working = False
        return {**out, **lock_left(stays)}

    # ---- a change ----

    def wanted(s: Survey, staged: Side, op: str, kind: str, id_: str | None, vnet: str | None, type_: str | None, raw: dict | None, nodes: dict[str, bool] | None) -> Wanted:
        """What is asked for, against what is staged. What is wrong with the request itself ends here, also what Overvisor does not change at all. nodes: every node of the cluster."""
        def no(code: str, text: str) -> WriteRefused:
            return WriteRefused(409, "refused", text, refused=[row(code, text)])
        if kind != "zone" and type_ is not None:
            raise invalid({"type": "only for a zone"})
        if (kind == "subnet") is not (vnet is not None):
            raise invalid({"vnet": "is required" if kind == "subnet" else "only for a subnet"})
        if id_ is not None and not (pve_ops.SDN_SUBNET if kind == "subnet" else SDN_ID).fullmatch(id_):
            raise invalid({"id": "the name of a subnet, like office-10.20.50.0-24" if kind == "subnet" else "2 to 8 letters and digits, a letter first"})
        if op == "create" and (kind == "subnet") is not (id_ is None):
            raise invalid({"id": "Overvisor makes the name of a subnet itself: leave it out" if kind == "subnet" else "is required"})
        if op == "delete" and raw:
            raise invalid({"values": "none for a deletion"})
        waits = [str(r.get(kind)) for r in s.reads[f"{kind}s"].get("data", [])] if kind != "subnet" else [str(sdnstate.key_of(r)) for r in s.reads["subnets"].get(vnet or "", {}).get("data", [])]
        in_vnet = staged.vnets.get(vnet or "")
        if kind == "subnet" and in_vnet is None:
            raise WriteRefused(404, "not_found", f"There is no VNet {vnet}, or it waits to be deleted")
        old = staged.of(kind).get(id_ or "")
        if old is not None and kind == "subnet" and old.vnet != vnet:
            old = None
        if op != "create":
            if old is None:
                if id_ in waits:
                    raise no("read_only", f"{id_} is read only here: it waits to be deleted.")
                raise WriteRefused(404, "not_found", f"There is no {sdnguard.WORDS[kind]} {id_}" if id_ and re.fullmatch(r"[A-Za-z0-9.:-]+", id_) else "Nothing is named")
            if why := sdnguard.locked(staged, old):
                raise no("read_only", why)
            if type_ not in (None, old.type):
                raise invalid({"type": "the type of a zone does not change"})
            if op == "delete":
                return Wanted(op, kind, old.id, vnet, old.type, None, old, sdnguard.after_side(staged, op, kind, old.id, None))
        if kind == "zone":
            if type_ is None and old is None:
                raise invalid({"type": "is required"})
            values = values_for(ZONES[old.type if old else type_], raw, op == "create")
            if nodes is not None and (strange := [n for n in values["nodes"] or [] if n not in nodes]):
                raise invalid({"nodes": f"no node of this cluster: {', '.join(strange)}"})
        elif kind == "vnet":
            values = values_for(Vnet, raw, op == "create")
            zone = staged.zones.get(values["zone"])
            if old and values["zone"] != old.values["zone"]:
                raise invalid({"zone": "the zone of a VNet does not change"})
            if zone is None:
                raise invalid({"zone": "there is no such zone, or it waits to be deleted"})
            if zone.odd:
                raise no("read_only", f"The zone {zone.id} is read only here: {zone.odd}.")
            tag_fits(zone, values)
        else:
            values = values_for(Subnet, raw, op == "create")
            zone = staged.zones.get(in_vnet.values["zone"])
            if old and values["cidr"] != old.values["cidr"]:
                raise invalid({"cidr": "the network of a subnet does not change"})
            if zone is None or (why := in_vnet.odd or zone.odd):
                raise no("read_only", f"VNet {vnet} is read only here: {why if zone else 'its zone is not listed'}.")
            if values["snat"] and zone.type != "simple":
                raise invalid({"snat": "only in a Simple zone"})
            id_ = old.id if old else sdnmodel.subnet_id(zone.id, values["cidr"])
        if op == "create" and (id_ in staged.of(kind) or id_ in waits):
            raise no("exists", f"There is a {sdnguard.WORDS[kind]} {id_} already" + ("." if id_ in staged.of(kind) else ", which waits to be deleted. Apply that first."))
        return Wanted(op, kind, id_ or "", vnet, old.type if old else type_, values, old, sdnguard.after_side(staged, op, kind, id_ or "", values, type_, vnet))

    async def stage(request: Request, who: Identity, op: str, kind: str, id_: str | None, vnet: str | None, body: Any) -> Any:
        switched_on()
        raw, type_ = getattr(body, "values", None), getattr(body, "type", None)
        if op == "create":  # what is wrong with the values does not need the cluster
            values_for(ZONES[type_] if kind == "zone" else Vnet if kind == "vnet" else Subnet, raw, True)
        note: dict = {}

        async def run(rec: Any) -> tuple[int, dict]:
            async with net.turn:
                k.watch.refuse()
                first = await same(body.digest)
                w = wanted(first, staged_side(first), op, kind, id_, vnet, type_, raw, None)
                note[kind] = w.id

                async def work(token: str) -> dict:
                    s = await same(body.digest)
                    e, world = await world_of(s, op == "delete")
                    w = wanted(s, world.staged, op, kind, id_, vnet, type_, raw, e.states)
                    refused(sdnguard.change(world, op, kind, w.id, w.after)[0], note)
                    new = sdnguard.params({x: v for x, v in (w.values or {}).items() if x not in ("zone", "cidr")})
                    if op == "create":
                        await send(lambda: pve_ops.sdn_create(ctx.ops, rec, token, kind, w.values["cidr"] if kind == "subnet" else w.id, new, vnet=vnet, type_=type_,
                                                              zone=w.values["zone"] if kind == "vnet" else None))
                    elif op == "delete":
                        await send(lambda: pve_ops.sdn_delete(ctx.ops, rec, token, kind, w.id, vnet=vnet))
                    else:
                        digest = next((r.get("digest") for r in (s.reads[f"{kind}s"] if kind != "subnet" else s.reads["subnets"][vnet])["data"]
                                       if (sdnstate.key_of(r) if kind == "subnet" else r.get(kind)) == w.id), None)
                        if not isinstance(digest, str):
                            digest = await plain_digest(kind, w.id, vnet)
                        # not only what differs: what is staged already must stay staged
                        unset = sdnguard.gone(w.old.values, w.values)
                        await send(lambda: pve_ops.sdn_change(ctx.ops, rec, token, kind, w.id, new, unset, digest, vnet=vnet))
                    return await as_sent(world, w)
                return 200, await locked(rec, body.digest, first.waits, note, work)
        target = {"sdn": k.cluster, **({"vnet": vnet} if vnet else {}), **({kind: id_} if id_ else {})}
        return await h.audited(request, who, target, netwrite.for_audit(body.model_dump(), FIELDS, "alias"), run, extra=note)

    async def plain_digest(kind: str, id_: str, vnet: str | None) -> str:
        """Proxmox's own digest of the saved file, which not every list has with `pending`."""
        path = f"/cluster/sdn/vnets/{vnet}/subnets" if kind == "subnet" else f"/cluster/sdn/{kind}s"
        got = await net.get(path, list, None, net.client.sdn_get if kind == "subnet" else None)
        digest = next((r.get("digest") for r in got.get("data", []) if (sdnstate.key_of(r) if kind == "subnet" else r.get(kind)) == id_), None)
        if not isinstance(digest, str):
            raise WriteRefused(409, "refused", "Proxmox did not say in which state its files are.", refused=[row("partial", "Proxmox gave no digest for this object, so a change of somebody else could not be seen.")])
        return digest

    async def as_sent(world: sdnguard.World, w: Wanted) -> dict:
        """After staging: is it exactly what was asked for?"""
        s = await survey()
        if s.digest is None:
            raise WriteRefused(502, "staged_differs", "It was staged, but SDN could not be read afterwards. Look at what waits before you go on.", differs=[])
        got = sdnguard.world({**s.reads, "resources": world.any.reads["resources"]}, world.states, {})
        wrong = sdnguard.differs(w.after, got.staged)
        if wrong:
            raise WriteRefused(502, "staged_differs", f"What waits now is not what was sent: {'; '.join(wrong)}. Nothing was taken back. Look at what waits.", differs=wrong)
        return {"ok": True, "digest": s.digest}

    # ---- what waits ----

    @dataclass
    class Verdict:
        e: Everything
        w: sdnguard.World
        dry: dict[str, sdnmodel.Dry | None]
        no: list[dict]
        warn: list[dict]

        def moves(self, n: str) -> bool:
            d = self.dry.get(n)
            if d and d.already:
                return bool(d.lacks)
            return bool(d and (d.shown or d.lacks)) or bool(sdnmodel.lines_back(self.w.nodes[n], self.w.running, self.w.staged) if n in self.w.nodes else False)

    async def judged(s: Survey) -> Verdict:
        """What waits, on every node."""
        goes = any(r.get("state") == "deleted" for got in (s.reads["zones"], s.reads["vnets"], *s.reads["subnets"].values()) for r in got.get("data", []))
        e, w = await world_of(s, goes)
        turns = asyncio.Semaphore(READS)

        async def dry_run(n: str) -> sdnmodel.Dry | None:
            async with turns:
                got = await net.get("/cluster/sdn/dry-run", dict, {"node": n}, net.client.sdn_get)
            return sdnmodel.understand(got["data"].get("interfaces-diff"), w.nodes[n], w.running, w.staged) if "data" in got else None
        dry = dict(zip(w.nodes, await asyncio.gather(*map(dry_run, w.nodes))))
        no, warn = sdnguard.staged(w, dry)
        v = Verdict(e, w, dry, no, warn)
        no += await net.around([n for n in w.nodes if v.moves(n)], sdn=False)
        if w.nodes and not any(any(net.ways(f)) for f in w.nodes.values()):
            no.append(row("partial", "No address in clusters.json is one of a node that was read, so nobody could be asked afterwards whether the nodes answer."))
        v.no = netguard.unique(no)
        return v

    def busy(no: list[dict]) -> list[dict]:
        return [row("busy", k.watch.why()), *no] if k.watch.busy else no

    # ---- routes ----

    @app.post("/api/v1/network/sdn/check")
    @told
    async def check(request: Request, who: Identity = Depends(look_gate)):
        switched_on()
        b = parse(Check, await body_of(request))
        s = await same(b.digest)
        e, world = await world_of(s, b.op == "delete")
        try:
            w = wanted(s, world.staged, b.op, b.kind, b.id, b.vnet, b.type, b.values, e.states)
        except WriteRefused as x:
            if x.error != "refused":
                raise
            return {"ok": False, "refused": x.extra["refused"], "warnings": [], "before": {}, "after": {}, "keeps": [], "id": b.id}
        no, warn = sdnguard.change(world, b.op, b.kind, w.id, w.after)
        no = busy(no)
        return {"ok": not no, "refused": no, "warnings": warn, "before": w.old.values if w.old else {}, "after": w.values or {}, "keeps": w.old.keeps if w.old else [], "id": w.id}

    @app.post("/api/v1/network/sdn/zones")
    @told
    async def new_zone(request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        b = parse(NewZone, await body_of(request))
        return await stage(request, who, "create", "zone", b.id, None, b)

    @app.post("/api/v1/network/sdn/vnets")
    @told
    async def new_vnet(request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        b = parse(NewVnet, await body_of(request))
        return await stage(request, who, "create", "vnet", b.id, None, b)

    @app.post("/api/v1/network/sdn/vnets/{vnet}/subnets")
    @told
    async def new_subnet(vnet: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, "create", "subnet", None, named(vnet), parse(Change, await body_of(request)))

    @app.put("/api/v1/network/sdn/zones/{id}")
    @told
    async def change_zone(id: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, "change", "zone", named(id), None, parse(Change, await body_of(request)))

    @app.put("/api/v1/network/sdn/vnets/{id}")
    @told
    async def change_vnet(id: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, "change", "vnet", named(id), None, parse(Change, await body_of(request)))

    @app.put("/api/v1/network/sdn/vnets/{vnet}/subnets/{id}")
    @told
    async def change_subnet(vnet: str, id: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, "change", "subnet", named_subnet(id), named(vnet), parse(Change, await body_of(request)))

    @app.delete("/api/v1/network/sdn/zones/{id}")
    @told
    async def delete_zone(id: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, "delete", "zone", named(id), None, parse(Remove, await body_of(request)))

    @app.delete("/api/v1/network/sdn/vnets/{id}")
    @told
    async def delete_vnet(id: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, "delete", "vnet", named(id), None, parse(Remove, await body_of(request)))

    @app.delete("/api/v1/network/sdn/vnets/{vnet}/subnets/{id}")
    @told
    async def delete_subnet(vnet: str, id: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, "delete", "subnet", named_subnet(id), named(vnet), parse(Remove, await body_of(request)))

    def named(v: str) -> str:
        try:
            return _id(v)
        except ValueError as e:
            raise invalid({"id": str(e)}) from None

    def named_subnet(v: str) -> str:
        if not pve_ops.SDN_SUBNET.fullmatch(v):
            raise invalid({"id": "the name of a subnet, like office-10.20.50.0-24"})
        return v

    @app.get("/api/v1/network/sdn/staged")
    async def staged(who: Identity = Depends(look_gate)):
        s = await survey()
        if s.digest is not None and not s.waits:
            return {"digest": s.digest, "objects": [], "nodes": [], "refused": [], "warnings": [], "recovery": [], "silent_ways": [], "nothing": True}
        v = await judged(s)
        w = v.w
        _, silent, none, unheard = await ways_now(v)

        def shown(o: Obj | None) -> dict:  # a zone's type too: somebody may have made it again with another one
            return {} if o is None else {"type": sdnmodel.text(o.type) or "unknown", **o.values} if o.kind == "zone" else o.values
        objects = [{"kind": kind, "id": id_, "vnet": (then or now).vnet, "state": {"create": "new", "change": "changed", "delete": "deleted"}[op], "before": shown(now), "after": shown(then), "also": sdnmodel.unseen(w.running, w.staged, kind, id_)}
                   for op, kind, id_ in sdnmodel.touched(w.running, w.staged) for now, then in ((w.running.of(kind).get(id_), w.staged.of(kind).get(id_)),)]
        nodes = [{"node": n, "read": d is not None, "interfaces": d.shown if d else None, "changes": v.moves(n), "not_shown": d.lacks if d else []} for n in sorted(w.states, key=natural) for d in (v.dry.get(n),)]
        no = v.no if s.digest is not None else netguard.unique([*v.no, row("partial", "SDN could not be read completely.")])
        return {"digest": s.digest, "objects": objects, "nodes": nodes, "refused": busy(netguard.unique([*no, *none])), "warnings": [*v.warn, *silent], "recovery": sdnguard.recovery(w, v.dry), "silent_ways": unheard, "nothing": False}

    def confirmed(confirm: str) -> None:
        if confirm != k.cluster:
            raise WriteRefused(409, "confirm_mismatch", f"Type the name ({k.cluster}) to confirm")

    def something(s: Survey) -> None:
        if not s.waits:
            raise WriteRefused(409, "refused", "Nothing waits.", refused=[row("nothing", "Nothing of SDN waits to be applied.")])

    @app.delete("/api/v1/network/sdn/staged")
    @told
    async def throw_away(request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        b = parse(Confirmed, await body_of(request))
        confirmed(b.confirm)
        note: dict = {}

        async def run(rec: Any) -> tuple[int, dict]:
            async with net.turn:
                k.watch.refuse()
                something(await same(b.digest))

                async def work(token: str) -> dict:
                    s = await same(b.digest)
                    resources = await net.get("/cluster/resources")
                    refused(sdnguard.not_offered(sdnguard.world({**s.reads, "resources": resources}, {}, {}), False), note)
                    await send(lambda: pve_ops.sdn_rollback(ctx.ops, rec, token))
                    lock.clear()
                    left = await survey()
                    if left.digest is None or left.waits:
                        raise WriteRefused(502, "staged_differs", "Something of SDN still waits, or it could not be read: somebody may have staged it at the same moment. Look at it again.", differs=[])
                    return {"ok": True, "released": True}
                return 200, await locked(rec, b.digest, True, note, work)
        return await h.audited(request, who, {"sdn": k.cluster}, b.model_dump(), run, extra=note)

    @app.post("/api/v1/network/sdn/apply")
    @told
    async def apply(request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        b = parse(Applied, await body_of(request))
        confirmed(b.confirm)
        note: dict = {}

        async def run(rec: Any) -> tuple[int, dict]:
            async with net.turn:
                k.watch.refuse()
                something(await same(b.digest))

                async def work(token: str) -> dict:
                    s = await same(b.digest)
                    v = await judged(s)
                    note["objects"] = [f"{op} {kind} {id_}" for op, kind, id_ in sdnmodel.touched(v.w.running, v.w.staged)]
                    refused(v.no, note)
                    record, none, unheard = await about(v)
                    refused(none, note)
                    k.watch.as_shown(unheard, b.silent_ways)
                    await still_so(v)
                    if net.firewall_busy():  # it began during the reads
                        refused([FIREWALL], note)
                    k.watch.arm("", who.shown, [], [], "", sdnguard.recovery(v.w, v.dry), record)
                    return await put_in_force(rec, token, b.digest)
                return 200, await locked(rec, b.digest, True, note, work)
        return await h.audited(request, who, {"sdn": k.cluster}, b.model_dump(), run, extra=note)

    async def put_in_force(rec: Any, token: str, digest: str) -> dict:
        """The one call. After it the watch goes on, unless it is certain that nothing was applied."""
        try:
            upid = await send(lambda: pve_ops.sdn_apply(ctx.ops, rec, token))
        except (PveUnauthorized, WriteRefused):
            k.watch.forget()
            raise
        except PveWriteUncertain:
            k.watch.sent(None)
            raise
        except PveWriteRefused:  # Proxmox may have failed after it had made it the running configuration
            now = (await survey()).digest
            if now == digest:
                k.watch.forget()
            else:
                k.watch.sent(None)
            raise
        except PveError:  # nobody could be connected to
            k.watch.forget()
            raise
        except BaseException:  # nobody knows, so it is watched
            k.watch.sent(None)
            raise
        k.watch.sent(upid if isinstance(upid, str) and UPID_RE.fullmatch(upid) else None)
        return {"ok": True, "watch": k.watch.public(), "released": True}

    async def still_so(v: Verdict) -> None:
        """Right before the call: every node's own network is as it was judged. Nobody else can touch SDN meanwhile."""
        async def one(n: str) -> bool:
            try:
                data, changes = await net.network(n)
            except (PveError, asyncio.TimeoutError):
                return False
            return netstate.digest(data, changes, net.key) == v.w.nodes[n].read.digest
        moved = [n for n, ok in zip(v.w.nodes, await asyncio.gather(*map(one, v.w.nodes))) if not ok]
        if moved:
            raise WriteRefused(409, "changed", f"The network of {', '.join(moved)} is not as it was a moment ago. Look at it again, then repeat your change.")

    async def ways_now(v: Verdict) -> tuple[dict[str, dict], list[dict], list[dict], list[str]]:
        """(node → the ways to it that answer now, `way_silent` for the others, a refusal for each node that answers by none, the silent ones as `silent_ways` has them)"""
        ways, probes = {n: net.ways(f) for n, f in v.w.nodes.items()}, list(net.probes)
        asked = {n: (own, others) if own or others else ([], probes) for n, (own, others) in ways.items()}
        answer, silent, none = await k.watch.answering(asked)
        return answer, silent, none, k.watch.not_asked(asked, answer)

    async def about(v: Verdict) -> tuple[dict, list[dict], list[str]]:
        """What the watch's record has of SDN (netwatch.SDN_KEYS), why it cannot be watched, and which ways are silent."""
        tasks, (ways, silent, none, unheard) = await asyncio.gather(net.get("/cluster/tasks"), ways_now(v))
        if "error" in tasks:
            raise WriteRefused(409, "refused", "The running tasks could not be read.", refused=[row("partial", "The running tasks could not be read.")])
        w = v.w
        mine = set()
        for _, kind, id_ in sdnmodel.touched(w.running, w.staged):
            for side in (w.running, w.staged):
                if (o := side.of(kind).get(id_)) and (zone := side.zone_of(o)):
                    mine.add(zone.id)
        return {"nodes": sorted(w.nodes, key=natural), "silent": [], "before": [str(t.get("upid")) for t in tasks["data"]], "tasks": {}, "known": [[z, n] for z, n in w.faults if z not in mine],
                "ways": ways, "quiet": [r["text"] for r in silent]}, none, unheard

    return lock
