# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 2: changing the network of a node. Admin only, ops token (Sys.Modify on /nodes, the role OvervisorNode), audited, and only with `node_config: true` in the
cluster's entry of clusters.json. The contract is in api/README.md.

    POST         /api/v1/network/{node}/check                 what a change would do, and whether it is refused; changes nothing
    POST         /api/v1/network/{node}/interfaces            stages a new VLAN, bridge or bond
    PUT, DELETE  /api/v1/network/{node}/interfaces/{iface}    stages a change, or that it goes
    GET, DELETE  /api/v1/network/{node}/staged                what is staged, by whomever; throws all of it away
    POST         /api/v1/network/{node}/apply                 puts it in force
    GET          /api/v1/network/watch                        does the node still answer? (app/netwatch.py)
    POST         /api/v1/network/watch/end                    an admin does not wait any more for a node that does not answer

Proxmox has two steps: a change is written into a second file, and only the apply puts it in force. **There is no way back from an apply**, so everything is read again right
before each step, never from the cache, and app/netguard.py says no whenever it cannot tell. The order of a write:

1. the gate, the switch, the body (422 `invalid`); then the audit's line, then the turn: one write of the cluster's networks at a time;
2. no apply is being watched (409 `busy`); everything is read; the node is as the page showed it (409 `changed`: Proxmox takes no digest here, so this is Overvisor's own);
3. the guard (409 `refused` with {code, text} per reason);
4. the node is read once more: still the same? Between this read and the call somebody else's change is not seen;
5. one call. A lost answer is 504 and is not sent again;
6. after staging the node is read again: 502 `staged_differs` when anything but the one interface changed, or that one is not as it was sent. Nothing is taken back then: the
   staged file belongs to everybody. The apply judges every line of it, whoever staged it.

For the apply the watch's file is written between 4 and 5, and it is sent through another node when one answers, so that the answer does not go out with the network.
"""

from __future__ import annotations

import asyncio
import functools
import ipaddress
import re
from dataclasses import dataclass
from typing import Annotated, Any, Awaitable, Callable, Literal

from fastapi import Depends, FastAPI, Request
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, model_validator

from . import fwwatch, netdiff, netguard, netstate, netwatch, pve_ops
from .auth import Identity
from .fwwrite import NOT_KNOWN
from .inputs import text_problem
from .netguard import row
from .netreads import FIREWALL, Reader, Seen, body_of
from .pve import PveError, PveUnauthorized, PveUnreachable
from .pve_ops import PersonRefused, PveWriteRefused, PveWriteUncertain
from .redact import CUT, redact_text
from .writes import WriteRefused

NAME_MAX = 15  # Linux takes no longer name
SCRIPT = "scripts/overvisor-token.sh ops --node-config"


# ---- values ----

def _comment(v: str) -> str:
    problem = text_problem(v)
    if problem:
        raise ValueError(problem)
    if len(v) > 200 or v != v.strip() or not v:
        raise ValueError("1 to 200 characters, without a space at either end")
    if "<%" in v or "${" in v:  # ifupdown2 reads the file as a template
        raise ValueError("without <% and ${")
    if v.startswith("#") or v.endswith("\\"):
        raise ValueError("not with # at the start or \\ at the end")
    if netstate.comment_of({"comments": v}) != v:
        raise ValueError("this looks like a password or a command, which Overvisor would not show: put it in other words")
    return v


SHORTEST = {4: 8, 6: 16}  # a shorter prefix takes the whole address space, or most of it
NO_HOST = "a host's address with its prefix, like {}; not a network, broadcast, loopback, link-local or multicast address"


def _host(version: int, like: str) -> Callable[[str], str]:
    def check(v: str) -> str:
        try:
            if not re.fullmatch(r"[0-9A-Fa-f.:]{2,45}/[0-9]{1,3}", v):
                raise ValueError
            i = ipaddress.ip_interface(v)
            net, ip = i.network, i.ip
            edge = net.num_addresses > 2 and (ip == net.network_address or version == 4 and ip == net.broadcast_address)
            if ip.version != version or edge or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
                raise ValueError
            if version == 4 and ip in ipaddress.ip_network("0.0.0.0/8") or version == 6 and (ip.ipv4_mapped or ip.is_site_local):
                raise ValueError
        except ValueError:
            raise ValueError(NO_HOST.format(like)) from None
        if net.prefixlen < SHORTEST[version]:
            raise ValueError(f"a prefix of at least /{SHORTEST[version]}")
        return str(i)
    return check


def _vids(v: str) -> str:
    """Numbers and ranges, in Proxmox's form: "2 10-20"."""
    if len(v) > 1000 or not re.fullmatch(r"[0-9]{1,4}(?:-[0-9]{1,4})?(?:[ ,]+[0-9]{1,4}(?:-[0-9]{1,4})?)*", v):
        raise ValueError("numbers and ranges from 1 to 4094, like 2-100 200")
    spans = sorted((int(a), int(b or a)) for a, _, b in (x.partition("-") for x in re.split(r"[ ,]+", v)))
    if any(not 1 <= a <= b <= 4094 for a, b in spans):
        raise ValueError("numbers and ranges from 1 to 4094, like 2-100 200")
    if any(b >= c for (_, b), (c, _) in zip(spans, spans[1:])):
        raise ValueError("no number twice")
    return " ".join(str(a) if a == b else f"{a}-{b}" for a, b in spans)


def _iface(v: str) -> str:
    if len(v) > NAME_MAX or not netstate.IFACE_RE.fullmatch(v):
        raise ValueError(f"the name of an interface, at most {NAME_MAX} characters")
    return v


def _ports(v: list[str]) -> list[str]:
    if len(set(v)) != len(v):
        raise ValueError("no interface twice")
    return sorted(v)


Iface = Annotated[str, AfterValidator(_iface)]
Ports = Annotated[list[Iface], Field(max_length=32), AfterValidator(_ports)]


class Shape(BaseModel):
    """A closed shape: no unknown key, and no value of another type."""
    model_config = ConfigDict(extra="forbid", strict=True)


class Common(Shape):
    mtu: Annotated[int, Field(ge=1280, le=65520)] | None
    autostart: bool
    comment: Annotated[str, AfterValidator(_comment)] | None


class Eth(Common):
    pass


class Addressed(Common):
    cidr: Annotated[str, AfterValidator(_host(4, "10.20.40.5/24"))] | None
    cidr6: Annotated[str, AfterValidator(_host(6, "2001:db8::5/64"))] | None


class Vlan(Addressed):
    raw_device: Iface
    id: Annotated[int, Field(ge=1, le=4094)]


class Bridge(Addressed):
    ports: Ports
    vlan_aware: bool
    vids: Annotated[str, AfterValidator(_vids)] | None

    @model_validator(mode="after")
    def _only_aware(self) -> "Bridge":
        if self.vids is not None and not self.vlan_aware:
            raise ValueError("vids: only with vlan_aware")
        return self


class Bond(Addressed):
    slaves: Annotated[Ports, Field(min_length=1)]
    mode: Literal["balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"]
    hash: Literal["layer2", "layer2+3", "layer3+4"] | None
    primary: Iface | None

    @model_validator(mode="after")
    def _fits(self) -> "Bond":
        if self.hash is not None and self.mode not in netguard.HASHED:
            raise ValueError("hash: only with balance-xor and 802.3ad")
        if self.primary is not None and (self.mode != "active-backup" or self.primary not in self.slaves):
            raise ValueError("primary: only with active-backup, and one of the slaves")
        return self


VALUES: dict[str, type[Common]] = {"eth": Eth, "vlan": Vlan, "bridge": Bridge, "bond": Bond}
OPTIONAL = {"mtu": None, "comment": None, "cidr": None, "cidr6": None, "vids": None, "hash": None, "primary": None}  # may be left out of something new, never out of a change
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Kind = Literal["eth", "vlan", "bridge", "bond"]


class Check(Shape):
    digest: Digest
    op: Literal["create", "change", "delete"]
    iface: Iface | None = None
    type: Kind | None = None
    values: dict[str, Any] | None = None


class Create(Shape):
    digest: Digest
    type: Literal["vlan", "bridge", "bond"]
    iface: Iface | None = None
    values: dict[str, Any]


class Change(Shape):
    digest: Digest
    values: dict[str, Any]


class Remove(Shape):
    digest: Digest


class Confirmed(Shape):
    digest: Digest
    confirm: Annotated[str, Field(max_length=100)]


class Applied(Confirmed):
    silent_ways: Annotated[list[Annotated[str, Field(max_length=400)]], Field(max_length=5000)] = []  # as the staged changes said it


class Ending(Shape):
    confirm: Annotated[str, Field(max_length=100)]


def invalid(errors: dict[str, str]) -> WriteRefused:
    return WriteRefused(422, "invalid", "; ".join(f"{k}: {v}" for k, v in errors.items()), errors=errors)


def parse(model: type[Shape], raw: Any) -> Any:
    """The body, or 422 with {field: text}. A text never repeats a value."""
    if not isinstance(raw, dict):
        raise invalid({"body": "a JSON object"})
    try:
        return model.model_validate(raw)
    except ValidationError as e:
        errors: dict[str, str] = {}
        for err in e.errors()[:20]:
            text = {"extra_forbidden": "unknown field", "missing": "is required"}.get(err["type"], err["msg"].removeprefix("Value error, "))
            name = str(err["loc"][0]) if err["loc"] else text.partition(":")[0]
            name = "".join(ch for ch in name if ch.isprintable())[:40] or "body"
            name = name if re.fullmatch(r"\w+", name) else redact_text(name)  # it goes into the audit too
            errors.setdefault(name, text.partition(": ")[2] if not err["loc"] else text)
        raise invalid(errors) from None


def values_for(kind: str, raw: dict | None, new: bool) -> dict:
    if raw is None:
        raise invalid({"values": "is required"})
    model = VALUES[kind]
    return parse(model, {**{k: v for k, v in OPTIONAL.items() if k in model.model_fields}, **raw} if new else raw).model_dump()


def new_name(kind: str, iface: str | None, values: dict) -> str:
    """Overvisor makes the name of a VLAN; that of a bridge or bond has a fixed form."""
    if kind == "vlan":
        name = f"{values['raw_device']}.{values['id']}"
        if iface not in (None, name):
            raise invalid({"iface": "Overvisor makes the name of a VLAN itself: leave it out"})
        if len(name) > NAME_MAX:
            raise invalid({"id": f"the name would be {name}, and Linux takes at most {NAME_MAX} characters"})
        if not netstate.IFACE_RE.fullmatch(name) or "." in values["raw_device"] or ":" in values["raw_device"]:
            raise invalid({"raw_device": "a card, a bond or a bridge"})
        return name
    form, like = {"bridge": (r"vmbr(0|[1-9][0-9]{0,3})", "vmbr0 to vmbr4094"), "bond": (r"bond(0|[1-9][0-9]?)", "bond0 to bond99")}.get(kind, (None, ""))
    if form is None:
        raise invalid({"type": "a VLAN, a bridge or a bond can be made"})
    m = re.fullmatch(form, iface or "")
    if not m or int(m[1]) > 4094:
        raise invalid({"iface": like})
    return iface


# ---- what the routes need ----

@dataclass
class Kit:
    net: Reader  # what is read before a change, and the turn (app/netreads.py)
    helpers: Any  # writes.WriteHelpers
    on: bool  # `node_config` of clusters.json
    watch: netwatch.Watch
    look_gate: Any  # netreads.look_gate
    sdn_on: bool = False  # `sdn_config`: the watch is the same for both


@dataclass
class Wanted:
    """One change of one interface."""
    op: str
    name: str
    kind: str
    values: dict | None


OFF = "Changing the network of the nodes is turned off for this cluster. It is turned on with node_config in clusters.json."
FIELDS = {k for m in VALUES.values() for k in m.model_fields}


def for_audit(body: dict, fields: set[str] = FIELDS, free: str = "comment") -> dict:
    """The body for the audit's line, which is written before the values are checked: a text that may be a secret is cut, and so is all that is no value of ours."""
    if not isinstance(body.get("values"), dict):
        return body

    def cut(k: str, v: Any) -> Any:
        if k not in fields:
            return CUT
        if isinstance(v, str):
            return netstate.comment_of({"comments": v}) if k == free else redact_text(v)
        if isinstance(v, list):
            return [redact_text(x) if isinstance(x, str) else CUT for x in v]
        return v if v is None or isinstance(v, (bool, int, float)) else CUT
    return {**body, "values": {k if k in fields else CUT: cut(k, v) for k, v in body["values"].items()}}


AGAIN = "It was not sent again: look at what is staged before you try again."


def register(app: FastAPI, k: Kit) -> None:
    h, ctx = k.helpers, k.helpers.ctx
    network, look, around, turn, key, look_gate = k.net.network, k.net.look, k.net.around, k.net.turn, k.net.key, k.look_gate

    # ---- gates ----

    def switched_on() -> None:
        if not k.on:
            raise WriteRefused(403, "node_config_off", OFF)
        if ctx.ops is None:
            raise WriteRefused(503, "writes_not_configured", "Writes not configured: the ops token is not installed")

    async def unchanged(node: str, digest: str) -> None:
        """Right before the call."""
        try:
            now = netstate.digest(*await network(node), key)
        except asyncio.TimeoutError:
            raise PveUnreachable("a read took too long") from None
        if now != digest:
            raise changed(node)

    def changed(node: str) -> WriteRefused:
        return WriteRefused(409, "changed", f"The network of {node} is not as you saw it any more: somebody else has changed it. Look at it again, then repeat your change.")

    def refused(rows: list[dict], note: dict) -> None:
        if rows:
            note["guard"] = sorted({r["code"] for r in rows})
            raise WriteRefused(409, "refused", " ".join(r["text"] for r in rows), refused=rows)
        note["guard"] = "passes"

    # ---- the one call ----

    async def send(call: Callable[[], Awaitable[Any]]) -> Any:
        try:
            return await call()
        except PersonRefused:
            raise
        except PveUnauthorized as e:
            if e.status != 403:
                raise
            raise WriteRefused(403, "node_privilege", f"The ops token may not change nodes. Give it the role OvervisorNode: {SCRIPT}", command=SCRIPT) from None
        except PveWriteRefused as e:
            if e.status in NOT_KNOWN:
                raise PveWriteUncertain("the outcome is not known", e.status, f"Proxmox answered {e.status}: it is not known whether it was saved. {AGAIN}") from None
            raise
        except PveWriteUncertain as e:
            raise PveWriteUncertain(str(e), None, f"The request reached Proxmox but no answer came back: it is not known whether it was saved. {AGAIN}") from None
        finally:
            forget()

    def forget() -> None:
        ctx.cache.invalidate(lambda key: key.startswith("network:"))

    def told(route: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        """A conflict says that what the page showed is old, so what it reads next is fresh: else it would get the same digest again."""
        @functools.wraps(route)
        async def run(*a: Any, **kw: Any) -> Any:
            try:
                return await route(*a, **kw)
            except WriteRefused as e:
                if e.status in (409, 502):
                    forget()
                raise
        return run

    # ---- a change ----

    def wanted(seen: Seen, op: str, iface: str | None, kind: str | None, raw: dict | None) -> Wanted:
        """What is asked for, against what is there. Everything that is wrong with the request itself ends here."""
        rows = {r["iface"]: r for r in seen.facts.rows}
        if op == "create":
            if kind is None:
                raise invalid({"type": "is required"})
            values = values_for(kind, raw, True)
            name = new_name(kind, iface, values)
            if name in rows or name in seen.read.running:
                raise WriteRefused(409, "refused", f"{name} exists already.", refused=[row("exists", f"{name} exists already, in what runs or in what is staged.")])
            return Wanted(op, name, kind, values)
        old = rows.get(iface or "")
        if old is None:
            raise WriteRefused(404, "not_found", f"{seen.facts.node} has no interface {iface}" if iface else "No interface is named")
        real = old.get("type")
        if kind not in (None, real):
            raise invalid({"type": "the type of an interface does not change"})
        if op == "delete":
            if raw:
                raise invalid({"values": "none for a deletion"})
            return Wanted(op, old["iface"], str(real), None)
        if real not in VALUES or old["iface"] in seen.read.locked:
            why = seen.read.locked.get(old["iface"]) or "its type is not known"
            raise WriteRefused(409, "refused", f"{iface} is read only here: {why}.", refused=[row("read_only", f"{iface} is read only here: {why}.")])
        values, was = values_for(real, raw, False), netguard.values_of(old)
        if real == "vlan" and values["id"] != was["id"]:
            raise invalid({"id": "is part of the name, and does not change"})
        if real == "vlan" and "." in iface and values["raw_device"] != was["raw_device"]:
            raise invalid({"raw_device": "is part of the name, and does not change"})
        return Wanted(op, old["iface"], real, values)

    def judge(seen: Seen, w: Wanted) -> tuple[list[dict], list[dict], list[dict]]:
        """(refused, warnings, the rows as they should be staged afterwards)"""
        rows = netguard.after_rows(seen.facts.rows, w.op, w.name, w.kind, w.values)
        no, warn = netguard.change(seen.facts, w.op, w.name, netstate.view(rows))
        return netguard.unique([*no, *netguard.rewrites(seen.facts.rows, w.name, w.values)]), warn, rows

    def before(seen: Seen, w: Wanted) -> dict:
        old = next((r for r in seen.facts.rows if r["iface"] == w.name), None)
        return {**netguard.values_of(old), "comment": netstate.comment_of(old)} if old else {}  # as it may be shown

    async def stage(request: Request, who: Identity, node: str, op: str, iface: str | None, body: Any) -> Any:
        node = ctx.check_node(node)
        kind, raw = getattr(body, "type", None), getattr(body, "values", None)
        if op == "create":  # what is wrong with the values does not need the cluster
            new_name(kind, iface, values_for(kind, raw, True))
        note: dict = {}

        async def run(rec: Any) -> tuple[int, dict]:
            async with turn:
                k.watch.refuse()
                seen = await look(node)
                if seen.digest != body.digest:
                    raise changed(node)
                w = wanted(seen, op, iface, kind, raw)
                note["iface"] = w.name
                no, _, rows = judge(seen, w)
                refused(no, note)
                await unchanged(node, body.digest)
                if op == "create":
                    await send(lambda: pve_ops.net_create(ctx.ops, rec, node, w.name, w.kind, netguard.params(w.values)))
                elif op == "delete":
                    await send(lambda: pve_ops.net_delete(ctx.ops, rec, node, w.name))
                else:
                    await send(lambda: pve_ops.net_change(ctx.ops, rec, node, w.name, w.kind, netguard.params(w.values), netguard.gone(before(seen, w), w.values)))
                return 200, await staged_now(node, rows)
        return await h.audited(request, who, {"node": node, **({"iface": iface} if iface else {})}, for_audit(body.model_dump()), run, extra=note)

    async def staged_now(node: str, rows: list[dict]) -> dict:
        """The answer after staging: is it exactly what was asked for?"""
        try:
            data, changes = await network(node)
        except (PveError, asyncio.TimeoutError):
            raise WriteRefused(502, "staged_differs", f"It was staged, but {node} could not be read afterwards. Look at what is staged before you go on.", differs=[]) from None
        got = netstate.understand({"data": data, "changes": changes}, key)
        wrong = netguard.differs(rows, [r for r in map(netdiff.plain, data) if r["iface"] != "lo"])
        if wrong:
            raise WriteRefused(502, "staged_differs", f"What is staged now is not what was sent: {'; '.join(wrong)}. Nothing was taken back. Look at what is staged.", differs=wrong)
        return {"ok": True, "digest": got.digest, "staged": list(netguard.touched(got))}

    # ---- applying ----

    def verdict(seen: Seen, more: list[dict]) -> tuple[list[dict], list[dict]]:
        no, warn = netguard.staged(seen.facts, seen.changes)
        if not any(k.net.ways(seen.facts)):
            more = [*more, row("partial", "No address in clusters.json is one of a node that was read, so nobody could be asked afterwards whether the node answers.")]
        return netguard.unique([*no, *more]), warn

    def nothing(seen: Seen) -> bool:
        return seen.read.difference is None

    # ---- routes ----

    @app.get("/api/v1/network/watch")
    async def watching():
        return {"watch": k.watch.public(), **({"blocked": k.watch.blocked} if k.watch.blocked else {})}

    @app.post("/api/v1/network/watch/end")
    @told
    async def end_watch(request: Request, who: Identity = Depends(h.own_gate)):
        """Sends nothing to Proxmox: only Overvisor's own waiting ends. It needs the switch of what is waited for."""
        if not (k.watch.r and k.watch.r.get("kind") == "sdn" and k.sdn_on):
            switched_on()
        b = parse(Ending, await body_of(request))

        async def run(rec: Any) -> tuple[int, dict]:
            k.watch.stop(b.confirm, who.shown)
            return 200, {"ok": True, "watch": k.watch.public()}
        return await h.audited(request, who, k.watch.target(), {"confirm": redact_text(b.confirm)}, run)

    @app.post("/api/v1/network/{node}/check")
    @told
    async def check(node: str, request: Request, who: Identity = Depends(look_gate)):
        switched_on()
        node, b = ctx.check_node(node), parse(Check, await body_of(request))
        seen = await look(node)
        if seen.digest != b.digest:
            raise changed(node)
        try:
            w = wanted(seen, b.op, b.iface, b.type, b.values)
        except WriteRefused as e:
            if e.error != "refused":
                raise
            return {"ok": False, "refused": e.extra["refused"], "warnings": [], "before": {}, "after": {}, "name": b.iface}
        no, warn, rows = judge(seen, w)
        if k.watch.busy:
            no = [row("busy", k.watch.why()), *no]
        new = next((r for r in rows if r["iface"] == w.name), None)
        return {"ok": not no, "refused": no, "warnings": warn, "before": before(seen, w), "after": netguard.values_of(new) if new else {}, "name": w.name}

    @app.post("/api/v1/network/{node}/interfaces")
    @told
    async def create(node: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        b = parse(Create, await body_of(request))
        return await stage(request, who, node, "create", b.iface, b)

    @app.put("/api/v1/network/{node}/interfaces/{iface}")
    @told
    async def change(node: str, iface: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, node, "change", name_in_path(iface), parse(Change, await body_of(request)))

    @app.delete("/api/v1/network/{node}/interfaces/{iface}")
    @told
    async def delete(node: str, iface: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        return await stage(request, who, node, "delete", name_in_path(iface), parse(Remove, await body_of(request)))

    def name_in_path(iface: str) -> str:
        try:
            return _iface(iface)
        except ValueError as e:
            raise invalid({"iface": str(e)}) from None

    @app.get("/api/v1/network/{node}/staged")
    async def staged(node: str, who: Identity = Depends(look_gate)):
        node = ctx.check_node(node)
        seen, more = await asyncio.gather(look(node), around([node]))
        r = seen.read
        if nothing(seen):
            return {"digest": seen.digest, "text": None, "interfaces": [], "refused": [], "warnings": [], "recovery": [], "silent_ways": [], "nothing": True}
        no, warn = verdict(seen, more)
        ways = {node: k.net.ways(seen.facts)} if any(k.net.ways(seen.facts)) else {}
        answer, silent, none = await k.watch.answering(ways)
        no, warn = netguard.unique([*no, *none]), [*warn, *silent]
        if k.watch.busy:
            no = [row("busy", k.watch.why()), *no]
        return {"digest": seen.digest, "text": r.changes, "interfaces": list(netguard.touched(r)), "refused": no, "warnings": warn,
                "recovery": netguard.recovery(seen.facts, r.changes or ""), "silent_ways": k.watch.not_asked(ways, answer), "nothing": False}

    def named(node: str, confirm: str) -> None:
        if confirm != node:
            raise WriteRefused(409, "confirm_mismatch", f"Type the name ({node}) to confirm")

    @app.delete("/api/v1/network/{node}/staged")
    @told
    async def throw_away(node: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        node, b = ctx.check_node(node), parse(Confirmed, await body_of(request))
        named(node, b.confirm)

        async def run(rec: Any) -> tuple[int, dict]:
            async with turn:
                k.watch.refuse()
                try:
                    data, changes = await network(node)
                except asyncio.TimeoutError:
                    raise PveUnreachable("a read took too long") from None
                if netstate.digest(data, changes, key) != b.digest:
                    raise changed(node)
                if changes in (None, ""):
                    raise WriteRefused(409, "refused", "Nothing is staged.", refused=[row("nothing", f"Nothing is staged on {node}.")])
                await send(lambda: pve_ops.net_revert(ctx.ops, rec, node))
                try:
                    _, left = await network(node)
                except (PveError, asyncio.TimeoutError):
                    left = None
                if left:
                    raise WriteRefused(502, "staged_differs", f"Something is still staged on {node}: somebody has staged it at the same moment. Look at it again.", differs=[])
                return 200, {"ok": True}
        return await h.audited(request, who, {"node": node}, b.model_dump(), run)

    @app.post("/api/v1/network/{node}/apply")
    @told
    async def apply(node: str, request: Request, who: Identity = Depends(h.write_gate)):
        switched_on()
        node, b = ctx.check_node(node), parse(Applied, await body_of(request))
        named(node, b.confirm)
        note: dict = {}

        async def run(rec: Any) -> tuple[int, dict]:
            async with turn:
                k.watch.refuse()
                seen, more = await asyncio.gather(look(node), around([node]))
                if seen.digest != b.digest:
                    raise changed(node)
                if nothing(seen):
                    raise WriteRefused(409, "refused", "Nothing is staged.", refused=[row("nothing", f"Nothing is staged on {node}.")])
                note["interfaces"] = list(netguard.touched(seen.read))
                refused(verdict(seen, more)[0], note)
                asked = {node: k.net.ways(seen.facts)}
                ways, silent, none = await k.watch.answering(asked)
                refused(none, note)
                k.watch.as_shown(k.watch.not_asked(asked, ways), b.silent_ways)
                own, others = ways[node]["own"], ways[node]["others"]
                await unchanged(node, b.digest)
                if k.net.firewall_busy():  # it began during the reads
                    refused([FIREWALL], note)
                k.watch.arm(node, who.shown, own, others, seen.changes, netguard.recovery(seen.facts, seen.read.changes or ""), quiet=[r["text"] for r in silent])
                through = fwwatch.First(ctx.ops, others[0]) if others else ctx.ops
                try:
                    upid = await send(lambda: pve_ops.net_apply(through, rec, node))
                except PveWriteUncertain:
                    k.watch.sent(None)
                    raise
                except (PveError, WriteRefused):  # Proxmox said no, or nobody could be connected to
                    k.watch.forget()
                    raise
                except BaseException:  # nobody knows, so it is watched
                    k.watch.sent(None)
                    raise
                k.watch.sent(upid)
                return 200, {"ok": True, "watch": k.watch.public()}
        return await h.audited(request, who, {"node": node}, b.model_dump(), run, extra=note)
