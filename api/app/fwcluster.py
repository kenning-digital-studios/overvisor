# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phases 3 and 4: changing the security groups, aliases and IP sets of the cluster, its rules, `policy_in` and `enable`. Admin only, ops token
(Sys.Modify on `/`), audited. The contract is in api/README.md.

    POST               /api/v1/firewall/groups
    PUT, DELETE        /api/v1/firewall/groups/{group}                     its comment (Proxmox renames a group by writing every node's file)
    POST               /api/v1/firewall/groups/{group}/rules               Proxmox makes a new rule rule 0
    PUT, DELETE        /api/v1/firewall/groups/{group}/rules/{pos}
    POST               /api/v1/firewall/groups/{group}/rules/{pos}/move
    POST               /api/v1/firewall/aliases, …/ipsets
    PUT, DELETE        /api/v1/firewall/aliases/{name}, …/ipsets/{name}
    POST, PUT, DELETE  /api/v1/firewall/ipsets/{name}/entries
    POST               /api/v1/firewall/check                              the same up to the last step; changes nothing

and the routes that app/fwdoors.py names. **What reaches a node is changed only when app/fweval.py says that every door is open afterwards**, and is checked again after
it was saved (app/fwwatch.py). The order of a write is that of app/fwwrite.py, whose path it takes. What is different is the guard, in this order,
each a 409 `lockout_guard` with nothing sent:

1. the guard is set up, the cluster is whole, `console_guest` can be right (as for a guest; `console_guest_unknown` when it names a container that is silent);
2. `backend_unverified`: every node uses iptables, in a version this release was checked against, and nothing keeps one from loading its files (app/fwload.py).
   When something does, only a change that repairs all of it goes on: it loads everything that was held back at once, so every door is judged on the state after it,
   whoever uses the object;
3. `usage_unknown`: every rule and every IP set of the cluster, the nodes, the VNets and the guests was read just now;
4. `reaches_vnet`: app/fwuse.py, on the state before the change and on the one after it;
5. `console_guest`, `console_guest_unknown`: check 6 for each guest that uses the object.

The cluster's own rules and options need 1 only: no guest uses them, and app/fweval.py knows both backends. For them, and for an object that a rule of the cluster
or of a node uses, or Proxmox itself: `admin_sources` is set up too, the addresses in clusters.json are those of nodes and answer (not asked while the firewall is off before and after), and after `changed` and
the names comes the evaluator, whose `check` is that of the first door that is not surely open. Turning the firewall on also waits for HA. Turning it off needs none of
this. 409 `watch_running`: the change before this one is still being checked. 409 `busy`: the network of a node was applied, and it is not known yet that the node answers
(app/netwatch.py); both changes are about how a node is reached. Turning the firewall off does not wait for that either.

Then the same as for a guest: `changed`, names that must exist, `in_use`, `not_empty`, and the typed name: the object's, for a deletion and for a change that
closes a guest which may have accepted something (`closes`).

Right before the call the cluster's own lists are read again: when one is not what was judged, `changed`. What Proxmox or another program changes in the file of a node or a guest
between the reads and the call is not seen then: the doors are judged once more afterwards (app/fwwatch.py).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from typing import Annotated, Any, Callable

from fastapi import Depends, FastAPI, Request
from pydantic import AfterValidator

from . import fwdoors, fwguard, fwuse, fwview, fwwatch, fwwrite, pve_ops
from .auth import Identity
from .fwwrite import Body, Comment, Decision, Digest, EntryAdd, Fresh, Kit, NamedDelete, Plan, Shared, Short, Site, invalid
from .pve import PveError
from .writes import WriteRefused

FILTERS = "a set of that name limits the addresses a guest's net{} may send from"
REPAIR = "Repair that first. Until then only a change that repairs it is let through, and only when every door is open on every node afterwards."
NO_GROUP = "a rule of a security group is in or out"
NO_IFACE = "a rule of a security group has no interface here; a guest's rule that names the group can have one"
HAS_IFACE = "this rule has an interface, which Overvisor cannot set in a security group: change it in Proxmox"


def _group(v: str) -> str:
    if not fwwrite.GROUP_RE.fullmatch(v):
        raise ValueError("2 to 18 letters, digits, - and _, starting with a letter")
    return v.lower()  # as Proxmox reads it back


class GroupAdd(Body):
    digest: Digest | None
    name: Annotated[str, AfterValidator(_group)]
    comment: Comment | None = None


class GroupEdit(Body):
    """A comment that is left out is removed."""
    digest: Digest
    comment: Comment | None = None


class GroupDelete(Body):
    digest: Digest
    confirm: Short | None = None


# ---- what a plan is made from ----

@dataclass
class ClusterFresh(Fresh):
    """`rules` are those of the security group in the path; `options`, `nets` and the like are a guest's and empty."""
    state: fwuse.State = field(default_factory=fwuse.State)
    group_rows: list[dict] = field(default_factory=list)  # as `named` and `free` want them: with `name`
    cluster_name: str | None = None  # for `enable`

    its = "the cluster's firewall"
    owner = "the cluster"
    may_name_no = "the cluster has no"

    def used_by(self, kind: str, name: str) -> list[dict]:
        return fwuse.used_by(self.state, (kind, name.lower()))

    def means_the_clusters(self, name: str) -> None:
        """A guest's question: here the name is the cluster's."""

    def set_takes_no_place(self, name: str) -> None:
        """409 `in_use` for a new IP set, or a new name of one, that a rule names in the bare form and that so far is SDN's: Proxmox takes the cluster's first.
        The rules of a security group count, and those of the guests that have no set of that name themselves."""
        used = bare_set_uses(self.state, name)
        if used and self.listed_set("sdn", name):
            self._takes_the_place(used, "SDN's IP set", "the cluster's")

    def rule_problems(self, params: dict, old: dict | None = None) -> dict[str, str]:
        if old and old.get("iface") not in (None, ""):
            return {"iface": HAS_IFACE}  # without it the rule would match more
        return super().rule_problems(params, old)


def bare_set_uses(state: fwuse.State, name: str) -> list[dict]:
    """The rules of security groups and guests that name an IP set `+name` which is not the guest's own."""
    return [{"group": g, **u} for g, rows in sorted(state.groups.items()) for u in fwwrite.bare_uses("ipset", name, rows)] + [
        {**g.row, **u} for g in sorted(state.guests, key=lambda g: g.vmid) if ("ipset", name) not in g.own for u in fwwrite.bare_uses("ipset", name, g.rules)]


def _groups_digest(now: Fresh) -> str | None:
    return fwwrite._now(now.group_rows)


def _plan(apply: Any, b: Any, watch: Any, **kw: Any) -> Plan:
    return Plan(apply, {}, [], b.digest, watch, **kw)


def plan_group_add(f: ClusterFresh, b: GroupAdd, _: dict) -> Plan:
    f.seen(f.group_rows, b.digest)
    f.free(f.group_rows, b.name, "name")
    return _plan(lambda ops, rec, at: pve_ops.fw_group_add(ops, rec, b.name, b.comment), b, _groups_digest, fields={"group": "name"}, sends_digest=False)


def plan_group_edit(f: ClusterFresh, b: GroupEdit, at_: dict) -> Plan:
    f.seen(f.group_rows, b.digest)
    name = f.named(f.group_rows, at_["group"], "security group")["name"]
    return _plan(lambda ops, rec, at: pve_ops.fw_group_comment(ops, rec, name, b.comment, b.digest), b, _groups_digest)


def plan_group_delete(f: ClusterFresh, b: GroupDelete, at_: dict) -> Plan:
    f.seen(f.group_rows, b.digest)
    name = f.named(f.group_rows, at_["group"], "security group")["name"]
    f.unused("group", name)
    n = len(f.rules)
    if n:
        raise WriteRefused(409, "not_empty", f"This security group still has {n} rule{'' if n == 1 else 's'}: remove {'it' if n == 1 else 'them'} first", rules=n)
    return _plan(lambda ops, rec, at: pve_ops.fw_group_delete(ops, rec, name), b, _groups_digest, own_name=name, confirm=b.confirm, sends_digest=False)


def in_group(plan: Any) -> Any:
    """A plan for a rule of the group in the path."""
    def of(f: ClusterFresh, b: Any, at_: dict) -> Plan:
        f.named(f.group_rows, at_["group"], "security group")
        return plan(f, b, at_)
    return of


def _with(op: str, path: tuple[str, ...] | None = None, plan: Any = None) -> tuple:
    """A guest's operation of that name, on an object of the cluster."""
    model, theirs, where = fwwrite.OPS[op]
    return model, plan or theirs, where if path is None else path


# op (as `check` names it) → (body, plan, what stands in the path)
OPS: dict[str, tuple] = {
    "group_add": (GroupAdd, plan_group_add, ()),
    "group_edit": (GroupEdit, plan_group_edit, ("group",)),
    "group_delete": (GroupDelete, plan_group_delete, ("group",)),
    "rule_add": _with("rule_add", ("group",), in_group(fwwrite.plan_rule_add)),
    "rule_edit": _with("rule_edit", ("group", "pos"), in_group(fwwrite.plan_rule_edit)),
    "rule_move": _with("rule_move", ("group", "pos"), in_group(fwwrite.plan_rule_move)),
    "rule_delete": _with("rule_delete", ("group", "pos"), in_group(fwwrite.plan_rule_delete)),
    **{op: _with(op) for op in ("alias_add", "alias_edit", "alias_delete", "ipset_add", "ipset_edit", "ipset_delete", "entry_add", "entry_edit", "entry_delete")},
}


def _closes(op: str, closed: list[dict], name: str) -> str:
    guests = [fwuse.title(g["vmid"], g["name"]) for g in closed]
    said = f"the firewall of {guests[0]} allows" if len(guests) == 1 else \
        f"the firewalls of {len(guests)} guests allow no new inbound connection: {fwuse.listed([g.removeprefix('guest ') for g in guests])}"
    said += " no new inbound connection" if len(guests) == 1 else ""
    return f"After this change {said}. Type the name of the {fwuse.WORDS[op]} ({name}) to confirm."


# ---- routes ----

def register(app: FastAPI, k: Kit, shared: Shared, watch: fwwatch.Watch, net_busy: Callable[[], str | None] = lambda: None) -> None:
    """net_busy: why a change has to wait for the network of a node; None: it has not."""
    h, ctx, need = k.helpers, k.helpers.ctx, shared.need
    doors = fwdoors.Doors(k.client, k.guard, k.view, watch)

    async def judge(back: fwwatch.Back) -> fwwatch.Judged:
        return await doors.judge(await shared.rows(), back)
    watch.k.judge, watch.k.safe = judge, doors.safe

    def networks_rest() -> None:
        if why := net_busy():
            raise WriteRefused(409, "busy", f"{why} Until then the cluster's firewall is not changed either; it can be turned off.")

    async def unchanged(cluster: dict) -> None:
        """409 `changed` when a list of the cluster is not what was judged. A digest covers one list, and for a new rule Proxmox compares none."""
        judged = fwwatch.shapes(fwwatch.lists_of(cluster))
        now = fwwatch.shapes(await fwwatch.read_lists(need))
        if any(now[k_] != was for k_, was in judged.items()):
            raise fwwrite.changed(ClusterFresh.its)

    def fresh_of(cluster: dict, group: str | None, state: fwuse.State, refs: list[dict], macros: list[dict]) -> ClusterFresh:
        """cluster: the reads of the view, every one of which has answered (`state.unread` is empty)."""
        entries = {name: r["data"] for name, r in cluster["ipset_entries"]}
        rules = next((r["data"] for name, r in cluster["group_rules"] if group and name.lower() == group.lower()), [])
        return ClusterFresh(kind="", name="", nets={}, options={}, rules=rules, aliases=cluster["aliases"]["data"], ipsets=cluster["ipsets"]["data"], entries=entries,
                            cluster_on=state.cluster_on, groups=set(state.groups), group_rules=state.groups, node={}, refs=refs, macros=macros, state=state,
                            group_rows=[{**g, "name": g["group"]} for g in cluster["groups"]["data"]])

    class ClusterSite(Site):
        ops = {**OPS, **fwdoors.OPS}
        its = ClusterFresh.its
        vmid = None

        def __init__(self, at: dict):
            self.at = at
            self.reaches = False  # does the change reach the nodes, so that every door is judged?
            self.watched = False  # and is it checked afterwards?

        def target(self) -> dict:
            return dict(self.at)

        def allowed(self, op: str, body: Body) -> None:
            fwwrite.not_reserved(op, body, self.at, FILTERS)
            rule = getattr(body, "rule", None)
            self.things: list[fwuse.Thing] = []
            if op in fwdoors.OPS:
                return
            if rule is not None and rule.type == "group":
                raise invalid({"type": NO_GROUP})
            if rule is not None and rule.iface is not None:
                raise invalid({"iface": NO_IFACE})
            self.things = fwuse.touched(op, self.at, body)

        async def standing(self) -> str:
            return k.view.said(self.things) if self.things else "not known"  # of the cluster's own rules the line `checked` has the verdicts

        async def guarded(self, op: str, body: Body, note: dict) -> tuple[fwdoors.Seen, list[fwuse.Guest]]:
            """(everything that was read, the guests that use the object or that start to filter), or the refusal."""
            def refuse(no: dict | None, basis: str | None = None) -> None:
                if no:
                    note["guard"] = no["check"]
                    if basis:
                        note["basis"] = basis
                    raise WriteRefused(409, "lockout_guard", f"{no['reason']} {no['fix']}", **no)
            since = k.guard.now()  # nothing that was sent to a container before this request
            rows = await shared.rows()
            not_whole, console = await asyncio.gather(k.guard.whole(rows, fwguard.IT), k.guard.console(rows, since))
            no = k.guard.cluster_verdict(not_whole, console, rows)
            refuse(no, "stated" if no and no["check"] in ("console_guest_missing", "console_guest_unknown") else None)
            if op in fwdoors.OPS:
                self.reaches = True
                refuse(k.guard.doors_verdict())
            seen = await doors.look(rows)
            refuse(seen.all.slow)
            if op == "enable":
                refuse(await doors.moving())
                guests = fwdoors.starts(seen.all.state)
            elif op in fwdoors.OPS:
                guests = []
            else:
                refuse(seen.all.backend or (seen.all.held if k.guard.doors_verdict() else None))
                guests = self.users(seen.all.state, refuse)
                self.reaches = self.reaches or seen.all.held is not None
            if self.reaches:
                # while no node loads the change, nothing is checked afterwards, and a silent address takes nothing back
                refuse(k.guard.doors_verdict() or seen.facts.unclear or (None if self.stays_off(op, seen.all.state) else await doors.silent()))
            no, basis = k.guard.users_verdict(await k.view.users(guests, since), console, rows, "starts to filter then" if op == "enable" else "uses it")
            refuse(no, basis)
            note["guard"] = "passes"
            if basis:
                note["basis"] = basis
            return seen, guests

        @staticmethod
        def stays_off(op: str, state: fwuse.State) -> bool:
            """The cluster's firewall is off before the change and after it: no node loads it, so none can be cut off by it."""
            return op != "enable" and state.cluster_on is False

        def users(self, state: fwuse.State, refuse: Any) -> list[fwuse.Guest]:
            """The guests that use one of the objects, when no VNet does. `reaches`: a node does too."""
            found = [(t, fwuse.uses(state, t)) for t in self.things]
            for t, u in found:
                refuse(fwuse.refusal(state, t, u))
                self.reaches = self.reaches or fwuse.on_nodes(u)
            return sorted({g.vmid: g for _, u in found for g in u.guests}.values(), key=lambda g: g.vmid)

        async def turn_off(self, op: str, body: Body, note: dict) -> Decision:
            """The way out: it closes no door, so nothing about the cluster needs to be known. It goes through an address that has quorum: Proxmox takes no change elsewhere, and
            what a node without quorum says may be old. When none has, it is tried as any other change."""
            endpoint, quorate, name, names = await doors.answering()
            try:
                got = fwview.shaped(await asyncio.wait_for(watch.k.probes[endpoint].get("/cluster/firewall/options"), fwview.TIMEOUT), dict)
            except (PveError, asyncio.TimeoutError):
                got = {}
            options = got["data"] if "data" in got else await need("/cluster/firewall/options", dict)
            f = ClusterFresh(kind="", name="", nets={}, options=options, rules=[], aliases=[], ipsets=[], entries={}, cluster_on=None, groups=set(), group_rules={}, node={}, cluster_name=name)
            note["guard"] = "turns it off"
            p = self.ops[op][1](f, body, self.at)
            if quorate:
                p = replace(p, apply=lambda ops, rec, at, send=p.apply: send(fwwatch.First(ops, endpoint), rec, at))
            return Decision(p, pve_ops.FwDatacenter(), {"guests": [], "closes": [], "doors": fwdoors.when_off(p.options, names)}, None, {}, sent=lambda saved: watch.supersede() if saved else None)

        async def decide(self, op: str, body: Body, note: dict) -> Decision:
            if op == "enable" and not body.enable:
                return await self.turn_off(op, body, note)
            watch.refuse()
            networks_rest()
            seen, guests = await self.guarded(op, body, note)
            all_ = seen.all
            rule = getattr(body, "rule", None)

            async def nothing() -> list:
                return []
            new = (getattr(body, "name", None) or getattr(body, "rename", None)) if op in ("ipset_add", "ipset_edit") else None
            named = new and bare_set_uses(all_.state, new)  # so far it may be SDN's
            refs, macros = await asyncio.gather(need("/cluster/firewall/refs") if rule is not None or isinstance(body, EntryAdd) or named else nothing(),
                                                need("/cluster/firewall/macros") if rule is not None and rule.macro else nothing())
            f = fresh_of(all_.cluster, self.at.get("group"), all_.state, refs, macros)
            options, own = all_.cluster["options"]["data"], op in fwdoors.OPS
            if own:
                f = replace(f, options=options, rules=all_.state.cluster, cluster_name=seen.facts.name)
            p = self.ops[op][1](f, body, self.at)
            after = fwuse.after(all_.state, op, self.at, body, p.rules)

            def refuse(no: dict | None) -> None:
                if no:
                    note["guard"] = no["check"]
                    raise WriteRefused(409, "lockout_guard", f"{no['reason']} {no['fix']}", **no)
            if {g.vmid for g in self.users(after, refuse)} - {g.vmid for g in guests}:  # not possible today: no request makes a guest name something
                refuse(fwguard.refusal("usage_unknown", "After this change more guests would use it than now.", fwuse.IN_PROXMOX))
            if not self.stays_off(op, all_.state) and (why := ctx.no_token()):
                refuse(fwguard.refusal("no_way_back", why, fwuse.IN_PROXMOX))
            left = None if own else fwuse.not_loaded(after, True)  # of the cluster's own rules the evaluator says it
            refuse(left and ({**all_.held, "fix": REPAIR} if all_.held else left))
            facts, arm = {}, None

            async def last() -> None:
                if not self.stays_off(op, all_.state) and (why := await ctx.undo_problem("/", "Sys.Modify")):
                    refuse(fwguard.refusal("no_way_back", why, fwuse.IN_PROXMOX))
                await unchanged(all_.cluster)
                networks_rest()  # an apply may have begun during the reads
            if self.reaches or own:
                if not own:  # it may reach a node only after the change
                    refuse(k.guard.doors_verdict() or seen.facts.unclear)
                rows = seen.judge(after, p.options if own else options)
                note["doors"] = fwdoors.counts(rows)
                before = seen.judge()
                no = fwdoors.closed(rows, before)
                if no:
                    note["guard"] = no.extra["check"]
                    raise no
                facts, self.reaches = {"doors": rows}, True
                self.watched = not self.stays_off(op, all_.state)
                back = fwdoors.back_of(op, self.at, body, p, options, f.rules, {
                    "aliases": f.aliases, "ipsets": f.ipsets, "entries": f.entries, "groups": all_.cluster["groups"]["data"]}) if self.watched else None
                if back and not fwwatch.sendable(back):
                    refuse(fwguard.refusal("no_way_back", "What this change replaces holds something that Overvisor cannot send, so it could not take the change back.", fwuse.IN_PROXMOX))

                def arm(rec: Any) -> None:
                    rec.checked({"doors": note["doors"]})
                    if back:
                        after_ = fwwatch.with_list(fwwatch.shapes(fwwatch.lists_of(all_.cluster)), back, back.after)
                        watch.arm(rec.id, back, seen.names, {**self.target(), **({"for": rec.base["user"]} if ctx.signins is not None else {})}, fwdoors.said(before), fwwatch.mark(after_), seen)
            sent = watch.sent if self.watched else None
            if own:
                closes = [g.row for g in fwdoors.closing(all_.state, guests)] if op == "enable" else []
                return Decision(p, pve_ops.FwDatacenter(), {"guests": [g.row for g in guests], "closes": closes, **facts}, None, {}, last, arm, sent)
            closed = [g.row for g in fwuse.closed_by(all_.state, after, guests)]
            kind, name = self.things[0]
            typed = getattr(body, "confirm", None) == name
            return Decision(p, pve_ops.FwCluster(name if kind == "group" else None), {"guests": [g.row for g in guests], "closes": closed, **facts},
                            _closes(kind, closed, name) if closed and not typed else None, {"closes": closed}, last, arm, sent)

        async def again(self) -> Fresh:
            fw = "/cluster/firewall"
            if not self.things:
                options, rules = await asyncio.gather(need(f"{fw}/options", dict), need(f"{fw}/rules"))
                return ClusterFresh(kind="", name="", nets={}, options=options, rules=rules, aliases=[], ipsets=[], entries={}, cluster_on=None, groups=set(), group_rules={}, node={})
            groups, named = await asyncio.gather(need(f"{fw}/groups", name="group"), shared.objects(fw))
            mine = next((g["group"] for g in groups if g["group"].lower() == self.at.get("group", "").lower()), None)
            rules = await need(f"{fw}/groups/{mine}") if mine else None  # a group that is gone is not the one from before
            return ClusterFresh(kind="", name="", nets={}, options={}, rules=rules, cluster_on=None, groups=set(), group_rules={}, node={}, **named,
                                group_rows=[{**g, "name": g["group"]} for g in groups])

        def drop(self) -> None:
            """The firewall of everything: a guest's rule can have an error because of an alias, and its choices name the cluster's objects."""
            ctx.cache.invalidate(lambda key: key.startswith(("fw:", "vm:fw:", "vm:fwchoices:")))

        async def answer(self) -> dict:
            """Reading what the page shows took longer than the change: the page asks for it itself."""
            return {"firewall": None, "objects": None, **({"watch": watch.public() if self.watched else None} if self.reaches or not self.things else {})}

    async def write(request: Request, who: Identity, op: str, **where: str) -> dict:
        return await shared.write(request, who, ClusterSite(shared.path(**where)), op)

    base = "/api/v1/firewall"

    @app.get(f"{base}/doors")
    async def fwc_doors():
        async def fetch() -> dict:
            return await doors.page(await shared.rows())
        got = await k.view.cached("fw:doors", "firewall", fetch)
        return {"data": {**got.value, "watch": watch.public()}, "fetched_at": got.fetched_at, "stale": got.stale}

    @app.get(f"{base}/watch")
    async def fwc_watch():
        """From memory: it answers also while no node does."""
        return {"data": {"watch": watch.public()}, "fetched_at": ctx.wall(), "stale": False}

    @app.post(f"{base}/rules")
    async def fwc_cluster_rule_add(request: Request, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "cluster_rule_add")

    @app.put(base + "/rules/{pos}")
    async def fwc_cluster_rule_edit(request: Request, pos: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "cluster_rule_edit", pos=pos)

    @app.post(base + "/rules/{pos}/move")
    async def fwc_cluster_rule_move(request: Request, pos: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "cluster_rule_move", pos=pos)

    @app.delete(base + "/rules/{pos}")
    async def fwc_cluster_rule_delete(request: Request, pos: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "cluster_rule_delete", pos=pos)

    @app.put(f"{base}/options")
    async def fwc_options(request: Request, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "cluster_options")

    @app.post(f"{base}/enable")
    async def fwc_enable(request: Request, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "enable")

    @app.post(f"{base}/groups")
    async def fwc_group_add(request: Request, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "group_add")

    @app.put(base + "/groups/{group}")
    async def fwc_group_edit(request: Request, group: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "group_edit", group=group)

    @app.delete(base + "/groups/{group}")
    async def fwc_group_delete(request: Request, group: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "group_delete", group=group)

    @app.post(base + "/groups/{group}/rules")
    async def fwc_rule_add(request: Request, group: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "rule_add", group=group)

    @app.put(base + "/groups/{group}/rules/{pos}")
    async def fwc_rule_edit(request: Request, group: str, pos: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "rule_edit", group=group, pos=pos)

    @app.post(base + "/groups/{group}/rules/{pos}/move")
    async def fwc_rule_move(request: Request, group: str, pos: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "rule_move", group=group, pos=pos)

    @app.delete(base + "/groups/{group}/rules/{pos}")
    async def fwc_rule_delete(request: Request, group: str, pos: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "rule_delete", group=group, pos=pos)

    @app.post(f"{base}/aliases")
    async def fwc_alias_add(request: Request, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "alias_add")

    @app.put(base + "/aliases/{name}")
    async def fwc_alias_edit(request: Request, name: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "alias_edit", name=name)

    @app.delete(base + "/aliases/{name}")
    async def fwc_alias_delete(request: Request, name: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "alias_delete", name=name)

    @app.post(f"{base}/ipsets")
    async def fwc_ipset_add(request: Request, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "ipset_add")

    @app.put(base + "/ipsets/{name}")
    async def fwc_ipset_edit(request: Request, name: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "ipset_edit", name=name)

    @app.delete(base + "/ipsets/{name}")
    async def fwc_ipset_delete(request: Request, name: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "ipset_delete", name=name)

    @app.post(base + "/ipsets/{name}/entries")
    async def fwc_entry_add(request: Request, name: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "entry_add", name=name)

    @app.put(base + "/ipsets/{name}/entries")
    async def fwc_entry_edit(request: Request, name: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "entry_edit", name=name)

    @app.delete(base + "/ipsets/{name}/entries")
    async def fwc_entry_delete(request: Request, name: str, who: Identity = Depends(h.write_gate)):
        return await write(request, who, "entry_delete", name=name)

    @app.post(f"{base}/check")
    async def fwc_check(request: Request, who: Identity = Depends(shared.check_gate)):
        return await shared.check(request, ClusterSite({}))
