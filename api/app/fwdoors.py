# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: is every door still open after a change? The cluster's rules, `policy_in`, turning its firewall on and off, and every object that reaches a
node, judged by app/fweval.py on facts that are read now. The contract is in api/README.md; the routes are in app/fwcluster.py.

    GET                /api/v1/firewall/doors                 the table, as it is and as it would be with the firewall on
    GET                /api/v1/firewall/watch                 the check after the last change (app/fwwatch.py)
    POST               /api/v1/firewall/rules                 Proxmox makes a new rule rule 0
    PUT, DELETE        /api/v1/firewall/rules/{pos}
    POST               /api/v1/firewall/rules/{pos}/move
    PUT                /api/v1/firewall/options               `policy_in` only
    POST               /api/v1/firewall/enable                on and off, with the cluster's name typed

**A change is sent only when every check passes for every node on the configuration after it.** `blocked` and `unknown` are both a refusal, and so is an answer
that has no row for a node or a check. There is no force. While a door is shut already, that leaves the changes that open all of them, and turning the firewall
off: that needs nothing but the current digest and the typed name, because it closes no door and is the way out when nothing else can be told."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from typing import Any

from pydantic import StrictBool

from . import fwaround, fweval, fwguard, fwstate, fwuse, fwview, fwwatch, fwwrite, pve_ops
from .fwwrite import Body, Digest, Plan, Policy, RuleAdd, RuleDelete, RuleEdit, RuleMove, Short, invalid
from .pve import PveError, PveHttpError, PveUnauthorized, PveUnreachable
from .writes import WriteRefused

DOORS = {"console": "Overvisor to port 8006", "admin_web": "the admins to port 8006", "admin_ssh": "the admins to SSH", "peers_web": "the other nodes to port 8006",
         "peers_ssh": "the other nodes to SSH", "peers_migration": "migrations without encryption", "corosync": "corosync", "served": "the storage that the node serves to the others", "outbound": "what the node sends", "overvisor_guest": "the guest that carries Overvisor"}
EVERY = "Nothing was sent: after a change every door must be open on every node."
ALREADY = f"{EVERY} One is not open now either. Until all are, only a change that opens all of them is let through, and turning the cluster's firewall off."
NO_IFACE = "a rule of the cluster has no interface here: it would have to exist on every node. Set it in Proxmox"
HAS_IFACE = "this rule has an interface, which Overvisor cannot set for the cluster: change it in Proxmox"
FORWARD = "this is a forward rule, which Overvisor does not change: change it in Proxmox"
MOVING = ("migrate", "relocate", "request_start_balance")
HA_FIX = "Wait until it has ended and try again."


class OwnRuleAdd(RuleAdd):
    no_iface = NO_IFACE


class OwnRuleEdit(RuleEdit):
    no_iface = NO_IFACE


class ClusterOptions(Body):
    """policy_in: null: not set any more, which is Proxmox's DROP."""
    digest: Digest
    policy_in: Policy | None


class Enable(Body):
    digest: Digest
    enable: StrictBool
    confirm: Short | None = None


# ---- the plans ----

def _options_digest(now: Any) -> str | None:
    return fwstate.text(now.options.get("digest"))


def _seen(f: Any, digest: str) -> None:
    if fwstate.text(f.options.get("digest")) != digest:
        raise fwwrite.changed(f.its)


def plan_edit(f: Any, b: RuleEdit, at: dict) -> Plan:
    old = f.rule(at["pos"], b.digest)
    if str(old.get("type")).lower() == "forward":
        raise invalid({"type": FORWARD})
    if old.get("iface") not in (None, ""):
        raise invalid({"iface": HAS_IFACE})  # without it the rule would match more
    return fwwrite.plan_rule_edit(f, b, at)


def plan_options(f: Any, b: ClusterOptions, _: dict) -> Plan:
    _seen(f, b.digest)
    if fwstate.text(f.options.get("policy_in")) == b.policy_in:
        raise invalid({"policy_in": f"is {b.policy_in} already" if b.policy_in else "is not set"})
    values, unset = ({"policy_in": b.policy_in}, []) if b.policy_in else ({}, ["policy_in"])
    after = {k: v for k, v in {**f.options, "policy_in": b.policy_in}.items() if v is not None}
    return Plan(lambda ops, rec, at: pve_ops.fw_options_set(ops, rec, at, values, unset, b.digest), after, f.rules, b.digest, _options_digest)


def plan_enable(f: Any, b: Enable, _: dict) -> Plan:
    _seen(f, b.digest)
    if fwstate.text(f.options.get("enable", 0)) == str(int(b.enable)):
        raise invalid({"enable": f"the cluster's firewall is {'on' if b.enable else 'off'} already"})
    return Plan(lambda ops, rec, at: pve_ops.fw_options_set(ops, rec, at, {"enable": b.enable}, [], b.digest), {**f.options, "enable": int(b.enable)}, f.rules, b.digest,
                _options_digest, own_name=f.cluster_name, confirm=b.confirm)


OPS: dict[str, tuple] = {
    "cluster_rule_add": (OwnRuleAdd, fwwrite.plan_rule_add, ()),
    "cluster_rule_edit": (OwnRuleEdit, plan_edit, ("pos",)),
    "cluster_rule_move": (RuleMove, fwwrite.plan_rule_move, ("pos",)),
    "cluster_rule_delete": (RuleDelete, fwwrite.plan_rule_delete, ("pos",)),
    "cluster_options": (ClusterOptions, plan_options, ()),
    "enable": (Enable, plan_enable, ()),
}


def back_of(op: str, at: dict, body: Body, p: Plan, options: dict, rules: list[dict], lists: dict) -> fwwatch.Back:
    """The opposite of a change. rules: those of the cluster, or of the security group in the path, before it."""
    if op == "cluster_options":
        old = fwstate.text(options.get("policy_in"))
        return fwwatch.of_options(op, f"the change of policy_in to {body.policy_in or 'its default'}", options, "policy_in", body.policy_in, f"set Input Policy to {old or 'its default'}")
    if op == "enable":
        return fwwatch.of_options(op, "turning on the cluster's firewall", options, "enable", 1, "set Firewall to No in the options")
    if "rule_" in op:
        group = None if op.startswith("cluster_") else next((g["group"] for g in lists["groups"] if g["group"].lower() == at["group"].lower()), at["group"])
        return fwwatch.of_rules(op, f"/cluster/firewall/groups/{group}" if group else "/cluster/firewall/rules", group, rules, p.rules, at.get("pos", 0), getattr(body, "to", None))
    return fwwatch.of_object(op, at, body, lists)


# ---- the judgement ----

def table(rows: list[dict], names: list[str]) -> list[dict]:
    """The evaluator's rows in the form of the answer. A node or a check that it said nothing about is `unknown`: an empty list is not "everything passes"."""
    out = [{"node": r["node"], "check": r["check"], "link": r.get("link"), **{k: r[k] for k in ("verdict", "by", "detail")}} for r in rows]
    there = {(r["node"], r["check"]) for r in out}
    missing = [{"node": n, "check": c, "link": None, "verdict": fweval.UNKNOWN, "by": None, "detail": f"Nothing could be told about {n}."} for n in names for c in fweval.CHECKS if (n, c) not in there]
    return sorted([*out, *missing], key=lambda r: (r["node"], fweval.CHECKS.index(r["check"]), r["link"] or 0))


def when_off(options: dict, names: list[str]) -> list[dict]:
    """The table with the cluster's firewall off. It needs nothing but the nodes' names."""
    return table(fweval.evaluate(fwuse.State(nodes={n: [] for n in names}), options, fweval.Around()), names)


def counts(rows: list[dict]) -> dict:
    return {v: sum(r["verdict"] == v for r in rows) for v in (fweval.PASS, fweval.BLOCKED, fweval.UNKNOWN)}


def shut(rows: list[dict]) -> list[dict]:
    return [r for r in rows if r["verdict"] != fweval.PASS]


def closed(after: list[dict], before: list[dict]) -> WriteRefused | None:
    """409 `lockout_guard` with the first door that is not surely open after the change."""
    bad = shut(after)
    if not bad and after:
        return None
    first = bad[0] if bad else {"node": "?", "check": "console", "link": None, "verdict": fweval.UNKNOWN, "by": None, "detail": "The cluster has no node that could be judged."}
    reason, fix = f"{first['node']}, {DOORS[first['check']]}: {first['detail']}", ALREADY if shut(before) or not before else EVERY
    return WriteRefused(409, "lockout_guard", f"{reason} {fix}", check=first["check"], reason=reason, fix=fix, node=first["node"], link=first["link"], verdict=first["verdict"], by=first["by"],
                        doors=bad or [first])


def said(rows: list[dict]) -> list[str]:
    """The doors that are not surely open, one line for each kind."""
    out = []
    for c in fweval.CHECKS:
        for verdict, words in ((fweval.BLOCKED, "not open on"), (fweval.UNKNOWN, "it cannot be told on")):
            nodes = dict.fromkeys(r["node"] for r in rows if (r["check"], r["verdict"]) == (c, verdict))
            if nodes:
                out.append(f"{DOORS[c]}: {words} {', '.join(nodes)}")
    return out


def pairs(now: list[dict], then: list[dict]) -> list[tuple[str, str]]:
    """The two verdicts on each door. One that has no row then is `unknown`."""
    verdicts = {(r["node"], r["check"], r["link"]): r["verdict"] for r in then}
    return [(r["verdict"], verdicts.get((r["node"], r["check"], r["link"]), fweval.UNKNOWN)) for r in now]


def less_open(now: list[dict], then: list[dict]) -> bool:
    """Is a door less surely open then than now?"""
    order = (fweval.BLOCKED, fweval.UNKNOWN, fweval.PASS)
    return any(order.index(b) < order.index(a) for a, b in pairs(now, then))


def opens(now: list[dict], then: list[dict]) -> bool:
    """Is a door closed now that is open then? `unknown` is not closed: what could not be read now takes nothing back."""
    return (fweval.BLOCKED, fweval.PASS) in pairs(now, then)


def starts(state: fwuse.State) -> list[fwuse.Guest]:
    """The guests that filter once the cluster's firewall is on, or of which that cannot be told."""
    def filters(g: fwuse.Guest) -> bool:
        on = fwstate.options(g.options, fwstate.GUEST_OPTIONS)["values"]["enable"]
        return fwstate.guest_state(True, state.facts.get(g.node, fwstate.UNREAD_NODE), on, g.nics) not in ("cluster_off", "off", "nic_off")
    return sorted(filter(filters, state.guests), key=lambda g: g.vmid)


def closing(state: fwuse.State, guests: list[fwuse.Guest]) -> list[fwuse.Guest]:
    """Those of `starts` that accept no new inbound connection once it is on. While it is off nothing filters, so what their rules said before does not matter."""
    return [g for g in guests if fwuse.closed(replace(state, cluster_on=True), g)]


# ---- the reads ----

@dataclass
class Seen:
    """What a change is judged on, all of one moment."""
    all: fwview.Everything
    facts: fwaround.Facts
    names: list[str]

    def judge(self, state: fwuse.State | None = None, options: dict | None = None) -> list[dict]:
        """The table for the configuration as it is, or for the one after a change."""
        now = self.all.state
        return table(fweval.evaluate(state or now, self.all.cluster["options"]["data"] if options is None else options, self.facts.around, None if state is None else now), self.names)

    def without(self, lists: fwwatch.Lists, back: fwwatch.Back) -> tuple[list[dict], list[dict]] | None:
        """The table with these lists of the cluster, and the one with them but without the change. The rest is as it was read here. None: the change is not in them as it was made."""
        if not back.is_(fwwatch.one_shape(lists, back), back.after):
            return None
        then = fwwatch.with_list(lists, back, back.was)
        one, two = (self.all.with_cluster(fwwatch.reads_of(self.all.cluster, x)) for x in (lists, then))
        around = self.facts.around
        return table(fweval.evaluate(one, lists["options"], around), self.names), table(fweval.evaluate(two, then["options"], around, one), self.names)


@dataclass
class Doors:
    client: Any  # the read token
    guard: fwwrite.Guard
    view: fwview.View
    watch: fwwatch.Watch

    async def look(self, rows: list[dict]) -> Seen:
        """rows: of cluster/resources, read now."""
        names = sorted({r["node"] for r in rows if r.get("type") == "node" and isinstance(r.get("node"), str) and fwguard.NODE_RE.fullmatch(r["node"])})
        all_, got = await asyncio.gather(self.view.everything(rows), fwaround.read(self.client, names))
        g = self.guard
        facts = fwaround.around(names, versions=all_.versions, no_nftables=all_.no_nftables, endpoints=g.endpoints, own=fwwrite.own_addresses(g.endpoints), sources=g.sources, admins=g.admins,
                                overvisor=g.console_guest, **got)
        return Seen(all_, facts, names)

    async def judge(self, rows: list[dict], back: fwwatch.Back) -> fwwatch.Judged:
        """Every door once more after a change, and whether its opposite would open one (fwwatch.Watch). Everything is read now; an exception when it cannot be told."""
        seen = await self.look(rows)
        if seen.all.slow:
            raise PveUnreachable("reading the whole cluster took too long")
        now, lists = seen.judge(), fwwatch.lists_of(seen.all.cluster)
        if len(lists) < len(fwwatch.LISTS):
            raise PveUnreachable("a list of the cluster could not be read")
        if back.missing(fwwatch.one_shape(lists, back)):
            raise PveUnreachable("the change is not there yet")  # then these are the doors without it
        mark, bad = fwwatch.mark(fwwatch.shapes(lists)), shut(now)
        if not bad:
            return fwwatch.Judged(mark, [])
        both = seen.without(lists, back)
        helps = both is not None and opens(*both) and not less_open(*both)
        return fwwatch.Judged(mark, said(now), f"{bad[0]['node']}, {DOORS[bad[0]['check']]}: {bad[0]['detail']}", any(r["verdict"] == fweval.BLOCKED for r in bad), helps)

    @staticmethod
    def safe(seen: Seen, lists: fwwatch.Lists, back: fwwatch.Back) -> bool:
        both = seen.without(lists, back)
        return both is not None and not less_open(*both)

    async def silent(self) -> dict | None:
        """The second check needs every address in clusters.json: with one that is silent already, it would take back every change.
        Not asked for a change after which nothing is checked (app/fwcluster.py, `stays_off`)."""
        quiet = (await self.watch.look()).silent
        return fwguard.refusal("endpoint_silent", f"These addresses in clusters.json do not answer: {', '.join(quiet)}. Overvisor checks after the change whether all of them still do.",
                               "Bring the node back, or take the address out of clusters.json and restart the API.") if quiet else None

    async def moving(self) -> dict | None:
        """Turning the firewall on while HA moves a guest could break the move."""
        try:
            got = await asyncio.wait_for(self.client.get("/cluster/ha/status/current"), fwaround.READ_TIMEOUT)
        except (PveError, asyncio.TimeoutError):
            got = None
        if not isinstance(got, list) or not all(isinstance(r, dict) for r in got):
            return fwguard.refusal("ha_moving", "It could not be read whether HA is moving a guest now.", "Try again in a moment.")
        found = sorted(str(r.get("sid")) for r in got if r.get("type") == "service" and {r.get("state"), r.get("crm_state")} & set(MOVING))
        return fwguard.refusal("ha_moving", f"HA is moving {fwuse.listed(found)} now.", HA_FIX) if found else None

    async def page(self, rows: list[dict]) -> dict:
        """The data of GET /firewall/doors, without `watch`."""
        since = self.guard.now()
        seen, not_whole, console = await asyncio.gather(self.look(rows), self.guard.whole(rows, fwguard.IT), self.guard.console(rows, since))
        state, options = seen.all.state, seen.all.cluster["options"]["data"]
        blocked = self.guard.cluster_verdict(not_whole, console, rows) or self.guard.doors_verdict() or seen.all.slow or seen.facts.unclear
        if blocked is None and state.cluster_on is not False:  # while it is off, a silent address refuses only turning it on
            blocked = await self.silent()
        guests, errs = starts(state), fwstate.Errors()
        fwuse.state(seen.all.cluster, {"data": []}, {"data": []}, errs)
        live = seen.judge()
        return {"name": seen.facts.name, "enabled": state.cluster_on, "digest": fwstate.text(options.get("digest")), "writable": blocked is None, "write_blocked": blocked, "live": live,
                "on": live if state.cluster_on else table(fweval.evaluate(state, {**options, "enable": 1}, seen.facts.around), seen.names),
                "starts": {"guests": [g.row for g in guests], "closes": [g.row for g in closing(state, guests)]}, "errors": errs.rows}

    async def answering(self) -> tuple[str, bool, str, list[str]]:
        """(an address, does it say that the cluster has quorum?, the name to type, the nodes). All are asked at once, and the first with quorum is taken."""
        async def ask(endpoint: str, client: Any) -> tuple[str, Any]:
            return endpoint, await asyncio.wait_for(client.get("/cluster/status"), fwaround.READ_TIMEOUT)
        tasks = [asyncio.create_task(ask(e, c)) for e, c in self.watch.k.probes.items()]
        found, failed = None, []
        try:
            for t in asyncio.as_completed(tasks):
                try:
                    endpoint, status = await t
                except Exception as e:  # noqa: BLE001  whatever it is, another one may answer
                    failed.append(e)
                    continue
                name = fwaround.named(status)
                if name is None:
                    failed.append(PveHttpError(200))  # an answer, but without a name to type
                    continue
                rows = [r for r in status if isinstance(r, dict)]
                got = endpoint, fwwatch.quorate(rows), name, sorted(r["name"] for r in rows if r.get("type") == "node" and isinstance(r.get("name"), str))
                if got[1]:
                    return got
                found = found or got
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if found is None:
            raise next((e for e in failed if isinstance(e, (PveHttpError, PveUnauthorized))), PveUnreachable("no Proxmox endpoint answered"))
        return found
