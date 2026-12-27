# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived in part from pve-ha-manager 5.2.8 (src/PVE/HA: Manager.pm, Config.pm).
# Copyright (C) 2015-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
# Modified: re-implemented in Python, 2026-12-26.
"""LXC-01: which running containers does a change of the HA settings make HA move? HA restarts a running container when it moves it, and one
that cannot move is shut down and stays down (tried on a test cluster). Every route that changes HA
resources, HA rules or arms HA asks this one question, `HaMoves.check`, before its one call, and so do the power and delete routes of a guest
that is in HA, and its rollback with a start afterwards: Proxmox passes a start or stop of it on to HA as a new requested state.

A container counts when HA manages it after the change with the requested state `started`, its own node is not among the nodes HA would
choose for it then (app/pveha.py `choices`: the merged rules, fail back and the node it left for maintenance), those nodes are not the same
as before the change, and it runs.

What this does not see: a move that only follows from another guest's move, and a preferred node that is offline now. The CRS option
`ha-rebalance-on-start` is not one of them: a running container that is added to HA stays (Manager.pm 1348-1354; tried)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from typing import Callable, Collection

from . import pveha
from .lxc import Containers, ha_ignores, restart_required
from .nodes import cluster_nodes, ha_disarmed, ha_online, ha_services
from .writes import WriteRefused

ASKS_FOR = {"start": "started", "shutdown": "stopped", "stop": "stopped"}  # the power actions that change what HA is asked for


@dataclass(frozen=True)
class Ha:
    """The HA configuration, as it is or as it would be. `ignored`: HA is disarmed in the mode `ignore`."""
    resources: list[dict]
    rules: list[dict]
    ignored: bool = False

    def managed(self) -> dict[str, dict]:
        return {} if self.ignored else {str(r.get("sid")): r for r in self.resources if r.get("state") != "ignored"}

    def movable(self) -> dict[str, dict]:
        """HA moves only what it keeps started (Manager.pm 1518-1523)."""
        return {sid: r for sid, r in self.managed().items() if started(r)}

    def facts(self) -> tuple:
        """All of it that decides where a guest runs."""
        return ({sid: (started(r), fails_back(r)) for sid, r in self.managed().items()},
                {r.id: replace(r, comment=None, order=0) for r in pveha.parse_rules(self.rules)})


def started(resource: dict) -> bool:
    return resource.get("state") in (None, "started", "enabled")


def fails_back(resource: dict) -> bool:
    return str(resource.get("failback", 1)) not in ("0", "False")  # Config.pm 120: on when it is not set


def without(rules: list[dict], sid: str) -> list[dict]:
    """The rules after a guest is purged from them (Config.pm 456-466): it is taken out of each, and a rule that names nobody else goes."""
    left = [{**r, "resources": ",".join(x for x in pveha.split_list(r.get("resources")) if x != sid)} for r in rules]
    return [r for r in left if r["resources"]]


def settled(ha: Ha, before: Ha, guests: dict[str, dict], status: dict[str, dict], manager: dict[str, dict]) -> dict[str, dict]:
    """{sid: {state, node, target, maintenance_node}} as HA has them once it has taken over the requested states. A guest that it starts, or takes under its
    management, begins as started on its own node (Manager.pm 1116-1130, 1446 and 1483); the rules move it, or its partners, after that."""
    known, out = before.managed(), {}
    for sid, resource in ha.managed().items():
        e = status.get(sid, {}) if sid in known else {}
        state = e.get("crm_state") or e.get("state")
        if not started(resource):
            state = "stopped"
        elif state in (None, "stopped", "request_start", "request_stop"):
            state = "started"
        held = manager.get(sid, {})
        out[sid] = {"state": state, "node": (guests.get(sid) or e).get("node"), "target": held.get("target"),
                    "maintenance_node": held.get("maintenance_node")}  # also through a change of state and a disarm (Manager.pm 532, 1018)
    return out


def moves(before: Ha, after: Ha, guests: dict[str, dict], status: list[dict], ha_status: list[dict], manager: dict | None = None,
          *, arms: bool = False) -> dict[str, list[str]]:
    """{ct sid: the nodes HA could move it to} for the containers that this change makes HA move, running or not. `guests`: {sid: its row in
    the cluster's resources}. `manager`: the `service_status` of the HA manager's own status. `arms`: HA did nothing before, so every container that is not where it should be moves."""
    nodes, online = cluster_nodes(status), ha_online(status, ha_status)
    services = {e["sid"]: e for e in ha_services(ha_status)}

    def chooser(ha: Ha) -> Callable[..., list[str] | None]:
        compiled, ss, movable = pveha.compile_rules(ha.rules, nodes), settled(ha, before, guests, services, manager or {}), ha.movable()

        def choose(sid: str, among: set[str], home: bool = True) -> list[str] | None:
            if sid not in movable:
                return None  # not HA's to move
            seen = ss if home else {**ss, sid: {**ss[sid], "maintenance_node": None}}
            return pveha.choices(compiled, sid, str(guests[sid].get("node")), fails_back(movable[sid]), among, seen)
        return choose

    was, will, out = chooser(before), chooser(after), {}
    for sid in sorted(s for s in after.movable() if s.startswith("ct:") and s in guests):
        chosen = will(sid, online)
        if guests[sid].get("node") in chosen or (not arms and was(sid, online) == chosen):
            continue
        # none of its nodes is online: it moves when one comes back, whichever that is
        out[sid] = chosen or [n for n in will(sid, set(nodes), home=False) if n != guests[sid].get("node")]
    return out


class HaMoves:
    def __init__(self, o, cts: Containers):
        self.o = o
        self.client = o.client
        self.cts = cts

    async def check(self, restart: bool | None, *, resources: Callable[[list[dict]], list[dict]] = list,
                    rules: Callable[[list[dict]], list[dict]] = list, arm: bool = False, puts_in: Collection[str] = (),
                    itself: tuple[str, dict] | None = None) -> None:
        """Before an HA write: 409 `migrate_blocked` when it makes HA move a running container that cannot move, 409 `restart_required` when it
        moves one and the request does not accept the restart, 409 `state_unknown` when it moves one that a task holds or that does not say whether it runs. `resources` and `rules`
        make the configuration after the write from the one before it; `puts_in`: the containers that the write puts into a rule; `itself`: as
        for `power`."""
        now, held = await asyncio.gather(self.client.get("/cluster/ha/resources"), self.client.get("/cluster/ha/rules"))
        before = Ha(now or [], held or [])
        after = Ha(resources(before.resources), rules(before.rules))
        if not any(sid.startswith("ct:") for sid in after.movable()) or (not arm and before.facts() == after.facts()):
            return
        ha_status, status, rows = await asyncio.gather(
            self.client.get("/cluster/ha/status/current"), self.client.get("/cluster/status"), self.o.kit.fresh_resources())
        ha_status = ha_status or []
        if arm and not ha_disarmed(ha_status):
            return
        before = replace(before, ignored=ha_ignores(ha_status))
        after = replace(after, ignored=before.ignored and not arm)
        guests = {f"{'ct' if r['type'] == 'lxc' else 'vm'}:{r.get('vmid')}": r for r in rows if r.get("type") in ("qemu", "lxc")}
        moved = moves(before, after, guests, status or [], ha_status, await self.manager(), arms=arm)
        running, texts, blockers, blocked = [], [], [], []
        for sid, to in moved.items():
            node, vmid = str(guests[sid].get("node")), int(sid[3:])
            name = str(guests[sid].get("name") or f"CT{vmid}")
            runs, unknown = await self.cts.runs(node, vmid, name)
            if not runs:
                continue
            if unknown:
                raise WriteRefused(409, "state_unknown", unknown)
            running.append({"sid": sid, "name": name})
            if not (causes := await self.cts.stays(node, vmid, name, to)):
                continue
            fix = ["delete the snapshots"] if all(x.startswith("Snapshot ") for x in causes) else []
            fix.append("leave it out of the rule" if sid in puts_in else f"let the HA rules keep it on {node}")
            texts.append(f"{name}: {'; '.join(causes)}. HA could not move it; {' or '.join(fix)}")
            blockers += [f"{name}: {x}" for x in causes]
            blocked.append(sid)
        if blocked:
            raise WriteRefused(409, "migrate_blocked", ". ".join(texts), blockers=blockers, sids=blocked)
        if running and restart is not True:
            what = f"This can make HA move {', '.join(x['name'] for x in running)}, and it restarts a running container when it moves it"
            if itself is not None:
                what, running = f"{itself[0]}. {what}", [itself[1], *(x for x in running if x["sid"] != itself[1]["sid"])]
            raise restart_required(what, running)

    async def manager(self) -> dict[str, dict]:
        """`service_status` of the HA manager's own status: where it moves a guest, and the node a guest left for maintenance. A failed read
        refuses the write."""
        found = ((await self.client.get("/cluster/ha/status/manager_status") or {}).get("manager_status") or {}).get("service_status")
        return {sid: v for sid, v in found.items() if isinstance(v, dict)} if isinstance(found, dict) else {}

    async def resource(self, sid: str) -> dict | None:
        return next((r for r in await self.client.get("/cluster/ha/resources") or [] if r.get("sid") == sid), None)

    async def power(self, sid: str, action: str, restart: bool | None, *, itself: tuple[str, str] | None = None) -> None:
        """Before a power action on the guest's own page: its start frees or takes a place that the rules count, and so does its stop. An
        action that changes nothing for HA, and a guest that HA does not manage, ask nothing. `itself`: (what happens, its name) when the action
        restarts the guest anyway: a 409 `restart_required` about others then says that too, and names the guest first."""
        state = ASKS_FOR.get(action)
        if state is None or (mine := await self.resource(sid)) is None or mine.get("state") == "ignored":
            return
        await self.check(restart, resources=lambda rows: [{**r, "state": state} if r.get("sid") == sid else r for r in rows],
                         itself=itself and (itself[0], {"sid": sid, "name": itself[1]}))

    async def remove(self, sid: str, purge: bool, restart: bool | None) -> None:
        """Before a guest leaves HA, by itself or because it is deleted; with `purge` it leaves the rules too."""
        if await self.resource(sid) is not None:
            await self.check(restart, resources=lambda rows: [r for r in rows if r.get("sid") != sid],
                             rules=(lambda rules: without(rules, sid)) if purge else list)
