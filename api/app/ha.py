# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 §3: HA. Reads with the read token (Sys.Audit on /); every change with the ops token (Sys.Console on /),
admin only and audited. Parameters and enums are apidoc's (Proxmox VE 9.3.1):

    GET    /api/v1/cluster/ha/resources                cluster/ha/resources
    GET    /api/v1/cluster/ha/manager                  cluster/ha/status/manager_status (CRM, LRMs, service states)
    POST   /api/v1/cluster/ha/resources                POST cluster/ha/resources            add a VM
    PUT    /api/v1/cluster/ha/resources/{sid}          PUT  cluster/ha/resources/{sid}      requested state, limits, …
    DELETE /api/v1/cluster/ha/resources/{sid}          DELETE cluster/ha/resources/{sid}    remove (purge from rules)
    POST   /api/v1/cluster/ha/resources/{sid}/migrate  online migration through HA
    POST   /api/v1/cluster/ha/resources/{sid}/relocate stop, move, start through HA
    POST   /api/v1/cluster/ha/rules                    node-affinity / resource-affinity rule
    PUT    /api/v1/cluster/ha/rules/{rule}
    DELETE /api/v1/cluster/ha/rules/{rule}
    POST   /api/v1/cluster/ha/arm                      cluster/ha/status/arm-ha
    POST   /api/v1/cluster/ha/disarm                   cluster/ha/status/disarm-ha (typed cluster name)

VMs (`vm:<vmid>`) and, since LXC-01 phase 2, managed containers (`ct:<vmid>`, app/lxc.py's guard). A container has no live move: both
moves send `relocate`, after the same check as POST /cts/{node}/{vmid}/migrate. HA restarts a running container when it moves it, so
what makes it do that needs `restart: true` (else 409 `restart_required`): a move of the container, a move of a VM that takes it along
(positive affinity), and every other write here after which HA would choose another node for it (app/hamoves.py). The requested states
offered are the four of the work order (started, stopped, ignored, disabled); apidoc's fifth, `enabled`, is an alias of started.
"""

from __future__ import annotations

import re
from typing import Literal

from fastapi import Depends, FastAPI, Request
from pydantic import Field, field_validator, model_validator

from . import pveha
from .auth import Identity
from .hamoves import HaMoves
from .lxc import Containers
from .ops01 import RULE_ID_RE
from .writes import DIGEST_RE, NODE_RE, Strict, WriteRefused

HA_STATES = ("started", "stopped", "ignored", "disabled")
SID_RE = re.compile(r"^(?:vm|ct):[0-9]{3,9}\Z")
SID_TEXT = "an HA resource of Overvisor is a VM (vm:<vmid>) or a container (ct:<vmid>)"
MAX_TRIES = 10  # apidoc: integer, minimum 0, no maximum; ours


def _sid(v: str) -> str:
    if not SID_RE.fullmatch(v) or not 100 <= int(v[3:]) <= 999_999_999:
        raise ValueError(SID_TEXT)
    return v


def _comment(v: str | None) -> str | None:
    if v is not None and ("\n" in v or "\r" in v):
        raise ValueError("comment must be one line")
    return v


class HaResourceBody(Strict):
    """POST cluster/ha/resources: sid, state, max_restart, max_relocate, failback, auto-rebalance, comment."""
    sid: str = Field(min_length=6, max_length=12)
    state: Literal["started", "stopped", "ignored", "disabled"] = "started"
    max_restart: int | None = Field(default=None, ge=0, le=MAX_TRIES)
    max_relocate: int | None = Field(default=None, ge=0, le=MAX_TRIES)
    failback: bool | None = None
    auto_rebalance: bool | None = None
    comment: str | None = Field(default=None, max_length=4096)
    confirm: str | None = Field(default=None, min_length=1, max_length=128)  # the VM's name: stopping a running VM
    restart: bool | None = None  # ours, here and below: the restart of the running containers that HA moves by this was accepted

    @field_validator("sid")
    @classmethod
    def _v_sid(cls, v):
        return _sid(v)

    @field_validator("comment")
    @classmethod
    def _v_comment(cls, v):
        return _comment(v)


class HaResourceUpdate(Strict):
    """PUT cluster/ha/resources/{sid}. An empty comment deletes it; digest guards against a concurrent change."""
    state: Literal["started", "stopped", "ignored", "disabled"] | None = None
    max_restart: int | None = Field(default=None, ge=0, le=MAX_TRIES)
    max_relocate: int | None = Field(default=None, ge=0, le=MAX_TRIES)
    failback: bool | None = None
    auto_rebalance: bool | None = None
    comment: str | None = Field(default=None, max_length=4096)
    digest: str | None = Field(default=None, max_length=64)
    confirm: str | None = Field(default=None, min_length=1, max_length=128)  # the VM's name: stopping a running VM
    restart: bool | None = None

    @field_validator("comment")
    @classmethod
    def _v_comment(cls, v):
        return _comment(v)

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        if v is not None and not re.fullmatch(r"[0-9a-f]{1,64}\Z", v):
            raise ValueError("digest is hex")
        return v

    @model_validator(mode="after")
    def _something(self):
        if not (self.model_fields_set - {"digest", "restart"}):
            raise ValueError("nothing to change")
        return self


class HaRemoveBody(Strict):
    """DELETE cluster/ha/resources/{sid}: purge (apidoc default 1: also remove it from the rules naming it)."""
    purge: bool = True
    restart: bool | None = None


class HaMoveBody(Strict):
    """POST …/{sid}/migrate (node, with-conntrack-state for VMs) and …/{sid}/relocate (node). `restart` is ours: the restart of every
    running container that this moves was accepted."""
    node: str = Field(min_length=1, max_length=63)
    with_conntrack_state: bool | None = None
    restart: bool | None = None

    @field_validator("node")
    @classmethod
    def _node(cls, v):
        if not NODE_RE.fullmatch(v):
            raise ValueError("not a node name")
        return v


class RuleNode(Strict):
    node: str = Field(min_length=1, max_length=63)
    priority: int | None = Field(default=None, ge=0, le=1000)

    @field_validator("node")
    @classmethod
    def _node(cls, v):
        if not NODE_RE.fullmatch(v):
            raise ValueError("not a node name")
        return v


class HaRuleBody(Strict):
    """POST cluster/ha/rules (and the fields of PUT). apidoc 9.3.1:
    node-affinity: resources (required), nodes pve-ha-node-list (required on create), affinity positive|negative
      (default positive), strict, disable, comment;
    resource-affinity: resources (required), affinity positive|negative (required), disable, comment.
    `restart` is ours: the restart of the running containers that HA moves by it was accepted."""
    rule: str | None = Field(default=None, min_length=2, max_length=128)
    type: Literal["node-affinity", "resource-affinity"]
    resources: list[str] | None = Field(default=None, min_length=1, max_length=64)
    nodes: list[RuleNode] | None = Field(default=None, min_length=1, max_length=32)
    affinity: Literal["positive", "negative"] | None = None
    strict: bool | None = None
    disable: bool | None = None
    comment: str | None = Field(default=None, max_length=4096)
    digest: str | None = Field(default=None, max_length=64)
    confirm: str | None = Field(default=None, min_length=1, max_length=128)  # the VM's name: stopping a running VM
    restart: bool | None = None

    @field_validator("comment")
    @classmethod
    def _v_comment(cls, v):
        return _comment(v)

    @field_validator("rule")
    @classmethod
    def _rule(cls, v):
        if v is not None and not RULE_ID_RE.fullmatch(v):
            raise ValueError("a rule ID starts with a letter: letters, digits, - and _")
        return v

    @field_validator("resources")
    @classmethod
    def _resources(cls, v):
        if v is None:
            return v
        for x in v:
            _sid(x)
        if len(set(v)) != len(v):
            raise ValueError("a resource is listed twice")
        return v

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        if v is not None and not DIGEST_RE.fullmatch(v):
            raise ValueError("digest is hex")
        return v

    @model_validator(mode="after")
    def _per_type(self):
        if self.type == "resource-affinity":
            if self.nodes is not None or self.strict is not None:
                raise ValueError("nodes and strict belong to node-affinity rules")
            if self.resources is not None and len(self.resources) < 2:
                raise ValueError("a resource-affinity rule needs at least two resources")
        if self.nodes is not None and len({n.node for n in self.nodes}) != len(self.nodes):
            raise ValueError("a node is listed twice")
        return self

    def params(self) -> dict:
        p: dict = {"type": self.type}
        if self.resources is not None:
            p["resources"] = ",".join(self.resources)
        if self.nodes is not None:
            p["nodes"] = ",".join(n.node + (f":{n.priority}" if n.priority is not None else "") for n in self.nodes)
        for k in ("affinity", "strict", "disable"):
            if getattr(self, k) is not None:
                p[k] = getattr(self, k)
        if self.comment:
            p["comment"] = self.comment
        return p


class HaRuleDelete(Strict):
    """DELETE cluster/ha/rules/{rule}: optional, only when HA moves a running container by it."""
    restart: bool | None = None


class DisarmBody(Strict):
    """POST cluster/ha/status/disarm-ha: resource-mode freeze|ignore (required). `confirm` is the cluster's name."""
    resource_mode: Literal["freeze", "ignore"]
    confirm: str | None = Field(default=None, min_length=1, max_length=64)


class ArmBody(Strict):
    restart: bool | None = None


def register(app: FastAPI, o) -> None:
    kit = o.kit
    client = o.client
    cts = Containers(o)
    ha_moves = o.ctx.ha_moves = HaMoves(o, cts)  # the power and delete routes of a guest ask it too (app/writes.py, app/lxc.py)

    def done():
        o.invalidate("ha_status", "ha_rules", "ha_resources", "ha_manager", "resources", "live")

    @app.get("/api/v1/cluster/ha/resources")
    async def ha_resources():
        return o.envelope(await o.cached("ha_resources", 5, lambda: client.get("/cluster/ha/resources")))

    @app.get("/api/v1/cluster/ha/manager")
    async def ha_manager():
        return o.envelope(await o.cached("ha_manager", 5, lambda: client.get("/cluster/ha/status/manager_status")))

    def path_sid(sid: str) -> str:
        try:
            if len(sid) > 12:
                raise ValueError("too long")
            return _sid(sid)
        except ValueError:
            raise WriteRefused(400, "bad_request", SID_TEXT) from None

    def path_rule(rule: str) -> str:
        if not RULE_ID_RE.fullmatch(rule):
            raise WriteRefused(400, "bad_request", "not a rule ID")
        return rule

    async def vm_of(sid: str) -> dict:
        vmid = int(sid[3:])
        for r in await kit.fresh_resources():
            if r.get("vmid") == vmid and r.get("type") in ("qemu", "lxc"):
                if r.get("type") != "qemu":
                    raise WriteRefused(400, "bad_request", "This is a container: use its own actions")
                return r
        raise WriteRefused(404, "not_found", f"No VM {vmid} in the cluster")

    async def ct_of(sid: str):
        """The container of a `ct:` id, through the guard that every container write has."""
        row = await cts.find(int(sid[3:]))
        if row and row["type"] == "qemu":
            raise WriteRefused(400, "bad_request", f"{row['vmid']} is a VM: its HA resource is vm:{row['vmid']}")
        return await cts.guard(None, int(sid[3:]))

    async def configured(sid: str) -> dict | None:
        for r in await client.get("/cluster/ha/resources") or []:
            if r.get("sid") == sid:
                return r
        return None

    def target(sid: str) -> dict:
        return {"sid": sid, "vmid": int(sid[3:])}

    def ha_params(body, *, create: bool) -> dict:
        p: dict = {}
        if create:
            p["sid"] = body.sid
        for k in ("state", "max_restart", "max_relocate", "failback"):
            if getattr(body, k) is not None:
                p[k] = getattr(body, k)
        if body.auto_rebalance is not None:
            p["auto-rebalance"] = body.auto_rebalance
        if body.comment:
            p["comment"] = body.comment
        return p

    async def confirm_stop(sid: str, g: dict, state: str | None, given: str | None) -> None:
        """Review L3: requested state stopped or disabled makes the HA manager shut a running VM down (and stop it hard
        after the timeout), so like ACT-01's stop it needs the VM's current name typed."""
        if state in ("stopped", "disabled") and g.get("status") == "running":
            await kit.confirm_name(g["node"], g["vmid"], given)

    def confirm_ct_stop(c, state: str | None, given: str | None) -> None:
        if state in ("stopped", "disabled") and c.running:
            cts.confirm(c, given)

    async def add(rec, body: HaResourceBody) -> None:
        """The checks and the call of the next route; a container that is created into HA takes the same way (app/lxccreate.py)."""
        ct = await ct_of(body.sid) if body.sid.startswith("ct:") else None
        g = {"vmid": ct.vmid, "template": ct.template} if ct else await vm_of(body.sid)
        if g.get("template"):
            raise WriteRefused(400, "bad_request", f"{'Container' if ct else 'VM'} {g['vmid']} is a template: HA cannot run it")
        if await configured(body.sid):
            raise WriteRefused(409, "exists", f"{body.sid} is already managed by HA")
        if ct:
            confirm_ct_stop(ct, body.state, body.confirm)
        else:
            await confirm_stop(body.sid, g, body.state, body.confirm)
        new = {"sid": body.sid, "state": body.state, "failback": True if body.failback is None else body.failback}
        await ha_moves.check(body.restart, resources=lambda rows: [*rows, new])
        await o.ops.call(rec, "POST", "/cluster/ha/resources", ha_params(body, create=True))
        done()

    o.ctx.ha_add = add

    @app.post("/api/v1/cluster/ha/resources")
    async def ha_add(request: Request, body: HaResourceBody, who: Identity = Depends(kit.write_gate)):
        async def run(rec):
            await add(rec, body)
            return 200, {"ok": True}
        return await kit.audited(request, who, target(body.sid), body.model_dump(exclude_none=True), run)

    @app.put("/api/v1/cluster/ha/resources/{sid}")
    async def ha_update(request: Request, sid: str, body: HaResourceUpdate, who: Identity = Depends(kit.write_gate)):
        sid = path_sid(sid)

        async def run(rec):
            ct = await ct_of(sid) if sid.startswith("ct:") else None
            cur = await configured(sid)
            if not cur:
                raise WriteRefused(404, "not_found", f"{sid} is not managed by HA")
            # BAL-01 re-review N1: a change is never written unguarded. Every cluster behind this API is a real one
            # (the demo data lives in the browser's fixtures adapter and never calls it), so the digest is required.
            if not body.digest:
                raise WriteRefused(400, "digest_required", "A change to HA settings needs the digest of the settings it "
                                   "was made from (GET /cluster/ha/resources); nothing was saved. Load the current "
                                   "values and try again.")
            # BAL-01 review F1: the dialog sends the digest of the HA config it was built from. Proxmox checks it too,
            # but its refusal is a 500 ("detected modified configuration"); refuse here first with a clear 409.
            if cur.get("digest") and str(cur["digest"]) != body.digest:
                raise WriteRefused(409, "changed", f"The HA settings of {sid} changed since you opened them (in "
                                   "Overvisor or Proxmox). Nothing was saved: look at the current values and try again.",
                                   current={k: v for k, v in cur.items() if k != "digest"})
            if ct:
                confirm_ct_stop(ct, body.state, body.confirm)
            elif body.state in ("stopped", "disabled"):
                await confirm_stop(sid, await vm_of(sid), body.state, body.confirm)
            p = ha_params(body, create=False)
            if set(p) & {"state", "failback"}:  # nothing else of it decides where HA puts a guest
                await ha_moves.check(body.restart, resources=lambda rows: [{**r, **p} if r.get("sid") == sid else r for r in rows])
            if "comment" in body.model_fields_set and not body.comment:
                p["delete"] = "comment"
            if body.digest:
                p["digest"] = body.digest
            await o.ops.call(rec, "PUT", f"/cluster/ha/resources/{sid}", p)
            return 200, {"ok": True}
        try:
            return await kit.audited(request, who, target(sid), body.model_dump(exclude_unset=True), run)
        finally:
            done()  # re-review nit: also after a refusal, so "Load the current values" reads past the 5 s cache

    @app.delete("/api/v1/cluster/ha/resources/{sid}")
    async def ha_remove(request: Request, sid: str, body: HaRemoveBody, who: Identity = Depends(kit.write_gate)):
        sid = path_sid(sid)

        async def run(rec):
            if sid.startswith("ct:"):
                await ct_of(sid)
            if not await configured(sid):
                raise WriteRefused(404, "not_found", f"{sid} is not managed by HA")
            await ha_moves.remove(sid, body.purge, body.restart)
            await o.ops.call(rec, "DELETE", f"/cluster/ha/resources/{sid}", {"purge": body.purge})
            return 200, {"ok": True}
        out = await kit.audited(request, who, target(sid), body.model_dump(exclude_none=True), run)
        done()
        return out

    def move_answer(data) -> dict:
        data = data if isinstance(data, dict) else {}
        return {"requested_node": data.get("requested-node"),
                "blocking": [{"sid": str(x.get("sid")), "cause": str(x.get("cause"))}
                             for x in data.get("blocking-resources") or [] if isinstance(x, dict)],
                "comigrated": [str(x) for x in data.get("comigrated-resources") or []]}

    async def move(request: Request, sid: str, body: HaMoveBody, who: Identity, how: str):
        sid = path_sid(sid)
        await o.ensure_nodes()
        node = o.node(body.node)
        if how == "relocate" and body.with_conntrack_state is not None:
            raise WriteRefused(400, "bad_request", "with_conntrack_state applies to migrate only")

        async def run_ct(rec):
            c = await ct_of(sid)
            if body.with_conntrack_state is not None:
                raise WriteRefused(400, "bad_request", "with_conntrack_state applies to VMs only")
            if not await configured(sid):
                raise WriteRefused(404, "not_found", f"{sid} is not managed by HA")
            if (state := await cts.ha_state(c.vmid)) != "managed":
                why = "its requested state is ignored" if state == "ignored" else "HA is disarmed and ignores its resources"
                raise WriteRefused(409, "ha_ignored", f"HA does not move {sid}: {why}. Move the container itself, with Migrate on its page")
            if c.node == node:
                raise WriteRefused(400, "bad_request", f"{sid} already runs on {node}")
            check = await cts.may_move(rec, c, node, body.restart)
            return 200, {**await cts.relocate(rec, sid, node), "restart": check["running"]}

        async def along(rec, g: dict) -> bool:
            """HA moves the guests of a positive affinity together: whether a running container is among them (then it can move and its restart
            is accepted). Proxmox is asked only when a rule could bind a VM to a container at all."""
            rules = await client.get("/cluster/ha/rules") or []
            if not any(r.get("type") == "resource-affinity" and "ct:" in str(r.get("resources")) for r in rules):
                return False
            check = await o.ops.call(rec, "GET", f"/nodes/{g['node']}/qemu/{g['vmid']}/migrate", {"target": node})
            return await cts.accept_along((check if isinstance(check, dict) else {}).get("dependent-ha-resources"), node, body.restart)

        async def run(rec):
            g = await vm_of(sid)
            if not await configured(sid):
                raise WriteRefused(404, "not_found", f"{sid} is not managed by HA")
            if g.get("node") == node:
                raise WriteRefused(400, "bad_request", f"{sid} already runs on {node}")
            restarts = await along(rec, g)
            p = {"node": node}
            if body.with_conntrack_state is not None:
                p["with-conntrack-state"] = body.with_conntrack_state
            ans = move_answer(await o.ops.call(rec, "POST", f"/cluster/ha/resources/{sid}/{how}", p))
            if ans["blocking"]:
                raise WriteRefused(409, "ha_blocked", "Blocked by HA rules: " + ", ".join(
                    f"{b['sid']} ({b['cause']})" for b in ans["blocking"]), blocking=ans["blocking"])
            return 200, {**ans, "restart": True} if restarts else ans
        out = await kit.audited(request, who, target(sid), body.model_dump(exclude_none=True), run_ct if sid.startswith("ct:") else run)
        done()
        return out

    @app.post("/api/v1/cluster/ha/resources/{sid}/migrate")
    async def ha_migrate(request: Request, sid: str, body: HaMoveBody, who: Identity = Depends(kit.write_gate)):
        return await move(request, sid, body, who, "migrate")

    @app.post("/api/v1/cluster/ha/resources/{sid}/relocate")
    async def ha_relocate(request: Request, sid: str, body: HaMoveBody, who: Identity = Depends(kit.write_gate)):
        return await move(request, sid, body, who, "relocate")

    async def check_rule(rule: str, new: dict | None, current: dict | None, restart: bool | None) -> None:
        """Before a rule is written. `new`: the parameters that are sent (None: it is deleted), `current`: the rule as it is. Each container
        that either names goes through the guard; then the question of every HA write."""
        def named(r: dict | None) -> list[str]:
            return [s for s in pveha.split_list((r or {}).get("resources")) if s.startswith("ct:")]
        for sid in dict.fromkeys(named(new) + named(current)):
            await ct_of(sid)

        def rules(rows: list[dict]) -> list[dict]:
            rows = [r for r in rows if r.get("rule") != rule]
            if new is None:
                return rows
            after = {**(current or {}), **new, "rule": rule}
            for k in ("strict", "disable"):  # as Proxmox lists them: 1, or not there
                if k in after:
                    after[k] = int(str(after[k]) in ("1", "True"))
                    if not after[k]:
                        del after[k]
            return [*rows, after]
        await ha_moves.check(restart, rules=rules, puts_in=set(named(new)) - set(named(current)))

    async def check_rule_nodes(body: HaRuleBody) -> None:
        if body.nodes:
            await o.ensure_nodes()
            for n in body.nodes:
                o.node(n.node)

    @app.post("/api/v1/cluster/ha/rules")
    async def rule_create(request: Request, body: HaRuleBody, who: Identity = Depends(kit.write_gate)):
        if body.rule is None or body.resources is None:
            raise WriteRefused(400, "bad_request", "rule and resources are required")
        if body.type == "node-affinity" and not body.nodes:
            raise WriteRefused(400, "bad_request", "a node-affinity rule needs nodes")
        if body.type == "resource-affinity" and body.affinity is None:
            raise WriteRefused(400, "bad_request", "a resource-affinity rule needs affinity (positive or negative)")
        if body.digest is not None:
            raise WriteRefused(400, "bad_request", "digest applies to changes only")
        await check_rule_nodes(body)

        async def run(rec):
            await check_rule(body.rule, body.params(), None, body.restart)
            await o.ops.call(rec, "POST", "/cluster/ha/rules", {"rule": body.rule, **body.params()})
            return 200, {"ok": True}
        out = await kit.audited(request, who, {"rule": body.rule}, body.model_dump(exclude_none=True), run)
        done()
        return out

    @app.put("/api/v1/cluster/ha/rules/{rule}")
    async def rule_update(request: Request, rule: str, body: HaRuleBody, who: Identity = Depends(kit.write_gate)):
        rule = path_rule(rule)
        if body.rule is not None and body.rule != rule:
            raise WriteRefused(400, "bad_request", "a rule cannot be renamed")
        await check_rule_nodes(body)

        async def run(rec):
            current = next((r for r in await client.get("/cluster/ha/rules") or [] if r.get("rule") == rule), None)
            if current is None:
                raise WriteRefused(404, "not_found", f"No HA rule {rule}")
            if current.get("type") != body.type:
                raise WriteRefused(400, "bad_request", f"{rule} is a {current.get('type')} rule; the type cannot change")
            p = body.params()
            await check_rule(rule, p, current, body.restart)
            if "comment" in body.model_fields_set and not body.comment:
                p["delete"] = "comment"
            if body.digest:
                p["digest"] = body.digest
            await o.ops.call(rec, "PUT", f"/cluster/ha/rules/{rule}", p)
            return 200, {"ok": True}
        out = await kit.audited(request, who, {"rule": rule}, body.model_dump(exclude_none=True), run)
        done()
        return out

    @app.delete("/api/v1/cluster/ha/rules/{rule}")
    async def rule_delete(request: Request, rule: str, body: HaRuleDelete | None = None, who: Identity = Depends(kit.write_gate)):
        rule = path_rule(rule)

        async def run(rec):
            current = next((r for r in await client.get("/cluster/ha/rules") or [] if r.get("rule") == rule), None)
            if current is None:
                raise WriteRefused(404, "not_found", f"No HA rule {rule}")
            await check_rule(rule, None, current, body and body.restart)
            await o.ops.call(rec, "DELETE", f"/cluster/ha/rules/{rule}")
            return 200, {"ok": True}
        out = await kit.audited(request, who, {"rule": rule}, body.model_dump(exclude_none=True) if body else {}, run)
        done()
        return out

    async def cluster_name() -> str:
        for e in await o.cluster_status():
            if e.get("type") == "cluster" and isinstance(e.get("name"), str):
                return e["name"]
        return "cluster"

    @app.post("/api/v1/cluster/ha/arm")
    async def arm(request: Request, body: ArmBody, who: Identity = Depends(kit.write_gate)):
        async def run(rec):
            await ha_moves.check(body.restart, arm=True)
            await o.ops.call(rec, "POST", "/cluster/ha/status/arm-ha")
            return 200, {"ok": True}
        out = await kit.audited(request, who, {"cluster": "ha"}, body.model_dump(exclude_none=True), run)
        done()
        return out

    @app.post("/api/v1/cluster/ha/disarm")
    async def disarm(request: Request, body: DisarmBody, who: Identity = Depends(kit.write_gate)):
        async def run(rec):
            name = await cluster_name()
            if body.confirm != name:
                raise WriteRefused(409, "confirm_mismatch", f"Type the cluster's name ({name}) to confirm")
            await o.ops.call(rec, "POST", "/cluster/ha/status/disarm-ha", {"resource-mode": body.resource_mode})
            return 200, {"ok": True}
        out = await kit.audited(request, who, {"cluster": "ha"}, body.model_dump(exclude_none=True), run)
        done()
        return out
