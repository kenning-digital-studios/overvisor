# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 4: a new container, the templates it is made from, and a container that becomes a template.
Registered from app/lxc.py.

    POST /api/v1/cts/plan                                       what the next one would send; reads only
    POST /api/v1/cts                                            POST nodes/{node}/lxc in the request, then a job (app/jobs.py)
    GET  /api/v1/nodes/{node}/appliances                        Proxmox's list of templates to download
    POST /api/v1/nodes/{node}/storage/{storage}/appliances      POST nodes/{node}/aplinfo: download one of them
    POST /api/v1/cts/{node}/{vmid}/template                     POST lxc/{vmid}/template: one-way

- **Unprivileged, by Overvisor alone.** Proxmox makes a privileged container for our token when it is told to. So `unprivileged=1` and `start=0` are
  constants here, the body has no field for them, and `lxcpolicy.check_call` reads the finished call once more. The job then reads what was made, and
  adds it to HA or starts it only when the policy says that Overvisor manages it.
- **The password** leaves `create` as a hash, made before anything else happens there (app/shacrypt.py), and Proxmox writes that to the container as it
  is. The parsed body is emptied then. Starlette's request holds what was posted, raw and decoded, until the request ends; nothing that outlives
  the handler has the plain text. The hash is in the parameters of the one call, which the request makes itself, so the job never has it. Neither
  is in a log or audit line, an error, the cache, the job or an answer: the audit line gets `audit_params`, and Proxmox's words about the create,
  also those of its task, are replaced by sentences of ours.
- **Placement, the free ID and the steps of the job** are the VM's (app/prov.py); HA and the start are phase 2's own checks and calls."""

from __future__ import annotations

import asyncio
import re
from typing import Any

from fastapi import Depends, FastAPI, Request
from pydantic import Field, SecretStr, field_validator, model_validator

from . import lxcpolicy
from .auth import Identity
from .hamoves import started
from .hardware import MAX_GB, MAX_MIB, _storage
from .inputs import (MAX_NAMESERVERS, MAX_SEARCHDOMAINS, MAX_SSH_KEYS, check_nameservers, check_searchdomains, check_ssh_keys, text_problem)
from .jobs import Chain, Step, StepFailed, phase_of
from .lxc import ACCEPT, CREATE_REFUSED, HOSTNAME_RE, Containers, CtPowerBody
from .lxcedit import DigestBody, NetValue, check_digest, net_line, refusal
from .prov import MIB, _node_or_auto, _pool, choose_node, gib
from .pve import PveError, PveHttpError, PveUnauthorized
from .pve_ops import PersonRefused, PveWriteRefused, PveWriteUncertain
from .shacrypt import sha512_crypt
from .writes import Strict, WriteRefused, _confirm, _no_control, check_tags

ROUTE = "/api/v1/cts"
PASSWORD_LENGTH = (8, 128)
PASSWORD_BYTES = 256  # of UTF-8: past 511 nobody can sign in where libxcrypt checks the password, and musl (Alpine) is said to stop at 256
MAX_KEYS_TEXT = 8192  # what the write client sends as one value (app/pve_ops.py)
APPLIANCES_TTL = 300  # as the other slow lists of a node (app/nodes.py)
APPLIANCE_FIELDS = ("template", "headline", "os", "version", "section", "architecture")
INFOPAGE = re.compile(r"^https?://[!-~]{1,500}\Z")
WARNINGS = re.compile(r"^WARNINGS: [0-9]{1,9}\Z")
TASK_LOG = "Its task log says why"


# ---- bodies ----

class NewRootfs(Strict):
    storage: str = Field(min_length=2, max_length=64)
    size_gb: int = Field(ge=1, le=MAX_GB)

    @field_validator("storage")
    @classmethod
    def _storage_id(cls, v):
        return _storage(v)


class CtCreateBody(Strict):
    """POST nodes/{node}/lxc, and what Overvisor does before and after it. There is no field for anything else that Proxmox would take."""
    node: str = Field(min_length=1, max_length=63)  # or "auto"
    vmid: int | None = Field(default=None, ge=100, le=999_999_999)
    hostname: str = Field(max_length=63)
    ostemplate: str = Field(max_length=255)
    rootfs: NewRootfs
    cores: int = Field(ge=1, le=8192)
    memory: int = Field(ge=16, le=MAX_MIB)
    swap: int = Field(ge=0, le=MAX_MIB)
    net0: NetValue | None = None
    nameserver: list[str] | None = Field(default=None, min_length=1, max_length=MAX_NAMESERVERS)
    searchdomain: list[str] | None = Field(default=None, min_length=1, max_length=MAX_SEARCHDOMAINS)
    sshkeys: list[str] = Field(default_factory=list, max_length=MAX_SSH_KEYS)
    password: SecretStr | None = Field(default=None, exclude=True, repr=False)  # in no dump
    nesting: bool = False
    onboot: bool = False
    tags: list[str] | None = Field(default=None, max_length=32)
    pool: str | None = Field(default=None, max_length=64)
    ha: bool = False
    start: bool = False

    @model_validator(mode="before")
    @classmethod
    def _control_characters(cls, data: Any) -> Any:
        """As Strict's, but nothing about the password's characters is said."""
        if isinstance(data, dict) and isinstance(password := data.get("password"), str):
            if text_problem(password):
                raise ValueError("password: no control characters, line breaks or special spaces")
            data = {**data, "password": None}
        _no_control(data)
        return data if not isinstance(data, dict) or "password" not in data else {**data, "password": password}

    @field_validator("node")
    @classmethod
    def _node(cls, v):
        return _node_or_auto(v)

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, v):
        if not HOSTNAME_RE.fullmatch(v):
            raise ValueError("one DNS label: letters, digits and -, not at the ends")
        return v

    @field_validator("ostemplate")
    @classmethod
    def _ostemplate(cls, v):
        if not lxcpolicy.OSTEMPLATE.fullmatch(v):
            raise ValueError("a container template on a storage, like local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst")
        return v

    @field_validator("nameserver")
    @classmethod
    def _nameserver(cls, v):
        return v and check_nameservers(v)

    @field_validator("searchdomain")
    @classmethod
    def _searchdomain(cls, v):
        return v and check_searchdomains(v)

    @field_validator("sshkeys")
    @classmethod
    def _sshkeys(cls, v):
        if len(keys_text(check_ssh_keys(v))) > MAX_KEYS_TEXT:
            raise ValueError(f"the keys together have more than {MAX_KEYS_TEXT} characters: use fewer")
        return v

    @field_validator("password")
    @classmethod
    def _password(cls, v):
        if v is not None and not PASSWORD_LENGTH[0] <= len(v.get_secret_value()) <= PASSWORD_LENGTH[1]:
            raise ValueError(f"{PASSWORD_LENGTH[0]} to {PASSWORD_LENGTH[1]} characters")
        if v is not None and len(v.get_secret_value().encode()) > PASSWORD_BYTES:
            raise ValueError(f"at most {PASSWORD_BYTES} bytes: an accented letter takes 2 of them, an emoji 4")
        return v

    @field_validator("tags")
    @classmethod
    def _tags(cls, v):
        return check_tags(v)

    @field_validator("pool")
    @classmethod
    def _pool_id(cls, v):
        return _pool(v)

    def audit_params(self, password: bool) -> dict:
        """`sign_in` and not `password`: the audit log's redaction takes that field out, whatever it holds (app/redact.py)."""
        return {**self.model_dump(exclude_none=True), "sign_in": f"password: {'set' if password else 'not set'}"}


class ApplianceBody(Strict):
    template: str = Field(max_length=255)

    @field_validator("template")
    @classmethod
    def _template(cls, v):
        if not re.fullmatch(lxcpolicy.TEMPLATE_FILE, v):
            raise ValueError("the name of a template in Proxmox's list")
        return v


class CtTemplateBody(DigestBody):
    confirm: str | None = _confirm()


# ---- pure functions ----

def keys_text(keys: list[str]) -> str:
    return "\n".join(k.strip(" ") for k in keys)


def create_params(body: CtCreateBody, vmid: int) -> dict[str, Any]:
    """Everything the create call sends but the password's hash."""
    return {"vmid": vmid, "hostname": body.hostname, "ostemplate": body.ostemplate, "rootfs": f"{body.rootfs.storage}:{body.rootfs.size_gb}",
            "cores": body.cores, "memory": body.memory, "swap": body.swap, "unprivileged": True, "start": False,
            **({"net0": net_line("", body.net0)} if body.net0 else {}),
            **({"nameserver": " ".join(body.nameserver)} if body.nameserver else {}),
            **({"searchdomain": " ".join(body.searchdomain)} if body.searchdomain else {}),
            **({"ssh-public-keys": keys_text(body.sshkeys)} if body.sshkeys else {}),
            **({"features": f"{lxcpolicy.ALLOWED_FEATURE}=1"} if body.nesting else {}),
            **({"onboot": True} if body.onboot else {}),
            **({"tags": ";".join(body.tags)} if body.tags else {}),
            **({"pool": body.pool} if body.pool else {})}


def appliances(rows: Any) -> list[dict]:
    """Proxmox's list, with the fields of the contract only. An entry whose name we would not send is left out, and so is a link that is not http(s)."""
    out = []
    for r in rows or []:
        if isinstance(r, dict) and re.fullmatch(lxcpolicy.TEMPLATE_FILE, str(r.get("template"))):
            info = r.get("infopage")
            out.append({**{k: r[k] if isinstance(r.get(k), str) else None for k in APPLIANCE_FIELDS},
                        "infopage": info if isinstance(info, str) and INFOPAGE.fullmatch(info) else None})
    return sorted(out, key=lambda r: (r["section"] or "", r["template"]))


def task_end(exitstatus: str) -> str:
    """How the create task ended, in our words: Proxmox's text can repeat a parameter."""
    if phase_of(exitstatus) == "warnings":
        return f"{exitstatus if WARNINGS.fullmatch(exitstatus) else 'It ended with warnings'}. {TASK_LOG}"
    return f"{next((text for pattern, text in CREATE_REFUSED if pattern.search(exitstatus)), 'Proxmox could not create the container')}. {TASK_LOG}"


# ---- the routes ----

def register(app: FastAPI, o, cts: Containers, prov) -> None:
    kit = o.kit
    client = o.client
    runner = prov.jobs
    p = prov.shared

    async def templates(node: str, storage: str) -> set[str]:
        """The container templates on this storage as the node sees it, read now."""
        rows = await client.get(f"/nodes/{node}/storage/{storage}/content", {"content": "vztmpl"}) or []
        return {r["volid"] for r in rows if isinstance(r, dict) and isinstance(r.get("volid"), str)}

    async def has_template(nodes: list[dict], volid: str) -> list[str]:
        """The online nodes whose own copy of the storage has the template. A node that cannot say does not."""
        storage = volid.partition(":")[0]
        asked = [n["node"] for n in p.online(nodes) if storage in p.storages_with(n, "vztmpl")]
        lists = await asyncio.gather(*(templates(n, storage) for n in asked), return_exceptions=True)
        for e in lists:
            if isinstance(e, BaseException) and not isinstance(e, PveError):
                raise e
        return [n for n, found in zip(asked, lists) if not isinstance(found, BaseException) and volid in found]

    async def plan(body: CtCreateBody, password: bool) -> dict:
        res = await kit.fresh_resources()
        if body.hostname.lower() in p.names_in_use(res):
            raise WriteRefused(409, "name_taken", f"A guest named {body.hostname} already exists")
        await p.check_pool(body.pool)
        nodes, storages = await p.cluster_view(res)
        await p.fill_bridges(nodes, body.net0 is not None)
        source, disk = body.ostemplate.partition(":")[0], body.rootfs.storage
        need = {source: {"vztmpl"}} | {disk: {"rootdir"} | ({"vztmpl"} if disk == source else set())}
        candidates = [{**row, "storages": [s for s, content in need.items() if all(s in p.storages_with(n, c) for c in content)]}
                      for n, row in zip(nodes, p.to_choose(nodes))]
        if not any(source in p.storages_with(n, "vztmpl") for n in nodes):
            raise WriteRefused(400, "bad_request", f"{source} does not hold container templates")
        only = None
        if not p.is_shared(storages, source):  # `local` of one node is not that of another
            has = await has_template(nodes, body.ostemplate)
            if not has:
                raise WriteRefused(400, "bad_request", f"{body.ostemplate} is not on {source} of any online node")
            if set(has) != {n["node"] for n in p.online(nodes)}:
                only = dict.fromkeys(has, f"the template is on {source} of {', '.join(has)} only")
        try:
            placement = choose_node(candidates, list(need), [body.net0.bridge] if body.net0 else [], body.memory,
                                    fixed=None if body.node == "auto" else p.known_node(body.node), only=only)
        except ValueError as e:
            raise WriteRefused(400, "no_node", str(e)) from None
        node = placement["chosen"]
        if p.is_shared(storages, source) and body.ostemplate not in await templates(node, source):
            raise WriteRefused(400, "bad_request", f"{body.ostemplate} is not on {source} on {node}")
        vmid = await p.free_vmid(body.vmid)
        params = create_params(body, vmid)
        return {"vmid": vmid, "node": node, "placement": placement, "params": params, "steps": [s.key for s in steps(body, vmid)],
                "sign_in": {"keys": len(body.sshkeys), "password": password}, "warnings": warnings(body, password, storages, nodes, node),
                "call": {"method": "POST", "path": f"/nodes/{node}/lxc", "params": params}}

    def warnings(body: CtCreateBody, password: bool, storages: dict, nodes: list[dict], node: str) -> list[str]:
        out = []
        free = next(n["maxmem"] - n["mem"] for n in nodes if n["node"] == node)
        if body.memory * MIB > free:
            out.append(f"{body.memory} MiB is more than {node}'s free memory now ({gib(free)})")
        if not body.sshkeys and not password:
            out.append("Neither an SSH key nor a password: nobody can sign in to the container")
        if body.ha and not p.is_shared(storages, body.rootfs.storage):
            out.append(f"{body.rootfs.storage} is not shared: when {node} fails, HA cannot start the container on another node")
        return out

    def steps(body: CtCreateBody, vmid: int) -> list[Step]:
        return [Step("create", f"Create container {vmid}"), Step("check", "Check its configuration"),
                *([Step("ha", "Add to HA")] if body.ha else []),
                *([Step("start", "Start (through HA)" if body.ha else "Start")] if body.start else [])]

    async def send_create(rec, node: str, vmid: int, params: dict) -> tuple[int, dict]:
        """The create call. When it brings no task, the answer names the container: a part of it may be there, and the policy never saw it."""
        which = f"container {vmid} on {node}"
        try:
            return kit.task_answer(await cts.create(rec, node, params), node)
        except PveWriteUncertain as e:
            e.note = f"It was the create of {which}, which may be there now: Overvisor has not checked it."
            raise
        except PveWriteRefused as e:
            raise PveWriteRefused(e.status, f"{e.message} ({which})", e.errors) from None
        except PersonRefused:
            raise
        except PveUnauthorized as e:
            raise WriteRefused(502, "pve_unauthorized", f"Proxmox answered {e.status} to Overvisor's write token ({which})", upstream_status=e.status) from None

    @app.post("/api/v1/cts/plan")
    async def ct_plan(body: CtCreateBody, who: Identity = Depends(p.plan_gate)):
        password, body.password = body.password is not None, None
        return {"data": await plan(body, password)}

    @app.post("/api/v1/cts")
    async def ct_create(request: Request, body: CtCreateBody, who: Identity = Depends(kit.write_gate)):
        hashed = sha512_crypt(body.password.get_secret_value()) if body.password is not None else None
        body.password = None

        async def run(rec):
            made = await plan(body, hashed is not None)
            node, vmid = made["node"], made["vmid"]
            rec.base["target"] = {**rec.base["target"], "node": node, "vmid": vmid}  # before the call: it may end without an answer
            status, answer = await send_create(rec, node, vmid, {**made["params"], "password": hashed})
            job = runner.new(kind="create-container", title=f"Create container {body.hostname}", user=who.user, shown=who.shown, role_from=who.role_from, oid=who.oid, groups=who.groups,
                             chains=[Chain(vmid=vmid, name=body.hostname, node=node, steps=steps(body, vmid))])
            rec.base["target"] = {**rec.base["target"], "job": job.id}
            follow(job, answer["upid"], body.start)
            return status, {**answer, "vmid": vmid, "job": job.id, "placement": made["placement"], "warnings": made["warnings"]}
        target = {"node": body.node, "vmid": body.vmid, "name": body.hostname}
        return await kit.audited(request, who, target, body.audit_params(hashed is not None), run, vmid=body.vmid)

    # ---- the job: nothing here has the parameters of the create call ----

    def follow(job, upid: str, start: bool) -> None:
        async def work(j):
            chain = j.chains[0]
            chain.status = "running"
            try:
                for step in chain.steps:
                    step.status, step.started = "running", kit.ctx.wall()
                    runner.save()
                    await DO[step.key](j, chain, step, upid, start)
                    p.done(step)
                chain.status = "warnings" if any(s.status == "warnings" for s in chain.steps) else "ok"
            except StepFailed:
                chain.status = "failed"
                p.skip_rest(chain)
        runner.start(job, work)

    async def created(job, chain: Chain, step: Step, upid: str, start: bool) -> None:
        step.upid, step.node = upid, upid.split(":")[1]
        runner.save()
        try:
            end = await runner.wait(step.node, upid)
        except StepFailed as e:
            p.fail(step, str(e))
            raise
        finally:
            kit.invalidate_guest(chain.vmid)
        if phase_of(end) == "failed":
            p.fail(step, task_end(end))
            raise StepFailed()
        if phase_of(end) == "warnings":
            step.status, step.detail = "warnings", task_end(end)

    async def checked(job, chain: Chain, step: Step, upid: str, start: bool) -> None:
        """What Proxmox made, read back: the job goes on only with a container that Overvisor manages."""
        path = f"/nodes/{chain.node}/lxc/{chain.vmid}/config"
        try:
            now, pending = await asyncio.gather(client.get(path, {"current": "1"}), client.get(path))
        except PveError:
            p.fail(step, "Its configuration could not be read, so nothing more was done with it")
            raise StepFailed() from None
        if blocks := lxcpolicy.blocks(now or {}, pending or {}):
            p.fail(step, "Overvisor does not manage the container that was made. " + " ".join(b["text"] for b in blocks))
            raise StepFailed()
        p.keep(chain, chain.node, chain.vmid, "lxc", pending)

    async def sent(job, chain: Chain, step: Step, params: dict, send) -> None:
        """One audited call of phase 2, with its checks. Nobody can answer a question of a job, so its refusal does not ask one."""
        async def ask(rec):
            try:
                return await send(rec)
            except WriteRefused as e:
                if e.error != "restart_required":
                    raise
                raise WriteRefused(e.status, e.error, e.detail.replace(ACCEPT, "Do it on its page, where that can be accepted")) from None
        await p.step_run(job, chain, step, "POST", chain.node, params, ROUTE, ask)

    async def add_to_ha(job, chain: Chain, step: Step, upid: str, start: bool) -> None:
        from .ha import HaResourceBody  # not at the top: app/ha.py imports app/lxc.py
        resource = HaResourceBody(sid=f"ct:{chain.vmid}", state="started" if start else "stopped")
        await sent(job, chain, step, {"sid": resource.sid, "state": resource.state}, lambda rec: kit.ctx.ha_add(rec, resource))

    async def start_it(job, chain: Chain, step: Step, upid: str, start: bool) -> None:
        if any(s.key == "ha" for s in chain.steps):  # its requested state is `started`: the HA manager starts it
            await p.ha_start(chain, step, "ct", "vzstart")
        else:
            await sent(job, chain, step, {"action": "start"}, lambda rec: cts.power(rec, chain.node, chain.vmid, CtPowerBody(action="start")))

    DO = {"create": created, "check": checked, "ha": add_to_ha, "start": start_it}

    # ---- templates to download ----

    async def list_appliances(node: str) -> list[dict]:
        return appliances(await client.get(f"/nodes/{node}/aplinfo"))

    def being_downloaded(node: str, template: str) -> WriteRefused:
        return WriteRefused(409, "busy", f"{template} is being downloaded on {node} now: wait for that task to end")

    async def not_downloading(node: str, template: str) -> None:
        """Refuses while a download of this file runs on the node, whoever started it. Its task has the file's name as its ID, and no storage."""
        try:
            rows = await client.get(f"/nodes/{node}/tasks", {"source": "active", "typefilter": "download", "limit": "500"}) or []
        except PveError as e:  # the codes of every failed read, with a sentence
            why = f"The running tasks of {node} could not be read, so Overvisor cannot say whether {template} is being downloaded already. Nothing was sent"
            if isinstance(e, PveUnauthorized | PveHttpError):
                code = "pve_unauthorized" if isinstance(e, PveUnauthorized) else "pve_error"
                raise WriteRefused(502, code, why, upstream_status=e.status) from None
            raise WriteRefused(503, "cluster_unreachable", why) from None
        # `active` also has tasks that ended a moment ago: those have an end time
        if any(isinstance(t, dict) and t.get("type") == "download" and t.get("id") == template and not t.get("endtime") for t in rows):
            raise being_downloaded(node, template)

    async def start_download(request: Request, node: str, storage: str, body: ApplianceBody, who: Identity):
        await not_downloading(node, body.template)  # before the storage's list is read: a download that ends in between is found there

        async def run(rec):
            await o.storage_on(node, storage, "vztmpl")
            if body.template not in {a["template"] for a in await list_appliances(node)}:
                raise WriteRefused(404, "not_found", f"Proxmox's list on {node} has no template {body.template}")
            if f"{storage}:vztmpl/{body.template}" in await templates(node, storage):
                raise WriteRefused(409, "exists", f"{body.template} is already on {storage}")
            return kit.task_answer(await cts.call(rec, "POST", f"/nodes/{node}/aplinfo", {"storage": storage, "template": body.template}), node)
        out = await kit.audited(request, who, {"node": node, "storage": storage}, body.model_dump(), run)
        o.invalidate("content")
        return out

    @app.get("/api/v1/nodes/{node}/appliances")
    async def appliance_list(node: str):
        await o.ensure_nodes()
        node = o.node(node)
        return o.envelope(await o.cached(f"appliances:{node}", APPLIANCES_TTL, lambda: list_appliances(node)))

    @app.post("/api/v1/nodes/{node}/storage/{storage}/appliances")
    async def appliance_download(request: Request, node: str, storage: str, body: ApplianceBody, who: Identity = Depends(kit.write_gate)):
        await o.ensure_nodes()
        node = o.node(node)
        starting, this = kit.ctx.downloads_starting, (node, body.template)
        if this in starting:  # another request is on its way to Proxmox, whose tasks do not show it yet
            raise being_downloaded(*this)
        starting.add(this)  # no `await` since the look, so two requests at the same moment cannot both pass
        try:
            return await start_download(request, node, storage, body, who)
        finally:
            starting.discard(this)

    # ---- a container becomes a template ----

    @app.post("/api/v1/cts/{node}/{vmid}/template")
    async def ct_to_template(request: Request, node: str, vmid: str, body: CtTemplateBody, who: Identity = Depends(kit.write_gate)):
        node, id_ = kit.path_vm(node, vmid)

        async def run(rec):
            if body.digest is None:
                raise WriteRefused(400, "digest_required", "Converting needs the digest of the config that the page showed (GET …/vms/{node}/{vmid})")
            c = await cts.guard(node, id_)
            if c.template:
                raise WriteRefused(409, "template", f"Container {id_} is already a template")
            check_digest(c, body.digest)
            if c.running:
                raise WriteRefused(409, "wrong_state", f"Container {id_} is running: shut it down first")
            if await cts.snapshot_names(c.path, c.name):
                raise WriteRefused(409, "has_snapshots", "Delete the snapshots first: Proxmox makes no template of a container that has some")
            if (mine := await kit.ctx.ha_moves.resource(f"ct:{id_}")) is not None and started(mine):
                raise WriteRefused(409, "wrong_state", f"HA is told to run container {id_}: set its requested state to stopped, or take it out of HA")
            cts.confirm(c, body.confirm)
            try:
                await cts.make_template(rec, c)
            except PveWriteRefused as e:
                raise refusal(c, e) from None
            return 200, {"ok": True, "task": "vztemplate"}  # Proxmox starts this task and does not return its ID
        return await kit.audited(request, who, {"node": node, "vmid": id_}, body.model_dump(exclude_none=True), run, vmid=id_)
