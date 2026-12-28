# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: changing a guest's firewall (VMs and containers): options, rules, aliases, IP sets. Admin only, ops token
(VM.Config.Network), audited. The contract is in api/README.md.

    PUT                /api/v1/vms/{node}/{vmid}/firewall/options
    POST               /api/v1/vms/{node}/{vmid}/firewall/rules                      Proxmox makes a new rule rule 0
    PUT, DELETE        /api/v1/vms/{node}/{vmid}/firewall/rules/{pos}
    POST               /api/v1/vms/{node}/{vmid}/firewall/rules/{pos}/move
    POST               /api/v1/vms/{node}/{vmid}/firewall/aliases, …/ipsets
    PUT, DELETE        /api/v1/vms/{node}/{vmid}/firewall/aliases/{name}, …/ipsets/{name}
    POST, PUT, DELETE  /api/v1/vms/{node}/{vmid}/firewall/ipsets/{name}/entries
    POST               /api/v1/vms/{node}/{vmid}/firewall/check                      the same up to the last step; changes nothing

The order of a write: write_gate → formats (400 `invalid`) → the audit's attempt line → fresh reads → the lockout guard (409
`lockout_guard`: the cluster is whole, and this is not the guest that carries Overvisor) → a container is one that Overvisor manages (409
`not_managed`, LXC-01: the rule and the words of every other change to a container) → the guest has no lock → what the person
saw is still there (409 `changed`) → names that must exist (400 `invalid`) →
still unused (409 `in_use`, `not_empty`) → the typed name (409 `confirm_needed`, `confirm_mismatch`) → one Proxmox call, by one of
the functions at the end of app/pve_ops.py. Writes of one guest wait for each other.

`plan` does everything between the attempt line and the call, for the write and for `check`: what `check` says is what the write does.
Every digest is compared here first, so that nothing is decided on a configuration nobody saw. Where Proxmox takes a digest it is sent too,
which closes the moment between our read and the write. Where Proxmox takes none (new rule, alias, set or entry; deleting a set)
that moment stays open. "Wait for each other" is a lock in the memory of this process: a second API process would not see it (the image
starts one).

The IP sets `ipfilter-net<n>` and the option `ipfilter` are shown and not changed: they limit the addresses a NIC may send from. Nor is an
alias that an entry of such a set names, but for its comment; nor does an alias get a name that such an entry uses.

Phase 3 (app/fwcluster.py) changes the security groups, aliases and IP sets of the cluster in the same way: `register` gives it the one path of a
write and of a `check` (`Shared`), and a `Site` says what differs between a guest and the cluster. The bodies, the value checks and most of the
`plan_…` functions serve both.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from typing import Annotated, Any, AsyncIterator, Awaitable, Callable, ClassVar, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Request
from pydantic import AfterValidator, BaseModel, ConfigDict, StrictBool, ValidationError

from . import fwguard, fwload, fwnames, fwstate, fwuse, fwview, lxcpolicy, pve_ops
from .auth import Identity
from .ctstate import CtStates, task_word
from .inputs import text_problem
from .pve import PveError, PveHttpError, PveNoAnswer, PveUnauthorized, PveUnreachable
from .pve_ops import PveWriteRefused, PveWriteUncertain
from .writes import RateLimit, WriteRefused

ADDRESS_TIMEOUT = 5.0  # for the addresses of a guest: they are asked for on every write
CHECKS_PER_MINUTE = 120  # as the plan routes of app/prov.py: the dialog asks again as it changes
DIGEST_RE = re.compile(r"^[0-9a-f]{1,64}\Z")
POS_RE = re.compile(r"^[0-9]{1,5}\Z")
GROUP_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,17}\Z")
MACRO_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,127}\Z")
IPFILTER_RE = re.compile(r"^ipfilter-net([0-9]+)\Z", re.IGNORECASE)  # PVE/Firewall.pm: such a set filters a NIC as soon as it exists
IFACE_RE = re.compile(r"^net[0-9]{1,3}\Z")
REF_RE = re.compile(r"^\+?(?:(?:dc|guest|sdn)/)?[A-Za-z][A-Za-z0-9_-]{1,63}\Z")
STATE_RE = re.compile(r"^[A-Za-z-]{1,32}\Z")  # a word of QEMU for the state of a VM: running, paused, io-error, …
PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")
PROTOCOLS = ("tcp", "udp", "icmp", "ipv6-icmp", "sctp", "gre", "esp", "ah", "igmp")
WITH_PORTS = ("tcp", "udp", "sctp")
PROTO_VERSION = {"icmp": 4, "ipv6-icmp": 6}
LOG_LEVELS = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", "nolog")
NOT_KNOWN = frozenset({502, 503, 504, *range(595, 600)})  # Proxmox's proxy or a node behind it did not answer: the write may be saved
Policy = Literal["ACCEPT", "REJECT", "DROP"]
STALE = "detected modified configuration"  # Proxmox's words for a digest that is not the current one; it compares before it saves
AGAIN = "It was not sent again: look at the current values before you try again."


def changed(its: str) -> WriteRefused:
    """its: whose firewall, `Site.its`."""
    return WriteRefused(409, "changed", f"{its[0].upper()}{its[1:]} was changed in the meantime. Nothing was saved: look at the current values and try again.")


GUESTS = fwguard.GUESTS
CHANGED = changed(GUESTS).detail


# ---- what a request may hold ----

def _digest(v: str) -> str:
    if not DIGEST_RE.fullmatch(v):
        raise ValueError("a digest is up to 64 hex characters")
    return v


def _name(v: str) -> str:
    if not fwview.NAME_RE.fullmatch(v):
        raise ValueError("2 to 64 letters, digits, - and _, starting with a letter")
    return v.lower()  # Proxmox keeps these names in lower case


def _comment(v: str) -> str | None:
    p = text_problem(v)
    if p or not v.isprintable():
        raise ValueError(p or "printable characters only")
    if len(v) > 256:
        raise ValueError("at most 256 characters")
    return v.strip() or None


def _network(v: str) -> str:
    return fwguard.plain(fwguard.network(v))


def _entry(v: str) -> str:
    """What a new IP set entry may be: an address, a network, or an alias (does this guest have it? `Fresh.alias`)."""
    if REF_RE.fullmatch(v) and not v.startswith("+"):
        return v
    n = fwguard.network(v)
    if n.prefixlen == 0:
        raise ValueError("an IP set cannot hold a network with the prefix 0")
    return fwguard.plain(n)


def _short(v: str) -> str:
    if not 1 <= len(v) <= 128 or not v.isprintable():
        raise ValueError("1 to 128 printable characters")
    return v


Digest = Annotated[str, AfterValidator(_digest)]
Name = Annotated[str, AfterValidator(_name)]
Comment = Annotated[str, AfterValidator(_comment)]
Cidr = Annotated[str, AfterValidator(_network)]
Entry = Annotated[str, AfterValidator(_entry)]
Short = Annotated[str, AfterValidator(_short)]


class Body(BaseModel):
    """`digest`: of what the person saw. Null where an empty list was seen: Proxmox puts a list's digest on its rows only."""
    model_config = ConfigDict(extra="forbid", strict=True)


class OptionValues(Body):
    enable: StrictBool | None = None
    policy_in: Policy | None = None
    policy_out: Policy | None = None
    dhcp: StrictBool | None = None
    macfilter: StrictBool | None = None
    ndp: StrictBool | None = None
    radv: StrictBool | None = None


class Options(Body):
    digest: Digest
    set: OptionValues = OptionValues()
    unset: list[Literal[pve_ops.FW_OPTIONS]] = []
    confirm: Short | None = None


class Rule(Body):
    """Null or left out: the rule does not have it. `rule_problems` checks the values."""
    type: Literal["in", "out", "group"]
    action: str
    enable: StrictBool
    macro: str | None = None
    proto: Literal[PROTOCOLS] | None = None
    source: str | None = None
    dest: str | None = None
    sport: str | None = None
    dport: str | None = None
    iface: str | None = None
    log: Literal[LOG_LEVELS] | None = None
    comment: Comment | None = None


class RuleAdd(Body):
    no_iface: ClassVar[str | None] = None  # why a rule here has none; None: it may have one
    digest: Digest | None
    rule: Rule
    confirm: Short | None = None


class RuleEdit(Body):
    no_iface: ClassVar[str | None] = None
    digest: Digest
    rule: Rule
    confirm: Short | None = None


class RuleMove(Body):
    """`to`: the position the rule has afterwards."""
    digest: Digest
    to: int
    confirm: Short | None = None


class RuleDelete(Body):
    digest: Digest
    confirm: Short | None = None


class AliasAdd(Body):
    """`confirm`, here and below: the change can close a guest, like one of its rules."""
    digest: Digest | None
    name: Name
    cidr: Cidr
    comment: Comment | None = None
    confirm: Short | None = None


class AliasEdit(Body):
    """The whole alias: a comment that is left out is removed."""
    digest: Digest
    cidr: Cidr
    comment: Comment | None = None
    rename: Name | None = None
    confirm: Short | None = None


class NamedDelete(Body):
    digest: Digest
    confirm: Short | None = None


class IpsetAdd(Body):
    digest: Digest | None
    name: Name
    comment: Comment | None = None


class IpsetEdit(Body):
    """The whole head of the set: a comment that is left out is removed."""
    digest: Digest
    comment: Comment | None = None
    rename: Name | None = None
    confirm: Short | None = None


class EntryAdd(Body):
    digest: Digest | None
    cidr: Entry
    nomatch: StrictBool = False
    comment: Comment | None = None
    confirm: Short | None = None


class EntryEdit(Body):
    """`cidr`: as Proxmox lists it, also one that these checks would refuse for a new entry."""
    digest: Digest
    cidr: Short
    nomatch: StrictBool = False
    comment: Comment | None = None
    confirm: Short | None = None


class EntryDelete(Body):
    digest: Digest
    cidr: Short
    confirm: Short | None = None


def _ports(v: str) -> None:
    """A range counts as two, as Proxmox counts it."""
    numbers = 0
    for part in v.split(","):
        ends = part.split(":")
        if len(ends) > 2 or not all(PORT_RE.fullmatch(p) and int(p) <= 65535 for p in ends) or (len(ends) == 2 and int(ends[0]) >= int(ends[1])):
            raise ValueError("ports from 1 to 65535 or ranges like 8000:8010, separated by commas")
        numbers += len(ends)
    if numbers > 15:
        raise ValueError("at most 15 ports; a range counts as two")


def _addresses(v: str) -> tuple[str, int | None]:
    """The source or destination of a rule: (the text for Proxmox, its IP version; None for a reference)."""
    if REF_RE.fullmatch(v):
        return v, None
    parts = v.split(",")
    if "-" in v:
        ends = [fwguard.network(p) for p in v.split("-")]
        if len(ends) != 2 or any(n.prefixlen != n.max_prefixlen for n in ends):
            raise ValueError("a range is two addresses, like 10.20.0.5-10.20.0.9, and stands alone: Proxmox takes none in a list")
        a, b = (n.network_address for n in ends)
        if a.version != b.version or int(a) > int(b):
            raise ValueError("a range goes from the lower to the higher address of one IP version")
        return f"{a}-{b}", a.version
    if len(parts) > 32:
        raise ValueError("at most 32 addresses and networks")
    nets = [fwguard.network(p) for p in parts]
    if len({n.version for n in nets}) > 1:
        raise ValueError("either IPv4 or IPv6, not both")
    text = ",".join(fwguard.plain(n) for n in nets)
    if len(text) > 512:
        raise ValueError("at most 512 characters")
    return text, nets[0].version


def rule_params(r: Rule) -> tuple[dict[str, Any], dict[str, str]]:
    """The rule as Proxmox gets it, and what is wrong with it: {field: text}. What only the cluster knows comes later (`Fresh`)."""
    out = {k: v for k, v in r.model_dump().items() if v is not None}
    bad: dict[str, str] = {}
    if r.type == "group":
        if not GROUP_RE.fullmatch(r.action):
            bad["action"] = "the name of a security group"
        for k in out:
            if k not in ("type", "action", "enable", "iface", "comment"):
                bad[k] = "a rule of type group has only the group, an interface and a comment"
    elif r.action not in ("ACCEPT", "DROP", "REJECT"):
        bad["action"] = "ACCEPT, DROP or REJECT"
    if r.iface is not None and not IFACE_RE.fullmatch(r.iface):
        bad["iface"] = "a network interface of this guest, like net0"
    if r.type == "group":
        return out, bad
    if r.macro is not None:
        if not MACRO_RE.fullmatch(r.macro):
            bad["macro"] = "the name of a macro"
        for k in ("proto", "sport", "dport"):
            if k in out:
                bad[k] = "a macro brings its own protocol and ports"
    versions: dict[str, int] = {}
    if r.proto in PROTO_VERSION:
        versions["proto"] = PROTO_VERSION[r.proto]
    for k in ("sport", "dport"):
        if k in out and k not in bad:
            try:
                _ports(out[k])
                if r.proto not in WITH_PORTS:
                    bad[k] = f"ports need the protocol {', '.join(WITH_PORTS[:-1])} or {WITH_PORTS[-1]}"
            except ValueError as e:
                bad[k] = str(e)
    for k in ("source", "dest"):
        if k in out:
            try:
                out[k], version = _addresses(out[k])
            except ValueError as e:
                bad[k] = str(e)
                continue
            if version and versions and version not in versions.values():
                bad[k] = "source, destination and protocol are of different IP versions"
            elif version:
                versions[k] = version
    return out, bad


def invalid(errors: dict[str, str]) -> WriteRefused:
    return WriteRefused(400, "invalid", "Not sent to Proxmox: " + "; ".join(f"{k}: {t}" for k, t in list(errors.items())[:5]), errors=errors)


def parse(model: type[Body], raw: Any) -> Body:
    """The body, or 400 `invalid` with {field: text}. A text never repeats a value. Fields of `rule` and `set` go by their own name."""
    if not isinstance(raw, dict):
        raise invalid({"body": "a JSON object"})
    try:
        body = model.model_validate(raw)
    except ValidationError as e:
        errors: dict[str, str] = {}
        for err in e.errors()[:20]:
            loc = [str(x) for x in err["loc"]]
            name = ".".join(loc[1:] if len(loc) > 1 and loc[0] in ("rule", "set") else loc)
            name = "".join(ch for ch in name if ch.isprintable())[:40] or "body"
            errors.setdefault(name, {"extra_forbidden": "unknown field", "missing": "is required"}.get(err["type"], err["msg"].removeprefix("Value error, ")))
        raise invalid(errors) from None
    if isinstance(body, (RuleAdd, RuleEdit)):
        _, bad = rule_params(body.rule)
        if body.no_iface and body.rule.iface is not None:
            bad["iface"] = body.no_iface
        if bad:
            raise invalid(bad)
    if isinstance(body, Options):
        given = {k for k, v in body.set.model_dump().items() if v is not None}
        if not given and not body.unset:
            raise invalid({"set": "nothing to change"})
        twice = sorted(given & set(body.unset))
        if twice or len(set(body.unset)) != len(body.unset):
            raise invalid({(twice or ["unset"])[0]: "is named twice"})
    return body


FILTERS = "it limits the addresses net{} may send from"


def not_reserved(op: str, body: Body, at: dict, why: str = FILTERS) -> None:
    """400 `invalid` for a change of an IP set `ipfilter-net<n>`: creating one, giving or taking the name, deleting it, or its entries.
    Its comment may change, and a rule may name it."""
    old, new = at.get("name") if op.startswith(("ipset_", "entry_")) else None, None
    if op == "ipset_add":
        new = body.name
    elif op == "ipset_edit":
        new = body.rename if body.rename and body.rename != old.lower() else None
        old = old if new else None
    errors = {}
    for param, name in (("name", new if op == "ipset_add" else old), ("rename", new if op == "ipset_edit" else None)):
        m = IPFILTER_RE.fullmatch(name or "")
        if m:
            errors[param] = f"reserved by Proxmox: {why.format(m[1])}; change it in Proxmox"
    if errors:
        raise invalid(errors)


# ---- the lockout guard's reads ----

def own_addresses(endpoints: tuple[str, ...]) -> set[fwguard.Address] | None:
    """The source addresses of this process's connections to the nodes: the system picks the same one for a UDP socket, and
    connecting that sends nothing. None: an endpoint is no address (a name), so one of them is not known. Behind NAT (a Docker bridge) the nodes see another one: `console_sources`."""
    out = set()
    for ep in endpoints:
        try:
            url = urlsplit(ep)
            ip, port = ipaddress.ip_address(url.hostname or ""), url.port or 8006
        except ValueError:
            return None
        try:
            with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((str(ip), port))
                out.add(ipaddress.ip_address(s.getsockname()[0].split("%")[0]))
        except (OSError, ValueError):
            continue  # no route to it, so no connection of ours to it either
    return out


@dataclass
class Guard:
    """Check 6 for one cluster: `facts` reads (nothing when the answer is known without), `verdict` decides (app/fwguard.py)."""
    client: Any  # the read token
    endpoints: tuple[str, ...]
    sources: tuple[fwguard.Network, ...]  # console_sources; () = not set up
    no_writes: str | None  # why this cluster takes no changes at all
    console_guest: int | str | None = None  # the guest Overvisor runs on, as the admin stated it
    ct_states: CtStates | None = None  # LXC-01: the one reader of a container's state and addresses; app/main.py always passes it
    admins: tuple[fwguard.Network, ...] = ()  # admin_sources (phase 4); () = not set up

    async def whole(self, resources: list[dict], what: str = GUESTS) -> dict | None:
        """Is the cluster quorate and every node online, read now? None: yes, or nothing is changed here anyway."""
        if not self.sources or self.no_writes:
            return None
        try:
            status = await asyncio.wait_for(self.client.get("/cluster/status"), ADDRESS_TIMEOUT)
        except (PveError, asyncio.TimeoutError):
            status = None
        return fwguard.whole(status, resources, what)

    def console_row(self, resources: list[dict] | None) -> dict | None:
        """The stated guest's row of cluster/resources. None: no number is stated, or no guest has it."""
        return next((r for r in resources or [] if r.get("type") in ("qemu", "lxc") and type(r.get("vmid")) is int and r["vmid"] == self.console_guest), None)

    async def unmanaged(self, node: str, kind: str, vmid: int) -> dict | None:
        """LXC-01, rule 2: a container that Overvisor does not manage is not changed, its firewall neither. None: a VM, or a managed container.
        Else {no: the refusal for the page, blocks: the policy's reasons}. Closed: a config that cannot be read counts as not managed."""
        if kind != "lxc":
            return None
        base, limit = f"/nodes/{node}/lxc/{vmid}", self.client.status_timeout
        try:
            configs = await asyncio.gather(self.client.get(f"{base}/config", {"current": "1"}, within=limit), self.client.get(f"{base}/config", within=limit))
        except PveError:
            configs = [None]
        read = all(isinstance(c, dict) for c in configs)
        blocks = lxcpolicy.blocks(*configs) if read else []
        return {"no": fwguard.not_managed(vmid, blocks), "blocks": blocks} if blocks or not read else None

    def _silence(self, vmid: int) -> fwguard.Silence:
        """Why a container is silent, as far as app/ctstate.py knows it now."""
        held = self.ct_states.holder(vmid)
        return fwguard.Silence(task_word(held["type"]) if held else None)

    @staticmethod
    def _silent(current: dict) -> fwguard.Silence | None:
        """Of what `_current` returned. An answer of Proxmox that has a key of that name says nothing."""
        got = current.get("silent")
        return got if isinstance(got, fwguard.Silence) else None

    async def _current(self, node: str, kind: str, vmid: int, since: int) -> dict:
        """The guest's status/current; empty when it could not be read, {silent} when that is because a container gives no answer. since: of
        app/ctstate.py; nothing that somebody else began to read before this request."""
        try:
            if kind == "lxc":
                got = await self.ct_states.status(node, vmid, since=since)
            else:
                got = await asyncio.wait_for(self.client.get(f"/nodes/{node}/qemu/{vmid}/status/current"), ADDRESS_TIMEOUT)
        except PveNoAnswer:  # only a container's
            return {"silent": self._silence(vmid)}
        except (PveError, asyncio.TimeoutError):
            return {}
        return got if isinstance(got, dict) else {}

    async def _console(self, resources: list[dict] | None, since: int) -> tuple[str | None, fwguard.Silence | None]:
        """(its status, why it is silent). The stated guest is `running` or `stopped`; a VM that Proxmox calls running and QEMU does not, like a
        paused one, is what QEMU says (`qmpstatus`). No status: it could not be read, or there is none to ask for."""
        row = self.console_row(resources)
        if row is None or not isinstance(row.get("node"), str) or not fwview.NODE_RE.fullmatch(row["node"]):
            return None, None
        got = await self._current(row["node"], row["type"], row["vmid"], since)
        status = got.get("status")
        if status == "running" and row["type"] == "qemu" and "qmpstatus" in got:
            status = got["qmpstatus"]
            return status if isinstance(status, str) and STATE_RE.fullmatch(status) else None, None
        return status if status in ("running", "stopped") else None, self._silent(got)

    async def facts(self, node: str, kind: str, vmid: int, resources: list[dict] | None) -> dict:
        """{status, addresses, unread, seen, container, silent, console, console_silent}: every failure is an answer here, never an exception. seen: fwguard.seen, when
        addresses is None. console: the status of the stated guest. silent, console_silent: fwguard.Silence, of a container only."""
        if not self.sources or self.no_writes:
            return {"status": None, "addresses": None, "unread": "not asked", "seen": [], "console": None}
        since = self.now()
        mine, (console, quiet) = await asyncio.gather(self._guest(node, kind, vmid, since), self._console(resources, since))
        return {**mine, "console": console, "console_silent": quiet}

    def now(self) -> int:
        """For `since`: from here on the guard takes nothing that was sent to a container before."""
        return self.ct_states.sent if self.ct_states else 0

    async def _guest(self, node: str, kind: str, vmid: int, since: int) -> dict:
        current = await self._current(node, kind, vmid, since)
        status, silent = fwstate.text(current.get("status")), self._silent(current)
        if status == "stopped":
            return {"status": status, "addresses": None, "unread": "it is stopped", "seen": [], "container": kind == "lxc"}
        try:
            if kind == "qemu":
                got, why = await asyncio.wait_for(self.client.agent_get(f"/nodes/{node}/qemu/{vmid}/agent/network-get-interfaces", ADDRESS_TIMEOUT), ADDRESS_TIMEOUT + 1)
                found = None
                why = why and f"guest agent: {why}"
            else:
                got, why = await self.ct_states.interfaces(node, vmid, since=since)
        except PveNoAnswer:  # only a container's
            got, why, silent = None, "no answer", self._silence(vmid)
        except asyncio.TimeoutError:
            got, why = None, "timeout"
        except PveError as e:
            got, why = None, {"not_permitted": "not permitted", "unreachable": "no answer"}.get(fwview.error_word(e), "Proxmox reported an error")
        found, why = (None, why) if why else fwguard.addresses(got)
        return {"status": status, "addresses": found, "unread": why, "seen": fwguard.seen(got) if found is None else [],
                "container": kind == "lxc", "silent": silent if found is None else None}

    def stated(self, facts: dict, vmid: int, resources: list[dict] | None) -> fwguard.Stated | None:
        """resources: the rows of cluster/resources, None when they could not be read."""
        if self.console_guest is None:
            return None
        guests = None if resources is None else {r["vmid"] for r in resources if r.get("type") in ("qemu", "lxc") and type(r.get("vmid")) is int}
        mark = (self.console_row(resources) or {}).get("template")
        return fwguard.Stated(self.console_guest, vmid, guests, facts["seen"], facts["console"], mark is not None and fwstate.flag(mark) is not False,
                              facts.get("console_silent"))

    def _no_writes(self, not_whole: dict | None, what: str) -> dict | None:
        if self.sources and self.no_writes:
            return fwguard.refusal("writes_not_configured", self.no_writes, f"Add an ops token for this cluster, or change {what} in Proxmox.")
        return not_whole if self.sources else None

    def verdict(self, not_whole: dict | None, facts: dict, backend: str | None, vmid: int, resources: list[dict] | None) -> dict | None:
        """None: may be changed. Else {check, reason, fix}. not_whole: what `whole` said."""
        no = self._no_writes(not_whole, GUESTS)
        if no:
            return no
        return fwguard.check6(self.sources, own_addresses(self.endpoints) if self.sources else set(), facts["status"], facts["addresses"], facts["unread"], backend,
                              self.stated(facts, vmid, resources), silent=facts.get("silent"), container=facts.get("container", False))

    # Phase 3: an object of the cluster. First what holds for every object (`cluster_verdict`), then for the guests that use one (`users_verdict`).

    async def console(self, resources: list[dict] | None, since: int | None = None) -> dict:
        """The status of the stated guest, for `cluster_verdict` and `users_verdict`: {console, console_silent}, as in `facts`. since: `now` of when the
        request began; without it, of now."""
        if not self.sources or self.no_writes:
            return {"console": None, "console_silent": None}
        status, quiet = await self._console(resources, self.now() if since is None else since)
        return {"console": status, "console_silent": quiet}

    def cluster_verdict(self, not_whole: dict | None, console: dict, resources: list[dict] | None) -> dict | None:
        return self._no_writes(not_whole, fwguard.IT) or fwguard.not_told(self.sources, self.stated({"seen": [], **console}, 0, resources), "console_guest_unknown")

    def doors_verdict(self) -> dict | None:
        """Phase 4: what a change that reaches a node needs beside `cluster_verdict`."""
        return None if self.admins else fwguard.no_admins()

    async def user_facts(self, guest: Any, since: int | None = None) -> dict:
        """guest: a fwuse.Guest. since: as for `console`."""
        return await self._guest(guest.node, guest.type, guest.vmid, self.now() if since is None else since)

    def users_verdict(self, users: list[tuple[Any, dict]], console: dict, resources: list[dict] | None, why: str = "uses it") -> tuple[dict | None, str | None]:
        """Is Overvisor on one of the guests that use the object, or that `why` is said of? users: (guest, its `user_facts`). (the refusal that names the guest, or None; `basis`
        for the audit). A guest that is Overvisor's goes before one of which that cannot be told."""
        own = own_addresses(self.endpoints) if users else set()
        said = []
        for g, facts in users:
            stated = self.stated({**facts, **console}, g.vmid, resources)
            no = fwguard.check6(self.sources, own, facts["status"], facts["addresses"], facts["unread"], fwstate.IPTABLES, stated, fwguard.IT, facts.get("silent"),
                                facts.get("container", False))
            said.append((no and {**no, "reason": f"Guest {g.vmid} ({g.name}) {why}. {no['reason']}"}, fwguard.basis(no, facts["status"], facts["addresses"], stated)))
        refused = sorted((x for x in said if x[0]), key=lambda x: x[0]["check"] != "console_guest")
        if refused:
            return refused[0]
        return None, ("stated" if any(b == "stated" for _, b in said) else "addresses") if said else None


# ---- a guest's firewall, read now ----

@dataclass
class Fresh:
    """What a `plan_…` function decides on. For the cluster: fwcluster.ClusterFresh, which has other words and another `used_by`."""
    kind: str
    name: str
    nets: dict
    options: dict
    rules: list[dict]
    aliases: list[dict]
    ipsets: list[dict]
    entries: dict[str, list[dict]]
    cluster_on: bool | None
    groups: set[str]
    group_rules: dict[str, list[dict]]
    node: dict
    refs: list[dict] = field(default_factory=list)
    macros: list[dict] = field(default_factory=list)
    cluster_aliases: list[dict] = field(default_factory=list)  # these two: only read when they matter (`means_the_clusters`, `inbound`)
    cluster_ipsets: dict[str, list[dict]] = field(default_factory=dict)  # name → entries, of those that a rule names

    its = GUESTS
    owner = "this guest"
    may_name_no = "this guest may name no"

    def seen(self, rows: list[dict], given: str | None) -> None:
        """409 `changed` unless the list is the one the person saw."""
        now = fwstate.rows_digest(rows)
        if now != given or (rows and now is None):
            raise changed(self.its)

    def rule(self, pos: int, digest: str) -> dict:
        self.seen(self.rules, digest)
        if pos >= len(self.rules):
            raise WriteRefused(404, "not_found", f"There is no rule {pos}")
        return self.rules[pos]

    def named(self, rows: list[dict], name: str, what: str) -> dict:
        """The alias or IP set of that name; Proxmox's spelling of it goes into the path."""
        found = next((r for r in rows if r["name"].lower() == name.lower()), None)
        if found is None:
            raise WriteRefused(404, "not_found", f"{self.owner[0].upper()}{self.owner[1:]} has no {what} of that name")
        return found

    def not_twice(self, new: dict) -> None:
        """400 for a new rule that is rule 0 already, in every field: a second one does nothing the first does not, and it is what a request that is made
        twice would leave. `new`: as Proxmox would hold it."""
        def plain(raw: dict) -> dict:
            row = fwstate.rule(raw, 0)
            return {k: v for k, v in row.items() if k not in ("pos", "ipversion", "digest", "errors")}
        if self.rules and plain(self.rules[0]) == plain(new):
            raise invalid({"rule": "the same rule is rule 0 already"})

    def free(self, rows: list[dict], name: str, param: str) -> None:
        if any(r["name"].lower() == name for r in rows):
            raise invalid({param: f"{self.owner} has one of that name already"})

    def reference(self, ref: str, kinds: tuple[str, ...]) -> bool:
        """`dc/office` and `+guest/admins`, or the bare form when Proxmox itself lists that."""
        rows = [r for r in fwview.references(self.refs) if r["type"] in kinds]
        bare = {r.get("ref") for r in self.refs if isinstance(r.get("ref"), str) and r.get("type") in kinds}
        return any(ref == r["ref"] or (ref in bare and ref.lstrip("+") == r["name"]) for r in rows)

    def used_by(self, kind: str, name: str) -> list[dict]:
        """Which rules (also those that are off) and entries of this guest name its alias or IP set. A bare name is the guest's own."""
        sign = "+" if kind == "ipset" else ""
        forms = {f"{sign}{name}".lower(), f"{sign}guest/{name}".lower()}

        def names(v: Any) -> bool:
            return isinstance(v, str) and any(p.strip().lower() in forms for p in v.split(","))
        out: list[dict] = [{"rule": i} for i, r in enumerate(self.rules) if names(r.get("source")) or names(r.get("dest"))]
        return out + [{"ipset": s, "cidr": e["cidr"]} for s, rows in self.entries.items() for e in rows if kind == "alias" and names(e.get("cidr"))]

    def unused(self, kind: str, name: str) -> None:
        self._not_used(kind, self.used_by(kind, name))

    def one_version(self, name: str, old: Any, new: str) -> None:
        """409 `in_use` for an alias's address of the other IP version while a rule names the alias: Proxmox saves it, then finds "mixed ipv4/ipv6
        addresses" in the rule and leaves the rule out, which can close the guest. An IP set may hold both versions."""
        if isinstance(old, str) and (":" in old) != (":" in new):
            self._not_used("alias", [u for u in self.used_by("alias", name) if "rule" in u], ": a rule that names it would mix IPv4 and IPv6")

    def means_the_clusters(self, name: str) -> None:
        """409 `in_use` for a new alias, or a new name of one, that a rule or an IP set of this guest names in the bare form and that so far is the cluster's:
        from then on it would mean the guest's, and with an address of the other IP version Proxmox leaves the rule out."""
        used = bare_uses("alias", name, self.rules, self.entries)
        if used and any(str(a.get("name")).lower() == name for a in self.cluster_aliases):
            self._takes_the_place(used, "the cluster's alias", "this guest's")

    def set_takes_no_place(self, name: str) -> None:
        """The same for an IP set, whose name can also be one of SDN's: an empty one would close the guest, or let in what a rule kept out."""
        used = bare_uses("ipset", name, self.rules)
        for scope, whose in (("dc", "the cluster's"), ("sdn", "SDN's")):  # Proxmox's order
            if used and self.listed_set(scope, name):
                self._takes_the_place(used, f"{whose} IP set", "this guest's")

    def listed_set(self, scope: str, name: str) -> bool:
        return any(r["type"] == "ipset" and r["scope"] == scope and r["name"].lower() == name for r in fwview.references(self.refs))

    def _takes_the_place(self, used: list[dict], now: str, then: str) -> None:
        raise WriteRefused(409, "in_use", f"This name is still used by {self.place(used)}: there it means {now}, and would mean {then} instead", used_by=used)

    def inbound(self, p: "Plan") -> tuple[fwnames.Inbound, fwnames.Inbound]:
        """What decides whether the guest accepts something, before the change and after it."""
        dc = fwnames.objects(self.cluster_aliases, self.cluster_ipsets)
        was = fwnames.Names(dc, fwnames.objects(self.aliases, self.entries))
        now = fwnames.Names(dc, fwnames.objects(self.aliases if p.aliases is None else p.aliases, self.entries if p.entries is None else p.entries), was)
        around = self.groups, self.group_rules, self.cluster_on
        return fwnames.Inbound(self.options, self.rules, *around, was), fwnames.Inbound(p.options, p.rules, *around, now)

    @staticmethod
    def place(used: list[dict]) -> str:
        """`used_by` in words."""
        def one(u: dict) -> str:
            of = f" of the security group {u['group']}" if "group" in u else f" of guest {u['vmid']} ({u['name']})" if "vmid" in u else \
                {"cluster": " of the cluster", "node": f" of {u.get('node')}"}.get(u.get("level"), "")
            return f"{'rule' if 'rule' in u else 'IP set'} {u['rule'] if 'rule' in u else u['ipset']}{of}"
        return f"{', '.join(map(one, used[:5]))}{' and others' if len(used) > 5 else ''}"

    def _not_used(self, kind: str, used: list[dict], why: str = "") -> None:
        if used:
            what = {"alias": "alias", "ipset": "IP set", "group": "security group"}[kind]
            raise WriteRefused(409, "in_use", f"This {what} is still used by {self.place(used)}{why}", used_by=used)

    def rule_problems(self, params: dict, old: dict | None = None) -> dict[str, str]:
        """What only the cluster knows: do the names in the rule exist?"""
        bad = {}
        if params["type"] == "group" and params["action"] not in self.groups:
            bad["action"] = "there is no security group of that name"
        if "macro" in params and params["macro"] not in {m.get("macro") for m in self.macros}:
            bad["macro"] = "Proxmox has no macro of that name"
        for k in ("source", "dest"):
            v = params.get(k)
            if v and REF_RE.fullmatch(v) and (len(v.removeprefix("+")) > 64 or not self.reference(v, ("alias",) if v[0] != "+" else ("ipset",))):
                bad[k] = f"{self.may_name_no} alias or IP set like that"
        if "iface" in params and params["iface"] not in self.nets:
            bad["iface"] = "this guest has no such network interface"
        if old and old.get("icmp-type") is not None and params.get("proto") not in ("icmp", "ipv6-icmp"):
            bad["proto"] = "this rule has an ICMP type, which stays: keep its protocol, or delete the rule and add a new one"
        return bad


def bare_uses(kind: str, name: str, rules: list[dict], entries: dict[str, list[dict]] | None = None) -> list[dict]:
    """Which of these rules and IP sets name an alias or IP set without a scope, as `used_by`. name: in lower case."""
    form = f"+{name}" if kind == "ipset" else name

    def names(v: Any) -> bool:
        return isinstance(v, str) and any(p.strip().lower() == form for p in v.split(","))
    return [{"rule": i} for i, r in enumerate(rules) if names(r.get("source")) or names(r.get("dest"))] + [
        {"ipset": s, "cidr": e["cidr"]} for s, rows in (entries or {}).items() for e in rows if names(e.get("cidr"))]


@dataclass
class Plan:
    """What a write will do: `apply` makes the one Proxmox call."""
    apply: Callable[[Any, Any, pve_ops.At], Awaitable[None]]  # (ops, record, at)
    options: dict  # the guest's as they are afterwards
    rules: list[dict]
    digest: str | None  # of the list or the options that change, before the write; and the one in a later read (`_now`)
    watch: Callable[["Fresh"], str | None]
    fields: dict[str, str] = field(default_factory=dict)  # Proxmox's parameter → ours, where they differ
    asks_guest: bool = False  # the guest's name is typed when nothing comes in any more
    own_name: str | None = None  # this name is typed, always
    confirm: str | None = None
    sends_digest: bool = True  # Proxmox compares the digest too
    aliases: list[dict] | None = None  # the guest's as they are afterwards; None: they do not change
    entries: dict[str, list[dict]] | None = None  # IP set → entries, the same


UNLISTED = "?"  # no digest is this


def _now(rows: list[dict] | None) -> str | None:
    """The digest of a list as it is now; None: empty. A list that is gone, or that has rows and no digest, is not the one from before."""
    return None if rows == [] else fwstate.rows_digest(rows) or UNLISTED


def _closes(inbound: dict) -> str:
    """The words of 409 `confirm_needed`. While nothing filters, or that cannot be told, everything may still arrive: then they say when it ends."""
    why, left = inbound["why"], inbound["unfiltered_nics"]
    later = any(c in why for c in ("cluster_off", "nic_off", "unknown"))
    said = "Once its firewall filters, the guest accepts no new inbound connection" if later else "After this change the guest accepts no new inbound connection"
    if left:  # `nic_off`: there is no filtered NIC to speak of
        said += f"{'' if 'nic_off' in why else ' on its filtered NICs'} (not filtered: {', '.join(left)})"
    return f"{said}. Type the guest's name to confirm."


# ---- one function per route: fresh facts and the body → a plan. Refusals are raised. ----

def plan_options(f: Fresh, b: Options, _: dict) -> Plan:
    if fwstate.text(f.options.get("digest")) != b.digest:
        raise changed(f.its)
    values = {k: v for k, v in b.set.model_dump().items() if v is not None}
    after = {k: v for k, v in {**f.options, **values}.items() if k not in b.unset}
    return Plan(lambda ops, rec, at: pve_ops.fw_options_set(ops, rec, at, values, b.unset, b.digest), after, f.rules,
                b.digest, lambda now: fwstate.text(now.options.get("digest")), asks_guest=True, confirm=b.confirm)


def _rules_digest(now: Fresh) -> str | None:
    return _now(now.rules)


def _checked(f: Fresh, rule: Rule, old: dict | None = None) -> tuple[dict, dict]:
    """(what is sent, the rule as Proxmox then holds it)"""
    params, _ = rule_params(rule)
    bad = f.rule_problems(params, old)
    if bad:
        raise invalid(bad)
    kept = {"icmp-type": old["icmp-type"]} if old and old.get("icmp-type") is not None else {}
    return params, {**kept, **params}


def plan_rule_add(f: Fresh, b: RuleAdd, _: dict) -> Plan:
    f.seen(f.rules, b.digest)
    params, row = _checked(f, b.rule)
    f.not_twice(row)
    return Plan(lambda ops, rec, at: pve_ops.fw_rule_add(ops, rec, at, params), f.options, [row, *f.rules], b.digest, _rules_digest, asks_guest=True,
                confirm=b.confirm, sends_digest=False)


def plan_rule_edit(f: Fresh, b: RuleEdit, at_: dict) -> Plan:
    pos = at_["pos"]
    params, row = _checked(f, b.rule, f.rule(pos, b.digest))
    return Plan(lambda ops, rec, at: pve_ops.fw_rule_edit(ops, rec, at, pos, params, b.digest), f.options, [*f.rules[:pos], row, *f.rules[pos + 1:]],
                b.digest, _rules_digest, asks_guest=True, confirm=b.confirm)


def plan_rule_move(f: Fresh, b: RuleMove, at_: dict) -> Plan:
    pos = at_["pos"]
    row = f.rule(pos, b.digest)
    if not 0 <= b.to < len(f.rules) or b.to == pos:
        raise invalid({"to": f"another position, from 0 to {len(f.rules) - 1}"})
    rest = [*f.rules[:pos], *f.rules[pos + 1:]]
    moveto = b.to if b.to < pos else b.to + 1  # Proxmox: before the rule that is there now
    return Plan(lambda ops, rec, at: pve_ops.fw_rule_move(ops, rec, at, pos, moveto, b.digest), f.options, [*rest[:b.to], row, *rest[b.to:]],
                b.digest, _rules_digest, {"moveto": "to"}, asks_guest=True, confirm=b.confirm)


def plan_rule_delete(f: Fresh, b: RuleDelete, at_: dict) -> Plan:
    pos = at_["pos"]
    f.rule(pos, b.digest)
    return Plan(lambda ops, rec, at: pve_ops.fw_rule_delete(ops, rec, at, pos, b.digest), f.options, [*f.rules[:pos], *f.rules[pos + 1:]],
                b.digest, _rules_digest, asks_guest=True, confirm=b.confirm)


def plan_alias_add(f: Fresh, b: AliasAdd, _: dict) -> Plan:
    f.seen(f.aliases, b.digest)
    f.free(f.aliases, b.name, "name")
    _of_an_ip_filter(f, b.name, ["name"])
    f.means_the_clusters(b.name)
    return Plan(lambda ops, rec, at: pve_ops.fw_alias_add(ops, rec, at, b.name, b.cidr, b.comment), f.options, f.rules, b.digest, _aliases_digest, sends_digest=False,
                asks_guest=True, confirm=b.confirm, aliases=fwuse.aliases_after("alias_add", f.aliases, None, b))


def _aliases_digest(now: Fresh) -> str | None:
    return _now(now.aliases)


def _of_an_ip_filter(f: Fresh, name: str, params: list[str]) -> None:
    """400 `invalid` for these parameters when an entry of an IP set `ipfilter-net<n>` names the alias: they would change that filter.
    Also for a name the guest has no alias of yet: the entry `office` means the cluster's alias until the guest has its own."""
    used = [u for u in f.used_by("alias", name) if "ipset" in u and IPFILTER_RE.fullmatch(u["ipset"])]
    if used and params:
        used.sort(key=lambda u: (u["ipset"], u.get("vmid", 0)))
        sets = dict.fromkeys(f.place([u]).removeprefix("IP set ") for u in used)
        nets = ", ".join(dict.fromkeys(f"net{IPFILTER_RE.fullmatch(u['ipset'])[1]}" for u in used))
        text = f"reserved by Proxmox: {', '.join(sets)} names this alias and limits the addresses {nets} may send from; change it in Proxmox"
        raise invalid({p: text for p in params})


def _same_address(old: Any, new: str) -> bool:
    try:
        return old == new or fwguard.plain(fwguard.network(old)) == new
    except ValueError:
        return False


def plan_alias_edit(f: Fresh, b: AliasEdit, at_: dict) -> Plan:
    f.seen(f.aliases, b.digest)
    old = f.named(f.aliases, at_["name"], "alias")
    name = old["name"]
    rename = b.rename if b.rename and b.rename != name.lower() else None
    _of_an_ip_filter(f, name, ([] if _same_address(old.get("cidr"), b.cidr) else ["cidr"]) + (["rename"] if rename else []))
    if rename:
        f.free(f.aliases, rename, "rename")
        _of_an_ip_filter(f, rename, ["rename"])
        f.unused("alias", name)  # Proxmox does not change the rules that name it: they would stop to filter
    f.one_version(name, old.get("cidr"), b.cidr)
    if rename:
        f.means_the_clusters(rename)
    return Plan(lambda ops, rec, at: pve_ops.fw_alias_edit(ops, rec, at, name, b.cidr, b.comment, rename, b.digest), f.options, f.rules,
                b.digest, _aliases_digest, {"name": "rename"} if rename else {}, asks_guest=True, confirm=b.confirm, aliases=fwuse.aliases_after("alias_edit", f.aliases, name, b))


def plan_alias_delete(f: Fresh, b: NamedDelete, at_: dict) -> Plan:
    f.seen(f.aliases, b.digest)
    name = f.named(f.aliases, at_["name"], "alias")["name"]
    _of_an_ip_filter(f, name, ["name"])
    f.unused("alias", name)
    return Plan(lambda ops, rec, at: pve_ops.fw_alias_delete(ops, rec, at, name, b.digest), f.options, f.rules, b.digest, _aliases_digest,
                own_name=name, confirm=b.confirm)


def _ipsets_digest(now: Fresh) -> str | None:
    return _now(now.ipsets)


def _entries_digest(name: str) -> Callable[[Fresh], str | None]:
    return lambda now: _now(now.entries.get(name))


def plan_ipset_add(f: Fresh, b: IpsetAdd, _: dict) -> Plan:
    f.seen(f.ipsets, b.digest)
    f.free(f.ipsets, b.name, "name")
    f.set_takes_no_place(b.name)
    return Plan(lambda ops, rec, at: pve_ops.fw_ipset_add(ops, rec, at, b.name, b.comment), f.options, f.rules, b.digest, _ipsets_digest, sends_digest=False)


def plan_ipset_edit(f: Fresh, b: IpsetEdit, at_: dict) -> Plan:
    f.seen(f.ipsets, b.digest)
    name = f.named(f.ipsets, at_["name"], "IP set")["name"]
    new = b.rename if b.rename and b.rename != name.lower() else name
    if new != name:
        f.free(f.ipsets, new, "rename")
        f.unused("ipset", name)
        f.set_takes_no_place(new)
    return Plan(lambda ops, rec, at: pve_ops.fw_ipset_edit(ops, rec, at, name, new, b.comment, b.digest), f.options, f.rules, b.digest,
                _ipsets_digest, {"name": "rename"}, asks_guest=True, confirm=b.confirm, entries={new if s == name else s: rows for s, rows in f.entries.items()})


def plan_ipset_delete(f: Fresh, b: NamedDelete, at_: dict) -> Plan:
    f.seen(f.ipsets, b.digest)
    name = f.named(f.ipsets, at_["name"], "IP set")["name"]
    f.unused("ipset", name)
    if f.entries[name]:
        raise WriteRefused(409, "not_empty", f"This IP set still has {len(f.entries[name])} entries: remove them first", entries=len(f.entries[name]))
    return Plan(lambda ops, rec, at: pve_ops.fw_ipset_delete(ops, rec, at, name), f.options, f.rules, b.digest, _ipsets_digest, own_name=name, confirm=b.confirm,
                sends_digest=False)


def plan_entry_add(f: Fresh, b: EntryAdd, at_: dict) -> Plan:
    name = f.named(f.ipsets, at_["name"], "IP set")["name"]
    f.seen(f.entries[name], b.digest)
    if REF_RE.fullmatch(b.cidr) and not f.reference(b.cidr, ("alias",)):
        raise invalid({"cidr": f"{f.may_name_no} alias like that"})
    if any(e.get("cidr") == b.cidr for e in f.entries[name]):
        raise invalid({"cidr": "is in this IP set already"})
    return Plan(lambda ops, rec, at: pve_ops.fw_entry_add(ops, rec, at, name, b.cidr, b.nomatch, b.comment), f.options, f.rules, b.digest, _entries_digest(name),
                sends_digest=False, **_entries_after("entry_add", f, name, b))


def _entries_after(op: str, f: Fresh, name: str, b: EntryAdd | EntryEdit | EntryDelete) -> dict:
    return {"asks_guest": True, "confirm": b.confirm, "entries": {**f.entries, name: fwuse.entries_after(op, f.entries[name], b)}}


def _entry_of(f: Fresh, b: EntryEdit | EntryDelete, at_: dict) -> tuple[str, Callable[[Fresh], str | None]]:
    name = f.named(f.ipsets, at_["name"], "IP set")["name"]
    f.seen(f.entries[name], b.digest)
    if not any(e.get("cidr") == b.cidr for e in f.entries[name]):
        raise WriteRefused(404, "not_found", "This IP set has no such entry")
    if not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", b.cidr) or b.cidr == "." or ".." in b.cidr:  # "." and ".." are not names in a path
        raise invalid({"cidr": "Overvisor cannot name this entry to Proxmox: change it in Proxmox"})
    return name, _entries_digest(name)


def plan_entry_edit(f: Fresh, b: EntryEdit, at_: dict) -> Plan:
    name, watch = _entry_of(f, b, at_)
    return Plan(lambda ops, rec, at: pve_ops.fw_entry_edit(ops, rec, at, name, b.cidr, b.nomatch, b.comment, b.digest), f.options, f.rules, b.digest, watch,
                **_entries_after("entry_edit", f, name, b))


def plan_entry_delete(f: Fresh, b: EntryDelete, at_: dict) -> Plan:
    name, watch = _entry_of(f, b, at_)
    return Plan(lambda ops, rec, at: pve_ops.fw_entry_delete(ops, rec, at, name, b.cidr, b.digest), f.options, f.rules, b.digest, watch,
                **_entries_after("entry_delete", f, name, b))


# op (as `check` names it) → (body, plan, what stands in the path)
OPS: dict[str, tuple[type[Body], Callable[[Fresh, Any, dict], Plan], tuple[str, ...]]] = {
    "options": (Options, plan_options, ()),
    "rule_add": (RuleAdd, plan_rule_add, ()),
    "rule_edit": (RuleEdit, plan_rule_edit, ("pos",)),
    "rule_move": (RuleMove, plan_rule_move, ("pos",)),
    "rule_delete": (RuleDelete, plan_rule_delete, ("pos",)),
    "alias_add": (AliasAdd, plan_alias_add, ()),
    "alias_edit": (AliasEdit, plan_alias_edit, ("name",)),
    "alias_delete": (NamedDelete, plan_alias_delete, ("name",)),
    "ipset_add": (IpsetAdd, plan_ipset_add, ()),
    "ipset_edit": (IpsetEdit, plan_ipset_edit, ("name",)),
    "ipset_delete": (NamedDelete, plan_ipset_delete, ("name",)),
    "entry_add": (EntryAdd, plan_entry_add, ("name",)),
    "entry_edit": (EntryEdit, plan_entry_edit, ("name",)),
    "entry_delete": (EntryDelete, plan_entry_delete, ("name",)),
}


# ---- routes ----

@dataclass
class Kit:
    client: Any  # the read token
    helpers: Any  # writes.WriteHelpers
    guard: Guard
    view: fwview.View


class Turns:
    """Writes of one guest wait for each other. A write of the cluster's objects waits for all of them and they for it: it is decided on what every guest
    uses. In the memory of this process only."""

    def __init__(self) -> None:
        self._guests: set[int] = set()
        self._cluster = False
        self._ended = asyncio.Event()

    @asynccontextmanager
    async def take(self, vmid: int | None) -> AsyncIterator[None]:
        """vmid: None for the cluster."""
        while self._cluster or (vmid in self._guests if vmid is not None else self._guests):
            await self._ended.wait()
        if vmid is None:
            self._cluster = True
        else:
            self._guests.add(vmid)
        try:
            yield
        finally:
            if vmid is None:
                self._cluster = False
            else:
                self._guests.discard(vmid)
            ended, self._ended = self._ended, asyncio.Event()
            ended.set()


@dataclass
class Decision:
    """What came of the fresh reads: `plan` may be sent to `to`, unless a name is still to be typed."""
    plan: Plan
    to: pve_ops.At
    facts: dict  # what `check` says beside ok and confirm_needed
    closes: str | None  # 409 `confirm_needed` in words: a guest would be closed, and the name was not typed
    with_409: dict  # what that 409 has beside error and detail
    last: Callable[[], Awaitable[None]] | None = None  # for the cluster: a last look, right before the call, at what it was decided on. It refuses by an exception
    arm: Callable[[Any], None] | None = None  # phase 4: called with the audit's record right before the call, for a change that reaches the nodes
    sent: Callable[[bool | None], None] | None = None  # and after it: saved, not saved, or not known (None)


class Site:
    """One request: a guest's firewall, or the objects of the cluster. `at`: the names and the position from the path."""
    ops: dict[str, tuple[type[Body], Callable[..., Plan], tuple[str, ...]]]
    its: str  # whose firewall, in words
    vmid: int | None
    at: dict

    def target(self) -> dict:
        raise NotImplementedError

    def allowed(self, op: str, body: Body) -> None:
        """400 for what is refused before anything is read."""

    async def standing(self) -> str:
        """The guard's answer as the page showed it, for the attempt line. The one that counts is read afresh, after that line."""
        raise NotImplementedError

    async def decide(self, op: str, body: Body, note: dict) -> Decision:
        """Every read and every refusal. note: for the audit's result line: `guard`, the verdict, and `basis`, what it rests on (fwguard.basis)."""
        raise NotImplementedError

    async def again(self) -> Fresh:
        """The parts that carry a digest, read after a write that Proxmox answered with an error."""
        raise NotImplementedError

    def drop(self) -> None:
        """Forget what the pages read of it."""
        raise NotImplementedError

    async def answer(self) -> dict:
        """What the page shows after the write, read now."""
        raise NotImplementedError


@dataclass
class Shared:
    """What app/fwcluster.py uses of this module's routes."""
    write: Callable[[Request, Identity, Site, str], Awaitable[dict]]
    check: Callable[[Request, Site], Awaitable[dict]]
    check_gate: Callable[[Request], Awaitable[Identity]]
    path: Callable[..., dict]
    rows: Callable[[], Awaitable[list[dict]]]
    need: Callable[..., Awaitable[Any]]
    objects: Callable[[str], Awaitable[dict]]
    turns: Turns


def register(app: FastAPI, k: Kit) -> Shared:
    h, ctx = k.helpers, k.helpers.ctx
    turns = Turns()
    check_limiter = RateLimit(CHECKS_PER_MINUTE, clock=ctx.clock)

    async def check_gate(request: Request) -> Identity:
        """As write_gate, with a budget of its own: a dialog that asks must not use up the changes a person may make."""
        who = h.identity(request)
        origin = request.headers.get("origin")
        if request.headers.get("x-overvisor-intent") != "1":
            raise WriteRefused(403, "csrf", "Missing X-Overvisor-Intent header")
        if origin is not None and origin != ctx.settings.origin:
            raise WriteRefused(403, "csrf", "Cross-origin request refused")
        if not who.is_admin:
            raise WriteRefused(403, "forbidden", "Needs overvisor-admins")
        if ctx.ops is None:
            raise WriteRefused(503, "writes_not_configured", k.guard.no_writes or "Writes not configured")
        if not check_limiter.allow(who.oid):
            raise WriteRefused(429, "rate_limited", "Too many checks in a minute; wait a moment")
        return who

    # ---- fresh reads ----

    async def need(path: str, shape: type = list, name: str | None = None, params: dict | None = None) -> Any:
        """A read without which nothing is decided: a failure is the answer of the route (5xx), and nothing is sent."""
        try:
            got = fwview.shaped(await asyncio.wait_for(k.client.get(path, params), fwview.TIMEOUT), shape, name)
        except asyncio.TimeoutError:
            raise PveUnreachable("a read took too long") from None
        if "data" not in got:
            raise PveHttpError(200)  # an answer, but not one that can be understood
        return got["data"]

    async def fresh_rows() -> list[dict]:
        """The rows of cluster/resources."""
        rows = await h.fresh_resources()
        if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
            raise PveHttpError(200)  # "no such guest" is only for a list that was read
        return rows

    async def the_guest(node: str, vmid: int) -> tuple[str, list[dict]]:
        """(qemu|lxc, the rows of cluster/resources)"""
        rows = await fresh_rows()
        for r in rows:
            if r.get("vmid") == vmid and r.get("type") in ("qemu", "lxc"):
                if r.get("node") != node:
                    raise WriteRefused(409, "moved", f"Guest {vmid} moved to {r.get('node')}", node=str(r.get("node")))
                return r["type"], rows
        raise WriteRefused(404, "not_found", f"No guest {vmid} in the cluster")

    async def objects(base: str) -> dict:
        """The aliases and IP sets below a `…/firewall`."""
        aliases, ipsets = await asyncio.gather(need(f"{base}/aliases", name="name"), need(f"{base}/ipset", name="name"))
        names = [s["name"] for s in ipsets]
        entries = dict(zip(names, await asyncio.gather(*(need(f"{base}/ipset/{n}") for n in names))))
        return {"aliases": aliases, "ipsets": ipsets, "entries": entries}

    async def firewall_of(base: str) -> dict:
        """The parts that carry a digest."""
        options, rules, named = await asyncio.gather(need(f"{base}/options", dict), need(f"{base}/rules"), objects(base))
        return {"options": options, "rules": rules, **named}

    async def read(node: str, kind: str, vmid: int, body: Body) -> Fresh:
        base = f"/nodes/{node}/{kind}/{vmid}"
        rule = getattr(body, "rule", None)
        refs = isinstance(body, EntryAdd) or rule is not None

        async def nothing() -> list:
            return []
        cfg, mine, cluster, groups, node_raw, refs, macros = await asyncio.gather(
            need(f"{base}/config", dict, params={"current": "1"}), firewall_of(f"{base}/firewall"), need("/cluster/firewall/options", dict),
            need("/cluster/firewall/groups", name="group"), k.view.node(node), need(f"{base}/firewall/refs") if refs else nothing(),
            need("/cluster/firewall/macros") if rule is not None and rule.macro else nothing())
        if cfg.get("lock"):
            raise WriteRefused(409, "locked", f"The guest is locked ({fwstate.text(cfg['lock'])}): a task is working on it. Wait until it has ended.")
        names = {g["group"] for g in groups}
        used = {r.get("action") for r in [*mine["rules"], *([{"type": rule.type, "action": rule.action}] if rule else [])] if r.get("type") == "group"}
        used = sorted(names & {u for u in used if isinstance(u, str)})
        group_rules = dict(zip(used, await asyncio.gather(*(need(f"/cluster/firewall/groups/{g}") for g in used))))
        new = getattr(body, "name", None) or getattr(body, "rename", None)
        if new and isinstance(body, (IpsetAdd, IpsetEdit)) and bare_uses("ipset", new, mine["rules"]):
            refs = await need(f"{base}/firewall/refs")
        taken = bool(new) and isinstance(body, (AliasAdd, AliasEdit)) and bool(bare_uses("alias", new, mine["rules"], mine["entries"]))
        others, sets = await named_by([*mine["rules"], *([rule_params(rule)[0]] if rule else [])], [r for rows in group_rules.values() for r in rows], mine, taken)
        return Fresh(kind=kind, name=str(cfg.get("name") or cfg.get("hostname") or f"{'VM' if kind == 'qemu' else 'CT'} {vmid}"),
                     nets={n: v for n, v in cfg.items() if fwstate.NET_RE.fullmatch(n)}, **mine,
                     cluster_on=fwstate.options(cluster, fwstate.CLUSTER_OPTIONS)["values"]["enable"], groups=names, group_rules=group_rules,
                     node=fwstate.node_facts(node_raw, fwstate.Errors()), refs=refs, macros=macros, cluster_aliases=others, cluster_ipsets=sets)

    async def named_by(rules: list[dict], shared: list[dict], mine: dict, aliases_too: bool) -> tuple[list[dict], dict[str, list[dict]]]:
        """The cluster's aliases, and the entries of its IP sets that these rules name: what they stand for decides whether the guest still accepts something.
        Read only when an inbound rule that is on names one, so that no other request waits for them. rules: the guest's; shared: those of its groups."""
        own = {("alias", str(a["name"]).lower()) for a in mine["aliases"]} | {("ipset", n.lower()) for n in mine["entries"]}
        rules = [r for r in rules if fwnames.matters(r)]
        wanted = set().union(*(fwuse.rule_names(r, own) for r in rules), *(fwuse.rule_names(r) for r in shared if fwnames.matters(r)))
        if any("+" in f"{r.get('source')}{r.get('dest')}" for r in rules):  # one of the guest's sets, perhaps, with an alias of the cluster in it
            wanted |= set().union(*(fwuse.names(e.get("cidr"), own) for s, rows in mine["entries"].items() if not IPFILTER_RE.fullmatch(s) for e in rows))
        wanted = {(kind, n) for kind, n in wanted if fwview.NAME_RE.fullmatch(n)}
        if not wanted:
            return await need("/cluster/firewall/aliases") if aliases_too else [], {}

        async def entries() -> dict[str, list[dict]]:
            if not any(kind == "ipset" for kind, _ in wanted):
                return {}
            there = [s["name"] for s in await need("/cluster/firewall/ipset", name="name") if ("ipset", s["name"].lower()) in wanted]
            return dict(zip(there, await asyncio.gather(*(need(f"/cluster/firewall/ipset/{n}") for n in there))))
        return tuple(await asyncio.gather(need("/cluster/firewall/aliases"), entries()))

    async def guarded(node: str, kind: str, vmid: int, resources: list[dict], note: dict) -> None:
        """note: for the audit's result line: `guard`, the verdict, and `basis`, what it rests on (fwguard.basis)."""
        if not k.guard.sources:
            not_whole, facts, backend = None, {"status": None, "addresses": None, "unread": None, "seen": [], "console": None}, None
        else:
            not_whole, facts, raw = await asyncio.gather(k.guard.whole(resources), k.guard.facts(node, kind, vmid, resources), k.view.node(node))
            backend = fwstate.node_facts(raw, fwstate.Errors())["backend"]
        no = k.guard.verdict(not_whole, facts, backend, vmid, resources)
        if no is None or no["check"] == "backend_unverified":  # the guest that carries Overvisor is named before what the container is
            if other := await k.guard.unmanaged(node, kind, vmid):
                note["guard"] = "not_managed"
                raise WriteRefused(409, "not_managed", other["no"]["reason"], blocks=other["blocks"])
        note["guard"] = no["check"] if no else "passes"
        rests_on = fwguard.basis(no, facts["status"], facts["addresses"], k.guard.stated(facts, vmid, resources))
        if rests_on:
            note["basis"] = rests_on
        if no:
            raise WriteRefused(409, "lockout_guard", f"{no['reason']} {no['fix']}", **no)

    async def loading(node: str, vmid: int, resources: list[dict], f: Fresh, note: dict) -> Callable[[dict, list[dict], bool], None]:
        """409 `backend_unverified` while the node cannot load its firewall files, or when that cannot be told: a change does not take effect there. What is
        returned asks the same about the guest's options and rules after the change. With the cluster's firewall off nothing is loaded, and nothing is read."""
        def refuse(no: dict | None) -> None:
            if no:
                note["guard"] = no["check"]
                raise WriteRefused(409, "lockout_guard", f"{no['reason']} {no['fix']}", **no)
        if f.cluster_on is False:
            return lambda options, rules, after: None
        shared, others, unread = await k.view.beside(node, resources, vmid)
        unread += [f"the rules of {node}"] if f.node["rules"] is None else []
        if unread:
            refuse(fwguard.refusal("backend_unverified", f"It cannot be told whether {node} would load this change. Not read: {fwuse.listed(unread)}.",
                                   f"Check that in Proxmox and try again, or change {GUESTS} in Proxmox."))
        files = replace(fwstate.node_files(shared, {"node": node}, others), cluster_on=f.cluster_on, host_on=f.node["host_enabled"], host=f.node["rules"])
        try:
            nic_rows = fwstate.nics(f.nets)
        except ValueError:
            nic_rows = None

        def loads(options: dict, rules: list[dict], after: bool) -> None:
            mine = fwload.Guest(vmid, rules, [], fwstate.options(options, fwstate.GUEST_OPTIONS)["values"]["enable"], nic_rows)
            refuse(fwguard.not_loaded(node, fwload.faults(replace(files, guests=[*files.guests, mine]), f.node["backend"], after), after))
        return loads

    class GuestSite(Site):
        ops = OPS
        its = GUESTS

        def __init__(self, node: str, vmid: str, at: dict):
            self.node, self.vmid = h.path_vm(node, vmid)
            self.at = at
            self.kind = ""  # known when `decide` has found the guest

        def target(self) -> dict:
            return {"node": self.node, "vmid": self.vmid, **self.at}

        def allowed(self, op: str, body: Body) -> None:
            not_reserved(op, body, self.at)

        async def standing(self) -> str:
            try:
                no = await k.view.standing(self.node, self.vmid)
            except Exception:  # noqa: BLE001  the guest is gone, or nothing answers: the fresh reads say so in the result line
                return "not known"
            return no["check"] if no else "passes"

        async def decide(self, op: str, body: Body, note: dict) -> Decision:
            """`closes`: the change closes a guest that may have accepted something: both sides from the one read `f`."""
            kind, resources = await the_guest(self.node, self.vmid)
            await guarded(self.node, kind, self.vmid, resources, note)
            f = await read(self.node, kind, self.vmid, body)
            loads = await loading(self.node, self.vmid, resources, f, note)
            loads(f.options, f.rules, False)
            p = OPS[op][1](f, body, self.at)
            loads(p.options, p.rules, True)
            try:
                nic_rows = fwstate.nics(f.nets)
            except ValueError:
                nic_rows = None
            v = fwnames.verdict(*f.inbound(p), f.node, nic_rows)
            inbound, open_ = v.inbound, False
            if p.asks_guest and v.asked:
                p.own_name, open_ = f.name, p.confirm != f.name
            facts = {"was_closed": v.was_closed, "inbound_after": inbound}
            self.kind = kind
            return Decision(p, (self.node, kind, self.vmid), facts, _closes(inbound) if open_ else None, facts)

        async def again(self) -> Fresh:
            mine = await firewall_of(f"/nodes/{self.node}/{self.kind}/{self.vmid}/firewall")
            return Fresh(kind="", name="", nets={}, cluster_on=None, groups=set(), group_rules={}, node={}, **mine)

        def drop(self) -> None:
            ctx.cache.invalidate(lambda key: key.startswith("fw:") or (key.startswith("vm:") and key.endswith(f":{self.vmid}")))

        async def answer(self) -> dict:
            try:
                return {"firewall": {**await k.view.fresh(self.node, self.kind, self.vmid), "writable": True, "write_blocked": None}}
            except PveError:
                return {"firewall": None}  # it is saved; only the look at it failed

    async def refused_by_proxmox(e: PveWriteRefused, p: Plan, site: Site) -> Exception:
        """Proxmox's words of a stale digest are 409 `changed`. A 4xx has saved nothing: where a digest was sent and Proxmox holds another one, that
        is why. After any other status the write may be saved: only when the digest is still the one from before is it a refusal, else the
        outcome is not known. A refusal goes on with Proxmox's words, its parameters under our names."""
        if STALE in e.message:
            return changed(site.its)
        refused = 400 <= e.status < 500
        if not refused or p.sends_digest:
            moved = None  # not read
            try:
                moved = p.watch(await site.again()) != p.digest
            except PveError:
                pass
            if refused and moved:
                return changed(site.its)
            if not refused and moved is not False:
                words = e.message.strip().removesuffix(".")
                found = "is not what it was before" if moved else "could not be read again"
                return PveWriteUncertain("the outcome is not known", e.status, f"Proxmox answered {e.status}{f' ({words})' if words else ''}, and {site.its} "
                                         f"{found}. It is not known whether this change was saved. {AGAIN}")
        names = {"icmp-type": "icmp_type", **p.fields}
        return PveWriteRefused(e.status, e.message, {names.get(n, n): t for n, t in e.errors.items()})

    async def json_of(request: Request) -> Any:
        try:
            return await request.json()
        except ValueError:
            raise invalid({"body": "not JSON"}) from None

    def in_path(**where: Any) -> dict:
        """The names and the position from a path, or 400."""
        for kind, value in where.items():
            pattern, what = {"pos": (POS_RE, "a rule's position is a number"), "group": (GROUP_RE, "not a name of a security group")}.get(
                kind, (fwview.NAME_RE, "not a name of an alias or IP set"))
            if not (isinstance(value, str) and pattern.fullmatch(value)):
                raise WriteRefused(400, "bad_request", what)
        return {kind: int(v) if kind == "pos" else v for kind, v in where.items()}

    async def write(request: Request, who: Identity, site: Site, op: str) -> dict:
        body = parse(site.ops[op][0], await json_of(request))
        site.allowed(op, body)
        note = {"guard": "not reached"}  # in the result line, whatever comes of it

        async def run(rec):
            d = await site.decide(op, body, note)
            p = d.plan
            if d.closes:
                raise WriteRefused(409, "confirm_needed", d.closes, **d.with_409)
            if p.own_name is not None and p.confirm != p.own_name:
                raise WriteRefused(409, "confirm_mismatch", f"Type the name ({p.own_name}) to confirm")
            if d.last:
                await d.last()
            if d.arm:
                d.arm(rec)
            saved = None
            try:
                await call(rec, d, p)
                saved = True
            except PveWriteUncertain:
                raise
            except (WriteRefused, PveWriteRefused, PveUnauthorized, PveUnreachable):
                saved = False
                raise
            finally:
                if d.sent:
                    d.sent(saved)
            return 200, {"ok": True}

        async def call(rec, d: Decision, p: Plan) -> None:
            try:
                await p.apply(ctx.ops, rec, d.to)
            except PveWriteRefused as e:
                if e.status in NOT_KNOWN:  # before any digest: a saved write has changed it, and that is not `changed`
                    raise PveWriteUncertain("the outcome is not known", e.status, f"Proxmox answered {e.status}: it is not known whether the change was saved. {AGAIN}") from None
                raise await refused_by_proxmox(e, p, site) from None
            except PveWriteUncertain as e:  # a firewall write has no task to look at
                raise PveWriteUncertain(str(e), None, f"The request reached Proxmox but no answer came back: it is not known whether the change was saved. {AGAIN}") from None

        async with turns.take(site.vmid):
            params = {**body.model_dump(exclude_none=True), "guard": await site.standing()}
            try:
                await h.audited(request, who, site.target(), params, run, vmid=site.vmid, extra=note)
            finally:  # also after a refusal: what the page shows may be what is out of date
                site.drop()
        return {"ok": True, **await site.answer()}

    async def check(request: Request, site: Site) -> dict:
        """{op, …the route's body} and, where the route has them in its path, `group`, `pos` or `name`. Every refusal of the write is a refusal
        here, except the typed name: `confirm_needed` says whether it is still missing."""
        raw = await json_of(request)
        op = raw.pop("op", None) if isinstance(raw, dict) else None
        if not isinstance(op, str) or op not in site.ops:
            raise invalid({"op": f"one of {', '.join(site.ops)}"})
        model, _, where = site.ops[op]
        given = {name: raw.pop(name, None) for name in where}
        site.at = in_path(**{name: str(v) if name == "pos" and type(v) is int else v for name, v in given.items()})
        body = parse(model, raw)
        site.allowed(op, body)
        try:
            d = await site.decide(op, body, {})
        except WriteRefused as e:
            if e.error == "changed":
                site.drop()  # the page looks again now, and must not see the old state
            raise
        p = d.plan
        return {"ok": True, "confirm_needed": d.closes is not None or (p.own_name is not None and p.confirm != p.own_name), **d.facts}

    async def write_guest(request: Request, who: Identity, node: str, vmid: str, op: str, **where: str) -> dict:
        site = GuestSite(node, vmid, {})
        site.at = in_path(**where)
        return await write(request, who, site, op)

    base = "/api/v1/vms/{node}/{vmid}/firewall"

    @app.put(f"{base}/options")
    async def fw_options(request: Request, node: str, vmid: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "options")

    @app.post(f"{base}/rules")
    async def fw_rule_add(request: Request, node: str, vmid: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "rule_add")

    @app.put(base + "/rules/{pos}")
    async def fw_rule_edit(request: Request, node: str, vmid: str, pos: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "rule_edit", pos=pos)

    @app.post(base + "/rules/{pos}/move")
    async def fw_rule_move(request: Request, node: str, vmid: str, pos: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "rule_move", pos=pos)

    @app.delete(base + "/rules/{pos}")
    async def fw_rule_delete(request: Request, node: str, vmid: str, pos: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "rule_delete", pos=pos)

    @app.post(f"{base}/aliases")
    async def fw_alias_add(request: Request, node: str, vmid: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "alias_add")

    @app.put(base + "/aliases/{name}")
    async def fw_alias_edit(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "alias_edit", name=name)

    @app.delete(base + "/aliases/{name}")
    async def fw_alias_delete(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "alias_delete", name=name)

    @app.post(f"{base}/ipsets")
    async def fw_ipset_add(request: Request, node: str, vmid: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "ipset_add")

    @app.put(base + "/ipsets/{name}")
    async def fw_ipset_edit(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "ipset_edit", name=name)

    @app.delete(base + "/ipsets/{name}")
    async def fw_ipset_delete(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "ipset_delete", name=name)

    @app.post(base + "/ipsets/{name}/entries")
    async def fw_entry_add(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "entry_add", name=name)

    @app.put(base + "/ipsets/{name}/entries")
    async def fw_entry_edit(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "entry_edit", name=name)

    @app.delete(base + "/ipsets/{name}/entries")
    async def fw_entry_delete(request: Request, node: str, vmid: str, name: str, who: Identity = Depends(h.write_gate)):
        return await write_guest(request, who, node, vmid, "entry_delete", name=name)

    @app.post(f"{base}/check")
    async def fw_check(request: Request, node: str, vmid: str, who: Identity = Depends(check_gate)):
        return await check(request, GuestSite(node, vmid, {}))

    return Shared(write=write, check=check, check_gate=check_gate, path=in_path, rows=fresh_rows, need=need, objects=objects, turns=turns)
