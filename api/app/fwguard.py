# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: may Overvisor change this guest's firewall, or an object of the cluster that guests use? Pure: facts in, a verdict out, no I/O
(app/fwwrite.py reads).

- `check6`: check 6 of the lockout guard: never the guest that carries this
  Overvisor. Blocked and "cannot tell" are both a refusal; there is no way around it. `basis`: what its answer rests on.
- `whole`: the precondition: the cluster is quorate and every node of it is online.
- `unverified`: for a change of the cluster's objects: every node uses iptables, in a version this release was checked against.
- `not_loaded`: a node whose firewall files have a fault applies no change (app/fwload.py).
- `inbound_after`: does the guest still accept any new inbound connection after a change? If not, the guest's name is typed, but when
  `was_closed`: it surely accepted none before.
- `network`, `plain`, `addresses`: addresses in one strict form, for the guard, for clusters.json and for the values of a rule.

`addresses` is not app/ips.py's `interfaces`: that one is for showing, so it drops what it cannot read, everything on `lo`, and
whatever is past its limits. Here an address that is dropped could be the one that matters, so all of it counts or none.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from . import fwload, fwstate

NETWORK_RE = re.compile(r"^[0-9A-Fa-f.:]{2,45}(?:/[0-9]{1,3})?\Z")
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z")
MAX_ADDRESSES = 4096  # more than that is no answer
Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


# ---- addresses ----

def network(text: Any) -> Network:
    """One address or network, IPv4 or IPv6. ValueError with a sentence that does not repeat the value."""
    if not isinstance(text, str) or not NETWORK_RE.fullmatch(text):
        raise ValueError("an IP address or network, like 10.20.0.5 or 10.20.0.0/24")
    try:
        n = ipaddress.ip_network(text, strict=False)
        exact = ipaddress.ip_interface(text).ip == n.network_address
    except ValueError:
        raise ValueError("an IP address or network, like 10.20.0.5 or 10.20.0.0/24") from None
    if not exact:
        raise ValueError("a network starts at its first address, like 10.20.0.0/24")
    if n.version == 6 and n.network_address.ipv4_mapped is not None:
        raise ValueError("write an IPv4 address as IPv4")
    return n


def plain(n: Network) -> str:
    """The text Proxmox gets: a single address without its prefix."""
    return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)


def _address(text: Any) -> Address:
    if not isinstance(text, str):
        raise ValueError("not text")
    ip = ipaddress.ip_address(text.split("/", 1)[0].split("%", 1)[0])  # a container's inet has a prefix; Windows adds %5
    return ip.ipv4_mapped or ip if ip.version == 6 else ip


def addresses(answer: Any) -> tuple[list[str] | None, str | None]:
    """The addresses in the answer of a VM's guest agent ({result: [interface]}) or of a container's `interfaces` ([interface]):
    (addresses, None), or (None, why not). Loopback addresses are left out. The guest agent leaves the list out for an interface without
    addresses; a container's row always has one (reference), and `inet` holds only one address: without it, others may be hidden."""
    vm = isinstance(answer, dict)
    rows = answer.get("result") if vm else answer
    if not isinstance(rows, list):
        return None, "the answer makes no sense"
    found: list[Address] = []
    try:
        for row in rows:
            listed = row.get("ip-addresses")
            if not (isinstance(listed, list) or (vm and listed is None)):
                raise ValueError("no list")
            texts = [a["ip-address"] for a in listed or []] + [row[k] for k in ("inet", "inet6") if row.get(k) is not None]
            found += [_address(t) for t in texts]
            if len(found) > MAX_ADDRESSES:
                return None, f"more than {MAX_ADDRESSES} addresses"
    except (ValueError, KeyError, TypeError, AttributeError):
        return None, "the answer makes no sense"
    found = [a for a in dict.fromkeys(found) if not a.is_loopback]
    if all(a.is_link_local or a.is_unspecified for a in found):
        return None, "it reports no address"
    return [str(a) for a in found], None


def seen(answer: Any) -> list[str]:
    """Every address that can be read in an answer which `addresses` could not read as a whole. For finding Overvisor's own among them, never
    for saying that it is not there."""
    found: dict[str, None] = {}
    todo = [answer]
    while todo:
        x = todo.pop()
        if isinstance(x, list):
            todo += x
        elif isinstance(x, dict):
            todo += x.values()
            for k in ("ip-address", "inet", "inet6"):
                try:
                    a = _address(x.get(k))
                except ValueError:
                    continue
                if not a.is_loopback:
                    found[str(a)] = None
    return list(found)


# ---- the guard's answers ----

CLUSTER_STATE = "Check the cluster's state in Proxmox, then try again."
GUESTS = "this guest's firewall"  # what is to be changed, in a `fix`; for an object of the cluster it is IT
IT = "it"


def refusal(check: str, reason: str, fix: str) -> dict:
    return {"check": check, "reason": reason, "fix": fix}


def not_managed(vmid: int, blocks: list[dict]) -> dict:
    """LXC-01, rule 2, for the page: `blocks` are app/lxcpolicy.py's reasons, or none when the config could not be read."""
    if blocks:
        return refusal("not_managed", f"Overvisor does not change container {vmid}. " + " ".join(b["text"] for b in blocks), f"Change {GUESTS} in Proxmox.")
    return refusal("not_managed", f"Overvisor cannot tell whether it may change container {vmid}: its config could not be read.",
                   f"Try again in a moment, or change {GUESTS} in Proxmox.")


def _contradiction(cluster: list[dict], names: list[str], resources: list[dict]) -> dict | None:
    """What is wrong with an answer that contradicts itself or the other one, in words that name it. The count comes first: a list that is not
    complete does not say that a node was removed. None: nothing to name, or a name or number that is none, which is not repeated."""
    count = next((str(r["nodes"]) for r in cluster if "nodes" in r and str(r["nodes"]) != str(len(names))), None)
    if count is not None:
        if not re.fullmatch(r"0|[1-9][0-9]{0,3}", count):
            return None
        n = len(names)
        return refusal("cluster_not_whole", f"Proxmox says that the cluster has {count} node{'' if count == '1' else 's'}, but lists {n}{' of them' if n < int(count) else ''}.", CLUSTER_STATE)
    left = [r for r in resources if r.get("node") not in names and isinstance(r.get("node"), str) and NODE_RE.fullmatch(r["node"])]
    guests = [r for r in left if r.get("type") in ("qemu", "lxc") and type(r.get("vmid")) is int and r["vmid"] > 0]
    nodes = [r["node"] for r in left if r.get("type") == "node"]
    if guests:
        first = min(guests, key=lambda r: (r["vmid"], r["node"]))
        what, node = f"guest {first['vmid']} on {first['node']}", first["node"]
    elif nodes:
        node = min(nodes)
        what = f"the node {node}"
    else:
        listed = {r["node"] for r in resources if r.get("type") == "node" and isinstance(r.get("node"), str)}
        unlisted = min((n for n in names if n not in listed and NODE_RE.fullmatch(n)), default=None)
        return unlisted and refusal("cluster_not_whole", f"The cluster has the node {unlisted}, but Proxmox does not list it with the nodes and guests.",
                                    "If it has just joined, wait a moment and try again. Else check the cluster's state in Proxmox.")
    return refusal("cluster_not_whole", f"Proxmox lists {what}, but the cluster has no node of that name.",
                   f"If {node} was removed from the cluster, its guests' files are still in /etc/pve/nodes/{node}: in Proxmox, move them to another node or delete "
                   f"them. If {node} has just joined, wait a moment and try again.")


def whole(status: Any, resources: Any, what: str = GUESTS) -> dict | None:
    """None: the cluster is quorate and every node is online. Else, also when that cannot be told, {check, reason, fix}.

    status: the answer of cluster/status, None when it could not be read; resources: that of cluster/resources. A node is offline when
    one of the two says so. A node that is in no cluster has no row `cluster`. An answer that contradicts itself or the other one was not
    read: `nodes` is not the number of node rows, a name comes twice, or a node or a guest is on a node that has no row, or a node of
    cluster/status has none in cluster/resources (`_contradiction`)."""
    named = None
    try:
        cluster = [r for r in status if r["type"] == "cluster"]
        names = [r["name"] for r in status if r["type"] == "node"]
        up = {r["name"]: fwstate.flag(r.get("online")) for r in status if r["type"] == "node"}
        quorate = fwstate.flag(cluster[0].get("quorate")) if len(cluster) == 1 else True if not cluster and len(up) == 1 else None
        if not up or not all(isinstance(n, str) for n in up) or None in (quorate, *up.values()):
            raise ValueError("cannot tell")
        if len(up) != len(names):
            raise ValueError("a node comes twice")
        named = _contradiction(cluster, names, resources)
        if any("nodes" in r and str(r["nodes"]) != str(len(names)) for r in cluster):
            raise ValueError("it contradicts itself")
        if any(r.get("node") not in up for r in resources if r.get("type") in ("node", "qemu", "lxc")):
            raise ValueError("the two contradict each other")
        if not up.keys() <= {r.get("node") for r in resources if r.get("type") == "node"}:
            raise ValueError("a node that the other list does not have")
        offline = {n for n, on in up.items() if not on} | {str(r.get("node")) for r in resources if r.get("type") == "node" and r.get("status") != "online"}
    except (ValueError, KeyError, TypeError, AttributeError):
        return named or refusal("cluster_not_whole", "It could not be read whether the cluster is quorate and every node is online.", CLUSTER_STATE)
    if quorate and not offline:
        return None
    fix = f"Bring every node back online and try again, or change {what} in Proxmox." if quorate else "Bring every node back online, then try again."
    reason = " ".join(([] if quorate else ["The cluster is not quorate."]) + ([f"Offline: {', '.join(sorted(offline))}."] if offline else []))
    return refusal("cluster_not_whole", reason, fix)  # without a quorum Proxmox cannot save a change either


OUTSIDE = "outside"


@dataclass(frozen=True)
class Silence:
    """A container that gave no answer in time, or that is not asked because it gave none before (app/ctstate.py)."""
    task: str | None  # the running task that holds it, in words; None: not known

    @property
    def why(self) -> str:
        return f"a running task holds it ({self.task})" if self.task else "Proxmox gives no answer about it now"

    @property
    def wait(self) -> str:
        return "Wait until the task has ended, then try again" if self.task else "Try again in a moment"


@dataclass(frozen=True)
class Stated:
    """The admin has said where Overvisor runs (`console_guest` in clusters.json), and what is needed to use that."""
    guest: int | str  # a guest's number, or OUTSIDE: on no guest of this cluster
    vmid: int  # of the guest to be changed
    guests: set[int] | None  # the numbers of the cluster's guests; None: not read
    seen: list[str]  # what could be read of an answer that is no answer as a whole
    status: str | None = None  # of the stated guest, read now; None: not read. Of a VM that is paused, its `qmpstatus` (fwwrite.Guard._console)
    template: bool = False  # it is one
    silent: Silence | None = None  # the stated guest is a container that is silent: why `status` is None

    def wrong(self, silence: str = "console_guest_missing") -> dict | None:
        """The refusal when Overvisor cannot be running on the stated guest, or when that cannot be told. Else None. silence: the check that
        refuses when the stated guest is a container that is silent."""
        if self.guest == OUTSIDE:
            return None
        says, fix = f"clusters.json says that Overvisor runs on guest {self.guest}, but", "Correct firewall_guard.console_guest for this cluster in clusters.json, then restart the API."
        if self.guests is None or self.guest not in self.guests:
            return refusal("console_guest_missing", f"{says} this cluster has no guest with that number.", fix)
        if self.template:
            return refusal("console_guest_missing", f"{says} that guest is a template.", fix)
        if self.status == "stopped":
            return refusal("console_guest_missing", f"{says} that guest is stopped.", fix)
        if self.status is not None and self.status != "running":
            return refusal("console_guest_missing", f"{says} that guest does not run now: its state is {self.status}.", fix)
        if self.status is None and self.silent:
            return refusal(silence, f"{says} it could not be read whether that guest runs: {self.silent.why}.",
                           f"{self.silent.wait}. If Overvisor does not run on it: {fix[0].lower()}{fix[1:]}")
        if self.status is None:
            return refusal("console_guest_missing", f"{says} it could not be read whether that guest runs.", f"Check guest {self.guest} in Proxmox and try again. If Overvisor does not run on it: {fix[0].lower()}{fix[1:]}")
        return None


def not_told(sources: tuple[Network, ...], stated: Stated | None, silence: str = "console_guest_missing") -> dict | None:
    """The refusal of every change in the cluster while the guard is not set up, or while what the admin stated cannot be right. silence: as in `Stated.wrong`."""
    if not sources:
        return refusal("guard_not_set", "The lockout guard is not set up for this cluster: Overvisor does not know its own addresses.",
                       "Set firewall_guard.console_sources for this cluster in clusters.json, then restart the API.")
    return stated.wrong(silence) if stated else None


def check6(sources: tuple[Network, ...], own: set[Address] | None, status: str | None, found: list[str] | None, unread: str | None,
           backend: str | None, stated: Stated | None = None, what: str = GUESTS, silent: Silence | None = None,
           container: bool = False) -> dict | None:
    """None: this guest's firewall may be changed. Else {check, reason, fix}.

    sources: `console_sources`; own: the source addresses of the API's own connections to the nodes, None when an endpoint is a name;
    status: the guest's fresh status; found, unread: what `addresses` said, or why nothing was read; backend: of the guest's node.
    stated: None without the key. It adds two refusals (a statement that is wrong, `Stated.wrong`; the stated guest) and takes one
    away: a running VM whose addresses cannot be read passes. All the others hold. what: is to be changed, for the `fix`.
    container: this guest is one, and needs no guest agent to be asked. So when its addresses were not read, for whatever reason, nothing can be told, with the
    key or without. silent: it is a container that is silent, for the words."""
    wrong = not_told(sources, stated)
    if wrong:
        return wrong
    in_proxmox = f"Change {what} in Proxmox."
    if stated and stated.guest == stated.vmid:
        return refusal("console_guest", "clusters.json says that Overvisor runs on this guest.", in_proxmox)
    if status != "stopped":
        ips = [ipaddress.ip_address(a) for a in (stated.seen if stated and found is None else found) or []]
        hit = next((a for a in ips if a in (own or ()) or any(a in n for n in sources)), None)
        if hit is not None and stated:
            where = "outside this cluster" if stated.guest == OUTSIDE else f"on guest {stated.guest}"
            return refusal("console_guest", f"This guest has Overvisor's address {hit}, but clusters.json says that Overvisor runs {where}.",
                           f"Correct firewall_guard.console_guest or console_sources for this cluster in clusters.json and restart the API, or change {what} in Proxmox.")
        if hit is not None:
            return refusal("console_guest", f"Overvisor runs on this guest: it has the address {hit}.", in_proxmox)
        if found is None and silent:
            return refusal("console_guest_unknown", f"Overvisor cannot tell whether it runs on this container: {silent.why}, so its addresses could not be read.",
                           f"{silent.wait}, or change {what} in Proxmox.")
        if found is None and container:
            return refusal("console_guest_unknown", f"Overvisor cannot tell whether it runs on this container. Its addresses could not be read: {unread or 'no answer'}.",
                           f"Try again in a moment, or change {what} in Proxmox.")
        if found is None and not stated:
            return refusal("console_guest_unknown", f"Overvisor cannot tell whether it runs on this guest. Its addresses could not be read: {unread or 'no answer'}.",
                           "Start the guest agent in the guest, state where Overvisor runs with firewall_guard.console_guest in clusters.json (docs/CONFIG.md), "
                           f"or change {'its firewall' if what == GUESTS else what} in Proxmox.")
        if own is None:
            return refusal("console_guest_unknown", "Overvisor cannot tell whether it runs on this guest: an endpoint of this cluster is given by name, so its own "
                           "address towards that node is not known.", "Give the endpoints as IP addresses (docs/INSTALL.md), then restart the API.")
        if not own:
            return refusal("console_guest_unknown", "Overvisor cannot tell whether it runs on this guest: it has no route to a node of this cluster.",
                           f"Check the network of the Docker host, or change {what} in Proxmox.")
    if backend != fwstate.IPTABLES:
        what = "uses the nftables firewall" if backend == fwstate.NFTABLES else "has a firewall backend that could not be read"
        return refusal("backend_unverified", f"The guest's node {what}. What that does with a guest's rules was not checked.", in_proxmox)
    return None


CHECKED = {"pve-firewall": "6.0", "proxmox-firewall": "1.2"}  # the versions this release was checked against
VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+~:-]{0,40}\Z")


def _of(answer: Any, package: str) -> list[dict]:
    return [r for r in answer if isinstance(r, dict) and r.get("Package") == package] if isinstance(answer, list) else []


def installed(answer: Any, package: str) -> str | None:
    """The version of a package in the answer of apt/versions; "" when Proxmox says that it is not installed; None: not told. `OldVersion` is the installed one;
    `Version` is the one that would be installed, and differs while an update waits. Both must be versions, else the row makes no sense."""
    rows = _of(answer, package)
    if len(rows) != 1:
        return None
    state, version = rows[0].get("CurrentState"), rows[0].get("OldVersion")
    if state in ("NotInstalled", "ConfigFiles"):
        return ""
    told = all(isinstance(v, str) and VERSION_RE.fullmatch(v) for v in (version, rows[0].get("Version")))
    return version if state == "Installed" and told else None


def unverified(nodes: list[tuple[str, str | None, Any, bool]]) -> dict | None:
    """None: every node filters in a way this release was checked against. nodes: (name, backend, the answer of apt/versions, Proxmox knows no service
    proxmox-firewall there). A node on iptables does not use proxmox-firewall, but may be switched to it: another version of it is refused too."""
    fix = f"Change {IT} in Proxmox."
    for name, backend, answer, no_nftables in sorted(nodes, key=lambda n: n[0]):
        if backend is None:
            return refusal("backend_unverified", f"Which firewall {name} uses could not be read.", fix)
        if backend != fwstate.IPTABLES:
            return refusal("backend_unverified", f"{name} uses the nftables firewall. What that does with a change of the cluster's firewall was not checked.", fix)
        for package, checked in CHECKED.items():
            version = installed(answer, package)
            there = any(r.get("CurrentState") == "Installed" for r in _of(answer, package))  # then the service being unknown does not say that it is not
            if package == "proxmox-firewall" and (version == "" or (version is None and no_nftables and not there)):
                continue
            if not version:
                return refusal("backend_unverified", f"The version of {package} on {name} could not be read.", fix)
            if not version.startswith(f"{checked}."):
                return refusal("backend_unverified", f"{name} has {package} {version}. This version of Overvisor was checked with {checked} only.", fix)
    return None


def not_loaded(node: str, faults: list[fwload.Fault], after: bool = False) -> dict | None:
    """The refusal while a fault keeps the node from loading its firewall files (app/fwload.py): what is saved now does not take effect there. after: the fault is one of
    the files as they would be after the change."""
    if not faults:
        return None
    if after:
        return refusal("backend_unverified", f"After this change {node} would load no change of its firewall any more: {fwload.words(faults)}.", "Repair that in Proxmox first, then try again.")
    return refusal("backend_unverified", f"{node} loads no change of its firewall now: {fwload.words(faults)}.", "Repair that in Proxmox, then try again.")


def basis(no: dict | None, status: str | None, found: list[str] | None, stated: Stated | None) -> str | None:
    """What the answer to "does Overvisor run on this guest?" rests on, for the audit: `stated` (console_guest) or `addresses` (its status and
    addresses). None: `no`, the guard's refusal, is about something else."""
    if no and no["check"] not in ("console_guest", "console_guest_unknown", "console_guest_missing"):
        return None
    if stated and (stated.guest == stated.vmid or (no and no["check"] == "console_guest_missing") or (not no and status != "stopped" and found is None)):
        return "stated"
    return "addresses"


# ---- the inbound verdict ----

CONDITIONS = ("macro", "proto", "source", "dest", "sport", "dport", "icmp-type", "iface")  # with none of them a rule matches everything
ANYWHERE_RE = re.compile(r"/[0.:]+\Z")  # a network of every address: 0.0.0.0/0, ::/0, or with the mask written out


def _everywhere(text: str) -> bool:
    """Are the addresses of a source or destination (addresses, networks and ranges `a-b`) together all of IPv4 or all of IPv6? A part that is
    none of these, like the name of an alias, adds nothing."""
    parts = [p.strip() for p in text.split(",")]
    if any(ANYWHERE_RE.search(p) for p in parts):
        return True
    ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    for p in parts:
        try:
            if "-" in p:
                first, last = (ipaddress.ip_address(x.strip()) for x in p.split("-"))
            else:
                n = ipaddress.ip_network(p, strict=False)
                first, last = n.network_address, n.broadcast_address
        except ValueError:
            continue
        if first.version == last.version:
            ranges[first.version].append((int(first), int(last)))
    for version, bits in ((4, 32), (6, 128)):
        free = 0  # the lowest address that no range so far has
        for first, last in sorted(ranges[version]):
            if first > free:
                break
            free = max(free, last + 1)
        if free == 2 ** bits:
            return True
    return False


def _condition(raw: dict, key: str, nics: list[dict] | None) -> bool:
    """Does the rule have this condition? A source or destination of every address is none, nor is the guest's only NIC. With
    NICs that could not be read (None) every NIC may be the only one."""
    v = raw.get(key)
    if v in (None, ""):
        return False
    if key in ("source", "dest") and isinstance(v, str):
        return not _everywhere(v)
    if key == "iface":
        return nics is not None and [fwstate.text(v)] != [n["key"] for n in nics]
    return True


def inbound_after(options: dict, rules: list[dict], groups: set[str], group_rules: dict[str, list[dict]], cluster_on: bool | None,
                  node: dict, nics: list[dict] | None) -> tuple[dict, bool]:
    """For a guest's options and rules as Proxmox would hold them after a change (raw rows, `pos` counted anew):
    ({policy_in, accept_rules, closed_by, filters_now, why, unfiltered_nics}, must the guest's name be typed). It must when the guest's firewall is on and
    nothing opens it; also when one of these cannot be told. Whether anything filters already does not matter: it would, once the
    firewall is on everywhere.

    The rules are taken in Proxmox's order, a group's rules in the place of the rule that names it. An inbound ACCEPT opens when it is
    on, free of errors and not for a NIC the guest does not have. The first inbound DROP or REJECT without any condition ends that:
    nothing after it opens, not even a policy of ACCEPT. One that cannot be told to be off counts too, and so does one from or to every address,
    or for the only NIC the guest has.
    accept_rules: the positions of the rules that open. closed_by: {pos, group} of the rule that ends it, when nothing opens before it.
    unfiltered_nics: the NICs without firewall=1, where everything comes in whatever the rules say; None: the NICs could not be read. A fact
    only: the name is asked for as if every NIC were filtered."""
    values = fwstate.options(options, fwstate.GUEST_OPTIONS)["values"]
    keys = {n["key"] for n in nics or []}
    accept: list[int] = []
    end = None

    def there(raw: dict) -> bool:
        return raw.get("iface") in (None, "") or fwstate.text(raw["iface"]) in keys

    for pos, top in enumerate(rules):
        certain, unsure = fwstate.own(top, groups)
        if certain:
            continue  # off, faulty, or a group that does not exist
        named = fwstate.text(top.get("action")) if str(top.get("type")).lower() == "group" else None
        for raw in [top] if named is None else group_rules.get(named, []):
            off, doubt = fwstate.own(raw, groups)
            kind, action = fwstate.text(raw.get("type")), str(raw.get("action"))
            if off or (kind or "in").lower() != "in":
                continue
            if action == "ACCEPT" and not (unsure or doubt) and there(raw) and there(top) and pos not in accept:
                accept.append(pos)
            if action.upper() in ("DROP", "REJECT") and not any(_condition(x, k, nics) for x in (raw, top) for k in CONDITIONS):
                end = {"pos": pos, "group": named}
                break
        if end:
            break
    active, why = fwstate.on_guest(set(), False, False, None, cluster_on, node, values["enable"], nics)
    return ({"policy_in": values["policy_in"], "accept_rules": accept, "closed_by": None if accept else end, "filters_now": active, "why": why,
             "unfiltered_nics": None if nics is None else [n["key"] for n in nics if not n["firewall"]]},
            values["enable"] is not False and not accept and (values["policy_in"] != "ACCEPT" or end is not None))


def was_closed(options: dict, rules: list[dict], groups: set[str], group_rules: dict[str, list[dict]], cluster_on: bool | None, node: dict, nics: list[dict] | None) -> bool:
    """Did the guest surely accept no new inbound connection already, as `inbound_after` says it of the state before the change? Then its name is not
    asked for again. `inbound_after` calls a guest closed when that cannot be told, so that the name is asked for; here the same doubt must
    not take the name away. So this is False when the firewall's `enable`, the policy, a rule that is reached or the NICs cannot be told, and when an
    ACCEPT stands below a DROP from or to every address: that is every address of one IP version, and the other one may come in."""
    values = fwstate.options(options, fwstate.GUEST_OPTIONS)["values"]
    if not inbound_after(options, rules, groups, group_rules, cluster_on, node, nics)[1] or values["enable"] is not True or nics is None:
        return False
    keys = {n["key"] for n in nics}
    for top in rules:
        certain, unsure = fwstate.own(top, groups)
        if certain:
            continue
        group = str(top.get("type")).lower() == "group"
        inner = group_rules.get(fwstate.text(top.get("action"))) if group else [top]
        if unsure or inner is None:
            return False
        for raw in inner:
            off, doubt = fwstate.own(raw, groups)
            kind = str(raw.get("type")).lower()
            if off or kind in ("out", "forward"):
                continue
            pair = (raw, top)
            if doubt or kind != "in" or raw.get("action") not in ("ACCEPT", "DROP", "REJECT"):
                return False
            if raw["action"] == "ACCEPT":
                if all(x.get("iface") in (None, "") or fwstate.text(x["iface"]) in keys for x in pair):
                    return False
            elif not any(x.get(k) not in (None, "") if k in ("source", "dest") else _condition(x, k, nics) for x in pair for k in CONDITIONS):
                return True
    return values["policy_in"] in ("DROP", "REJECT")


def no_admins() -> dict:
    """Phase 4: `admin_sources` is not set, so nobody can tell whether the admins still reach the nodes."""
    return refusal("guard_not_set", "The lockout guard is not set up for this cluster: Overvisor does not know where the admins come from.",
                   "Set firewall_guard.admin_sources for this cluster in clusters.json, then restart the API.")
