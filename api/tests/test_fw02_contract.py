# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 2: one example answer per route and status, as literals, for the mock of the page's
tests. Every one of them is what the API really answers: the tests make the request and compare the whole body.

In a body `$rules`, `$aliases`, … is the digest the guest's GET showed. In an answer `GUEST` is that GET's `data`, read after the write.
The guest is web1 (251 on node1) of the example cluster, whose rules are 0: group webservers, 1: ACCEPT Ping; with an alias `spare` and an
empty IP set `zspare` and a set `members` with three entries beside the alias `balancer` and the reserved set `ipfilter-net0`. An answer has no other key than the ones here."""
import os
from urllib.parse import parse_qsl

import httpx
import pytest

from app import fwguard, fwwrite
from tests.test_fw02_write import INTERFACES, VM, agent, check_body, lab, make_lab  # noqa: F401  (fixtures)

GUEST = object()
SAVED = {"ok": True, "firewall": GUEST}
OPEN = {"policy_in": "DROP", "accept_rules": [0, 1], "closed_by": None, "filters_now": True, "why": [], "unfiltered_nics": []}
CLOSED = {"policy_in": "DROP", "accept_rules": [], "closed_by": None, "filters_now": True, "why": [], "unfiltered_nics": []}
RULE = {"type": "in", "action": "ACCEPT", "enable": True, "macro": None, "proto": "tcp", "source": "+dc/management", "dest": None, "sport": None, "dport": "443",
        "iface": "net0", "log": "nolog", "comment": "Web"}

# op → (method, path below …/firewall, body): a request that is accepted
REQUESTS = {
    "options": ("PUT", "/options", {"digest": "$options", "set": {"policy_in": "REJECT", "macfilter": True}, "unset": ["ndp"]}),
    "rule_add": ("POST", "/rules", {"digest": "$rules", "rule": RULE}),
    "rule_edit": ("PUT", "/rules/1", {"digest": "$rules", "rule": RULE}),
    "rule_move": ("POST", "/rules/0/move", {"digest": "$rules", "to": 1}),
    "rule_delete": ("DELETE", "/rules/1", {"digest": "$rules"}),
    "alias_add": ("POST", "/aliases", {"digest": "$aliases", "name": "shop", "cidr": "10.20.0.90", "comment": "The shop"}),
    "alias_edit": ("PUT", "/aliases/spare", {"digest": "$aliases", "cidr": "10.20.0.91", "comment": "Later", "rename": "extra"}),
    "alias_delete": ("DELETE", "/aliases/spare", {"digest": "$aliases", "confirm": "spare"}),
    "ipset_add": ("POST", "/ipsets", {"digest": "$ipsets", "name": "partners", "comment": "Partners"}),
    "ipset_edit": ("PUT", "/ipsets/zspare", {"digest": "$ipsets", "comment": "Later", "rename": "later"}),
    "ipset_delete": ("DELETE", "/ipsets/zspare", {"digest": "$ipsets", "confirm": "zspare"}),
    "entry_add": ("POST", "/ipsets/zspare/entries", {"digest": None, "cidr": "10.20.3.0/24", "nomatch": False, "comment": "Third"}),
    "entry_edit": ("PUT", "/ipsets/members/entries", {"digest": "$ipset:members", "cidr": "10.20.1.0/24", "nomatch": True, "comment": None}),
    "entry_delete": ("DELETE", "/ipsets/members/entries", {"digest": "$ipset:members", "cidr": "10.20.1.0/24"}),
}
# after them: the rules that accept something inbound, where the change moves them
ACCEPTS = {"rule_add": [0, 1, 2], "rule_delete": [0]}

CHANGED = {"error": "changed", "detail": "This guest's firewall was changed in the meantime. Nothing was saved: look at the current values and try again."}
CONSOLE = {"check": "console_guest", "reason": "Overvisor runs on this guest: it has the address 10.20.0.50.", "fix": "Change this guest's firewall in Proxmox."}
UNKNOWN = {"check": "console_guest_unknown", "reason": "Overvisor cannot tell whether it runs on this guest. Its addresses could not be read: guest agent: not running.",
           "fix": "Start the guest agent in the guest, state where Overvisor runs with firewall_guard.console_guest in clusters.json (docs/CONFIG.md), or change its firewall in Proxmox."}
BACKEND = {"check": "backend_unverified", "reason": "The guest's node uses the nftables firewall. What that does with a guest's rules was not checked.",
           "fix": "Change this guest's firewall in Proxmox."}
NOT_SET = {"check": "guard_not_set", "reason": "The lockout guard is not set up for this cluster: Overvisor does not know its own addresses.",
           "fix": "Set firewall_guard.console_sources for this cluster in clusters.json, then restart the API."}
OFFLINE = {"check": "cluster_not_whole", "reason": "Offline: node3.", "fix": "Bring every node back online and try again, or change this guest's firewall in Proxmox."}
NO_QUORUM = {"check": "cluster_not_whole", "reason": "The cluster is not quorate. Offline: node3, node4, node5.", "fix": "Bring every node back online, then try again."}
WHOLE_UNREAD = {"check": "cluster_not_whole", "reason": "It could not be read whether the cluster is quorate and every node is online.",
                "fix": "Check the cluster's state in Proxmox, then try again."}
# what contradicts is named, when it is a count, a guest or a node; one that comes twice is not
COUNT = {**WHOLE_UNREAD, "reason": "Proxmox says that the cluster has 5 nodes, but lists 4 of them."}
LEFT_FIX = ("If node9 was removed from the cluster, its guests' files are still in /etc/pve/nodes/node9: in Proxmox, move them to another node or delete them. "
            "If node9 has just joined, wait a moment and try again.")
LEFT_GUEST = {"check": "cluster_not_whole", "reason": "Proxmox lists guest 260 on node9, but the cluster has no node of that name.", "fix": LEFT_FIX}
LEFT_NODE = {"check": "cluster_not_whole", "reason": "Proxmox lists the node node9, but the cluster has no node of that name.", "fix": LEFT_FIX}
LEFT = {"a guest on a node that is gone": {"type": "qemu", "vmid": 260, "node": "node9", "status": "stopped"}, "a node that is gone": {"type": "node", "node": "node9", "status": "online"}}  # rows of cluster/resources
# clusters.json states which guest Overvisor runs on (`console_guest`)
MISSING = {"check": "console_guest_missing", "reason": "clusters.json says that Overvisor runs on guest 104, but this cluster has no guest with that number.",
           "fix": "Correct firewall_guard.console_guest for this cluster in clusters.json, then restart the API."}
# the stated guest exists, but Overvisor cannot be running on it, or that cannot be told
MISSING_STOPPED = {**MISSING, "reason": "clusters.json says that Overvisor runs on guest 252, but that guest is stopped."}
MISSING_PAUSED = {**MISSING, "reason": "clusters.json says that Overvisor runs on guest 252, but that guest does not run now: its state is paused."}  # the last word is QEMU's
MISSING_TEMPLATE = {**MISSING, "reason": "clusters.json says that Overvisor runs on guest 901, but that guest is a template."}
MISSING_UNREAD = {**MISSING, "reason": "clusters.json says that Overvisor runs on guest 252, but it could not be read whether that guest runs.",
                  "fix": "Check guest 252 in Proxmox and try again. If Overvisor does not run on it: correct firewall_guard.console_guest for this cluster in clusters.json, then restart the API."}
STATED = {"check": "console_guest", "reason": "clusters.json says that Overvisor runs on this guest.", "fix": "Change this guest's firewall in Proxmox."}
DISAGREE_FIX = "Correct firewall_guard.console_guest or console_sources for this cluster in clusters.json and restart the API, or change this guest's firewall in Proxmox."
DISAGREE = {"check": "console_guest", "reason": "This guest has Overvisor's address 10.20.0.50, but clusters.json says that Overvisor runs on guest 252.", "fix": DISAGREE_FIX}
DISAGREE_OUTSIDE = {"check": "console_guest", "reason": "This guest has Overvisor's address 10.20.0.50, but clusters.json says that Overvisor runs outside this cluster.", "fix": DISAGREE_FIX}
NO_OPS = {"check": "writes_not_configured", "reason": "Writes not configured: the ops token is not installed",
          "fix": "Add an ops token for this cluster, or change this guest's firewall in Proxmox."}


def cluster_status(quorate=1, offline=()):
    return [{"type": "cluster", "id": "cluster", "name": "acme-lab", "nodes": 5, "quorate": quorate}] + [
        {"type": "node", "id": f"node/node{i}", "name": f"node{i}", "online": int(i not in offline)} for i in range(1, 6)]


# the last two contradict themselves: five nodes and four rows, a node twice. So does a guest or a node of cluster/resources on a node without a row
STATUS_READS = {"a node is offline": cluster_status(offline=[3]), "not quorate": cluster_status(0, [3, 4, 5]), "cluster not read": 500,
                "a node is not listed": cluster_status()[:5], "a node is listed twice": [*cluster_status(), cluster_status(offline=[3])[3]]}


def guard(no):
    return {"error": "lockout_guard", "detail": f"{no['reason']} {no['fix']}", **no}


# The same for every route: name → (status, answer)
COMMON = {
    "signed out": (401, {"error": "unauthenticated", "detail": "missing token"}),
    "viewer": (403, {"error": "forbidden", "detail": "Needs overvisor-admins"}),
    "no intent header": (403, {"error": "csrf", "detail": "Missing X-Overvisor-Intent header"}),
    "bad digest": (400, {"error": "invalid", "detail": "Not sent to Proxmox: digest: a digest is up to 64 hex characters", "errors": {"digest": "a digest is up to 64 hex characters"}}),
    "no such guest": (404, {"error": "not_found", "detail": "No guest 999 in the cluster"}),
    "moved": (409, {"error": "moved", "detail": "Guest 251 moved to node1", "node": "node1"}),
    "guard not set": (409, guard(NOT_SET)),
    "console guest": (409, guard(CONSOLE)),
    "no guest agent": (409, guard(UNKNOWN)),
    "nftables": (409, guard(BACKEND)),
    "stated guest missing": (409, guard(MISSING)),
    "stated guest stopped": (409, guard(MISSING_STOPPED)),
    "stated guest paused": (409, guard(MISSING_PAUSED)),
    "stated guest a template": (409, guard(MISSING_TEMPLATE)),
    "stated guest not read": (409, guard(MISSING_UNREAD)),
    "stated guest": (409, guard(STATED)),
    "another guest is stated": (409, guard(DISAGREE)),
    "outside is stated": (409, guard(DISAGREE_OUTSIDE)),
    "a node is offline": (409, guard(OFFLINE)),
    "not quorate": (409, guard(NO_QUORUM)),
    "cluster not read": (409, guard(WHOLE_UNREAD)),
    "a node is not listed": (409, guard(COUNT)),
    "a guest on a node that is gone": (409, guard(LEFT_GUEST)),
    "a node that is gone": (409, guard(LEFT_NODE)),
    "a node is listed twice": (409, guard(WHOLE_UNREAD)),
    "locked": (409, {"error": "locked", "detail": "The guest is locked (backup): a task is working on it. Wait until it has ended."}),
    "changed": (409, CHANGED),
    "read fails": (502, {"error": "pve_error", "upstream_status": 400}),
}
STATEMENTS = {"stated guest missing": 104, "stated guest stopped": 252, "stated guest paused": 252, "stated guest a template": 901, "stated guest not read": 252,
              "stated guest": 251, "another guest is stated": 252, "outside is stated": "outside"}  # name → console_guest
STATED_STATUS = {"stated guest stopped": {"status": "stopped"}, "stated guest paused": {"status": "running", "qmpstatus": "paused"}, "stated guest not read": 500}  # what guest 252 (on node5) answers; it runs otherwise
STATUS_252 = "/nodes/node5/qemu/252/status/current"
# These too, but `check` sends and records nothing
COMMON_WRITE = {
    "Proxmox refuses": (502, {"error": "pve_refused", "upstream_status": 500, "detail": "disk full"}),
    "Proxmox names a parameter": (502, {"error": "pve_refused", "upstream_status": 400, "detail": "Parameter verification failed.", "errors": {"cidr": "no"}}),
    "Proxmox does not answer": (504, {"error": "write_uncertain", "detail": "The request reached Proxmox but no answer came back: it is not known whether the change was saved. "
                                                                                    "It was not sent again: look at the current values before you try again."}),
    # the same for 502, 503, 504 and 595 to 599. It may be saved: never `changed`
    "Proxmox's answer is lost": (504, {"error": "write_uncertain", "upstream_status": 596,
                                       "detail": "Proxmox answered 596: it is not known whether the change was saved. It was not sent again: look at the current values before you try again."}),
    # an error that is neither of these nor a 4xx, in other words than those of a stale digest, and the digest is another one, or could not be read
    "Proxmox saves and refuses": (504, {"error": "write_uncertain", "upstream_status": 500, "detail": "Proxmox answered 500 (disk full), and this guest's firewall is not what it was before. "
                                        "It is not known whether this change was saved. It was not sent again: look at the current values before you try again."}),
    "Proxmox refuses, not read again": (504, {"error": "write_uncertain", "upstream_status": 500, "detail": "Proxmox answered 500 (disk full), and this guest's firewall could not be read again. "
                                              "It is not known whether this change was saved. It was not sent again: look at the current values before you try again."}),
    "Proxmox says that the digest is old": (409, CHANGED),
    "audit": (500, {"error": "audit_failed", "detail": "The audit log could not be written, so nothing was sent to Proxmox."}),
}

INVALID = "Not sent to Proxmox: "
RESERVED = "reserved by Proxmox: it limits the addresses net{} may send from; change it in Proxmox"
RESERVED_NET0 = {"error": "invalid", "detail": INVALID + f"name: {RESERVED.format(0)}", "errors": {"name": RESERVED.format(0)}}
# One route each: (op, other path or None, changes to the body, status, answer)
SPECIFIC = [
    ("options", None, {"set": {"policy_in": "ALLOW"}}, 400,
     {"error": "invalid", "detail": INVALID + "policy_in: Input should be 'ACCEPT', 'REJECT' or 'DROP'", "errors": {"policy_in": "Input should be 'ACCEPT', 'REJECT' or 'DROP'"}}),
    ("rule_add", None, {"rule": {**RULE, "source": "10.20.0.5/24"}}, 400,
     {"error": "invalid", "detail": INVALID + "source: a network starts at its first address, like 10.20.0.0/24", "errors": {"source": "a network starts at its first address, like 10.20.0.0/24"}}),
    # rule 0 of the example is this group rule: the same one is not added again
    ("rule_add", None, {"rule": {"type": "group", "action": "webservers", "enable": True}}, 400,
     {"error": "invalid", "detail": INVALID + "rule: the same rule is rule 0 already", "errors": {"rule": "the same rule is rule 0 already"}}),
    ("rule_edit", None, {"rule": {**RULE, "source": "dc/nothing", "iface": "net7"}}, 400,
     {"error": "invalid", "detail": INVALID + "source: this guest may name no alias or IP set like that; iface: this guest has no such network interface",
      "errors": {"source": "this guest may name no alias or IP set like that", "iface": "this guest has no such network interface"}}),
    ("rule_edit", "/rules/9", {}, 404, {"error": "not_found", "detail": "There is no rule 9"}),
    ("rule_edit", "/rules/x", {}, 400, {"error": "bad_request", "detail": "a rule's position is a number"}),
    ("rule_move", None, {"to": 7}, 400, {"error": "invalid", "detail": INVALID + "to: another position, from 0 to 1", "errors": {"to": "another position, from 0 to 1"}}),
    ("rule_delete", "/rules/9", {}, 404, {"error": "not_found", "detail": "There is no rule 9"}),
    ("alias_add", None, {"name": "balancer"}, 400, {"error": "invalid", "detail": INVALID + "name: this guest has one of that name already", "errors": {"name": "this guest has one of that name already"}}),
    ("alias_edit", "/aliases/gone", {}, 404, {"error": "not_found", "detail": "This guest has no alias of that name"}),
    ("alias_delete", None, {"confirm": None}, 409, {"error": "confirm_mismatch", "detail": "Type the name (spare) to confirm"}),
    ("options", None, {"set": {"ipfilter": True}}, 400, {"error": "invalid", "detail": INVALID + "ipfilter: unknown field", "errors": {"ipfilter": "unknown field"}}),
    ("ipset_add", None, {"name": "ipfilter-net1"}, 400, {"error": "invalid", "detail": INVALID + f"name: {RESERVED.format(1)}", "errors": {"name": RESERVED.format(1)}}),
    ("ipset_edit", None, {"rename": "ipfilter-net1"}, 400, {"error": "invalid", "detail": INVALID + f"rename: {RESERVED.format(1)}", "errors": {"rename": RESERVED.format(1)}}),
    ("ipset_edit", "/ipsets/ipfilter-net0", {"rename": "other"}, 400, RESERVED_NET0),
    ("ipset_delete", "/ipsets/ipfilter-net0", {"confirm": "ipfilter-net0"}, 400, RESERVED_NET0),
    ("entry_add", "/ipsets/ipfilter-net0/entries", {}, 400, RESERVED_NET0),
    ("entry_edit", "/ipsets/ipfilter-net0/entries", {}, 400, RESERVED_NET0),
    ("entry_delete", "/ipsets/ipfilter-net0/entries", {}, 400, RESERVED_NET0),
    ("ipset_edit", None, {"rename": "members"}, 400,
     {"error": "invalid", "detail": INVALID + "rename: this guest has one of that name already", "errors": {"rename": "this guest has one of that name already"}}),
    ("ipset_delete", "/ipsets/members", {}, 409, {"error": "not_empty", "detail": "This IP set still has 3 entries: remove them first", "entries": 3}),
    ("ipset_delete", None, {"confirm": "other"}, 409, {"error": "confirm_mismatch", "detail": "Type the name (zspare) to confirm"}),
    ("entry_add", None, {"cidr": "10.20.0.0/33"}, 400, {"error": "invalid", "detail": INVALID + "cidr: an IP address or network, like 10.20.0.5 or 10.20.0.0/24",
                                                          "errors": {"cidr": "an IP address or network, like 10.20.0.5 or 10.20.0.0/24"}}),
    ("entry_delete", None, {"cidr": "10.20.9.9"}, 404, {"error": "not_found", "detail": "This IP set has no such entry"}),
]
IN_USE = {"error": "in_use", "detail": "This alias is still used by rule 0, IP set members", "used_by": [{"rule": 0}, {"ipset": "members", "cidr": "guest/spare"}]}
OTHER_VERSION = {"error": "in_use", "detail": "This alias is still used by rule 0: a rule that names it would mix IPv4 and IPv6", "used_by": [{"rule": 0}]}
CONFIRM = {"error": "confirm_needed", "detail": "After this change the guest accepts no new inbound connection. Type the guest's name to confirm.", "was_closed": False, "inbound_after": CLOSED}
# the same 409, with the same words, for a change of an alias or an IP set after which nothing comes in any more: alias_add, alias_edit, ipset_edit and entry_* take
# `confirm`, the guest's name, too. The names in the rules are written out to addresses for that: a rule whose IP set is empty is not in accept_rules, and an alias of
# 0.0.0.0/0 is every address.
# 409 `in_use` for a new alias or IP set, or a new name of one, that a rule (or, for an alias, an entry of the guest's own IP sets) names without a scope, and that so far is the
# cluster's (or, for an IP set, SDN's): from then on it would mean the guest's
TAKES_THE_CLUSTERS = {"error": "in_use", "detail": "This name is still used by rule 0, IP set members: there it means the cluster's alias, and would mean this guest's instead",
                      "used_by": [{"rule": 0}, {"ipset": "members", "cidr": "office"}]}
TAKES_THE_CLUSTERS_SET = {"error": "in_use", "detail": "This name is still used by rule 0: there it means the cluster's IP set, and would mean this guest's instead", "used_by": [{"rule": 0}]}
TAKES_SDNS = {"error": "in_use", "detail": "This name is still used by rule 0: there it means SDN's IP set, and would mean this guest's instead", "used_by": [{"rule": 0}]}
# the same when a rule closes the guest: a DROP or REJECT without any condition, its own (group: null) or in a security group
CLOSED_BY_RULE = {**CLOSED, "closed_by": {"pos": 0, "group": None}}
CLOSED_BY_GROUP = {**CLOSED, "closed_by": {"pos": 0, "group": "webservers"}}
DROP_ALL = {"type": "in", "action": "DROP", "enable": True}
# a DROP from or to every address (0.0.0.0/0, ::/0) has no condition either; nor one whose list or range is every address together, or one for the
# only NIC the guest has
DROP_ANY = {"any": {**DROP_ALL, "source": "0.0.0.0/0"}, "range": {**DROP_ALL, "source": "0.0.0.0-255.255.255.255"}, "halves": {**DROP_ALL, "dest": "0.0.0.0/1,128.0.0.0/1"},
            "nic": {**DROP_ALL, "iface": "net0"}}
# an alias that an entry of a set `ipfilter-net<n>` names: its address, its name and its deletion; the comment may change.
# The same for a new alias, or a new name, that such an entry uses: the entry `office` means the cluster's alias until the guest has one
RESERVED_ALIAS = "reserved by Proxmox: ipfilter-net0 names this alias and limits the addresses net0 may send from; change it in Proxmox"
# the audit's result line of a write, by what happened. basis: what the answer to "is this Overvisor's guest?" rests on, `addresses`
# or `stated` (console_guest of clusters.json); not there when that question was not reached
RESULTS = {
    "saved": {"status": 200, "guard": "passes", "basis": "addresses"},
    "changed": {"status": 409, "error": f"changed: {CHANGED['detail']}", "guard": "passes", "basis": "addresses"},
    "console guest": {"status": 409, "error": f"lockout_guard: {CONSOLE['reason']} {CONSOLE['fix']}", "guard": "console_guest", "basis": "addresses"},
    "no such guest": {"status": 404, "error": "not_found: No guest 999 in the cluster", "guard": "not reached"},
    "a node is offline": {"status": 409, "error": f"lockout_guard: {OFFLINE['reason']} {OFFLINE['fix']}", "guard": "cluster_not_whole"},
    "stated guest missing": {"status": 409, "error": f"lockout_guard: {MISSING['reason']} {MISSING['fix']}", "guard": "console_guest_missing", "basis": "stated"},
    "stated guest stopped": {"status": 409, "error": f"lockout_guard: {MISSING_STOPPED['reason']} {MISSING_STOPPED['fix']}", "guard": "console_guest_missing", "basis": "stated"},
    "stated guest paused": {"status": 409, "error": f"lockout_guard: {MISSING_PAUSED['reason']} {MISSING_PAUSED['fix']}", "guard": "console_guest_missing", "basis": "stated"},
    "a node is not listed": {"status": 409, "error": f"lockout_guard: {COUNT['reason']} {COUNT['fix']}", "guard": "cluster_not_whole"},
    "stated guest": {"status": 409, "error": f"lockout_guard: {STATED['reason']} {STATED['fix']}", "guard": "console_guest", "basis": "stated"},
    "Proxmox does not answer": {"status": 504, "error": "sent, no answer", "guard": "passes", "basis": "addresses"},
    "Proxmox's answer is lost": {"status": 504, "error": "Proxmox 596: outcome not known", "guard": "passes", "basis": "addresses"},
    "Proxmox saves and refuses": {"status": 504, "error": "Proxmox 500: outcome not known", "guard": "passes", "basis": "addresses"},
    "Proxmox refuses, not read again": {"status": 504, "error": "Proxmox 500: outcome not known", "guard": "passes", "basis": "addresses"},
    "saved, addresses not read": {"status": 200, "guard": "passes", "basis": "stated"},
}

CHOICES = {
    "macros": [{"macro": "HTTPS", "descr": "Hypertext Transfer Protocol (WWW) over SSL"}, {"macro": "Ping", "descr": "ICMP echo request"}, {"macro": "SSH", "descr": "Secure shell traffic"}],
    "refs": [{"type": "alias", "scope": "dc", "name": "monitoring", "ref": "dc/monitoring", "comment": None}, {"type": "alias", "scope": "dc", "name": "office", "ref": "dc/office", "comment": "Head office"},
             {"type": "alias", "scope": "guest", "name": "balancer", "ref": "guest/balancer", "comment": None}, {"type": "alias", "scope": "guest", "name": "spare", "ref": "guest/spare", "comment": None},
             {"type": "ipset", "scope": "dc", "name": "management", "ref": "+dc/management", "comment": "Who may reach the nodes"},
             {"type": "ipset", "scope": "dc", "name": "printers", "ref": "+dc/printers", "comment": "Not used yet"},
             {"type": "ipset", "scope": "guest", "name": "ipfilter-net0", "ref": "+guest/ipfilter-net0", "comment": "Its own addresses"},
             {"type": "ipset", "scope": "guest", "name": "members", "ref": "+guest/members", "comment": "Web servers"},
             {"type": "ipset", "scope": "guest", "name": "zspare", "ref": "+guest/zspare", "comment": "Not used"},
             {"type": "ipset", "scope": "sdn", "name": "vnet1-all", "ref": "+sdn/vnet1-all", "comment": "VNet vnet1"}],
    "errors": []}


def filled(body, digests):
    return {k: digests.get(v[1:], "a") if isinstance(v, str) and v.startswith("$") else v for k, v in body.items()}


def request(lab, op, check=False, tail=None, over=None, guest=VM):
    method, path, body = REQUESTS[op]
    path, body = tail or path, {**filled(body, lab.digests() if lab.c.headers.get("Authorization") else {}), **(over or {})}
    return lab.do("POST", "/check", check_body(op, path, body), guest) if check else lab.do(method, path, body, guest)


def same(r, status, answer):
    assert (r.status_code, r.json()) == (status, answer), r.text


def test_every_route_has_its_example():
    assert list(REQUESTS) == list(fwwrite.OPS)


@pytest.mark.parametrize("op", REQUESTS)
def test_accepted(lab, op):
    same(request(lab, op, check=True), 200, {"ok": True, "confirm_needed": False, "was_closed": False,
                                             "inbound_after": {**OPEN, "accept_rules": ACCEPTS.get(op, [0, 1]), "policy_in": "REJECT" if op == "options" else "DROP"}})
    r = request(lab, op)
    same(r, 200, {k: lab.fire() if v is GUEST else v for k, v in SAVED.items()})


@pytest.mark.parametrize("name", COMMON)
@pytest.mark.parametrize("op", REQUESTS)
def test_refused_the_same_way_everywhere(make_lab, lab, op, name):  # noqa: F811
    for check in (False, True):
        over, guest = None, VM
        if name == "signed out":
            lab = make_lab(role=None)
        elif name == "viewer":
            lab = make_lab(role="viewer")
        elif name == "guard not set":
            lab = make_lab(sources=())
        elif name in STATEMENTS:
            lab = make_lab(console_guest=STATEMENTS[name])
        elif name == "no intent header":
            lab.c.headers["X-Overvisor-Intent"] = ""
        elif name == "bad digest":
            over = {"digest": "xyz"}
        elif name == "no such guest":
            guest = "node1/999"
        elif name == "moved":
            guest = "node3/251"
        elif name == "changed":
            over = {"digest": "a" * 40}
        lab.paths = {**{k: {INTERFACES[VM]: agent("10.20.0.50")} for k in ("console guest", "another guest is stated", "outside is stated")},
                     "nftables": {"/nodes/node1/firewall/options": {"nftables": 1, "digest": "x"}},
                     "locked": {"/nodes/node1/qemu/251/config": {"name": "web1", "lock": "backup"}},
                     **{k: {STATUS_252: v} for k, v in STATED_STATUS.items()},
                     **{k: {"/cluster/status": v} for k, v in STATUS_READS.items()}}.get(name, {})
        if name in LEFT:
            lab.up.cluster.resources.append(LEFT[name])
        if name == "no guest agent":
            lab.up.hook = lambda q: httpx.Response(500, json={"data": None, "message": "QEMU guest agent is not running"}) if "/agent/" in q.url.path else None
        if name == "read fails":
            lab.up.hook = lambda q: httpx.Response(400, json={"data": None}) if q.url.path.endswith("/cluster/firewall/groups") and q.method == "GET" else None
        r = request(lab, op, check, over=over, guest=guest)
        same(r, *COMMON[name])
        assert lab.sent() == []


@pytest.mark.parametrize("name", COMMON_WRITE)
@pytest.mark.parametrize("op", REQUESTS)
def test_refused_after_or_by_the_audit(lab, op, name):
    def hook(q):
        if q.method == "GET" or name == "audit":
            return None
        if name == "Proxmox says that the digest is old":
            return httpx.Response(500, json={"data": None, "message": "detected modified configuration - file changed by other user? Try again."})
        if name == "Proxmox refuses, not read again":
            lab.paths = {"/nodes/node1/qemu/251/firewall/options": 500}
        if name in ("Proxmox refuses", "Proxmox refuses, not read again"):
            return httpx.Response(500, json={"data": None, "message": "disk full"})
        if name in ("Proxmox's answer is lost", "Proxmox saves and refuses"):
            form = dict(parse_qsl(q.content.decode(), keep_blank_values=True)) if q.method != "DELETE" else dict(q.url.params)
            assert lab.up.cluster.write(q.method, q.url.path.removeprefix("/api2/json"), form)[0] == 200  # saved all the same
            return httpx.Response(596, json={"data": None}) if name == "Proxmox's answer is lost" else httpx.Response(500, json={"data": None, "message": "disk full"})
        if name == "Proxmox names a parameter":
            return httpx.Response(400, json={"data": None, "message": "Parameter verification failed.", "errors": {"cidr": "no"}})
        raise httpx.ReadTimeout("x", request=q)
    lab.up.hook = hook
    if name == "audit":
        os.chmod(lab.audit_dir, 0o500)
    try:
        r = request(lab, op)
    finally:
        os.chmod(lab.audit_dir, 0o700)
    same(r, *COMMON_WRITE[name])
    if name in RESULTS:
        assert lab.audit()[-1]["result"] == RESULTS[name]


@pytest.mark.parametrize("op, tail, over, status, answer", SPECIFIC)
def test_refused_for_one_route(lab, op, tail, over, status, answer):
    same(request(lab, op, tail=tail, over=over), status, answer)
    if answer["error"] == "confirm_mismatch":  # the typed name is the one thing that `check` reports instead of refusing
        same(request(lab, op, True, tail, over), 200, {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": OPEN})
    else:
        same(request(lab, op, True, tail, over), status, answer)
    assert lab.sent() == []


def test_in_use(lab):
    g = lab.state()
    g["rules"][0] = {"type": "in", "action": "ACCEPT", "enable": 0, "source": "guest/spare"}
    g["entries"]["members"].append({"cidr": "guest/spare"})
    for op in ("alias_delete", "alias_edit"):
        for check in (False, True):
            same(request(lab, op, check), 409, IN_USE)


def test_an_address_of_the_other_ip_version(lab):
    """Only the rules are named, for an IP set may hold both versions. The same version, and an alias that no rule names, as before."""
    g = lab.state()
    g["entries"]["members"].append({"cidr": "guest/spare"})
    six = {"cidr": "2001:db8::81", "rename": None}
    same(request(lab, "alias_edit", True, over=six), 200, {"ok": True, "confirm_needed": False, "was_closed": False, "inbound_after": OPEN})
    g["rules"][0] = {"type": "in", "action": "ACCEPT", "enable": 0, "source": "guest/spare"}
    for check in (False, True):
        same(request(lab, "alias_edit", check, over=six), 409, OTHER_VERSION)
        same(request(lab, "alias_edit", check, over={**six, "rename": "extra"}), 409, IN_USE)
    assert lab.sent() == [] and request(lab, "alias_edit", over={"rename": None}).status_code == 200


@pytest.mark.parametrize("op, tail, over, rules", [
    ("options", None, {"set": {"policy_in": "DROP"}}, []), ("rule_edit", "/rules/0", {"rule": {**RULE, "enable": False}}, [{"type": "in", "action": "ACCEPT", "enable": 1}]), ("rule_delete", "/rules/0", {}, [{"type": "in", "action": "ACCEPT", "enable": 1}])])
def test_the_name_is_needed(lab, op, tail, over, rules):
    lab.state()["rules"][:] = rules
    if op == "options":
        lab.state()["options"]["policy_in"] = "ACCEPT"
        over = {**over, "digest": lab.digests()["options"]}
    over = over if rules else {**over}
    body_over = {**over}
    if not rules:
        method, path, _ = REQUESTS[op]
        same(lab.do(method, path, body_over), 409, CONFIRM)
        same(lab.do("POST", "/check", {"op": op, **body_over}), 200, {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": CLOSED})
        assert lab.do(method, path, {**body_over, "confirm": "web1"}).status_code == 200
        return
    same(request(lab, op, False, tail, body_over), 409, CONFIRM)
    same(request(lab, op, True, tail, body_over), 200, {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": CLOSED})
    assert request(lab, op, False, tail, {**body_over, "confirm": "web1"}).status_code == 200


@pytest.mark.parametrize("op, tail, over, facts", [("options", None, {"set": {"macfilter": True}, "unset": []}, CLOSED), ("rule_add", None, {"rule": {**DROP_ALL, "type": "out"}}, CLOSED),
                                                   ("rule_add", None, {"rule": DROP_ALL}, CLOSED_BY_RULE), ("rule_edit", "/rules/0", {"rule": {**RULE, "enable": False}}, CLOSED), ("rule_move", None, {}, CLOSED),
                                                   ("rule_delete", "/rules/0", {}, CLOSED), ("alias_add", None, {}, CLOSED)])
def test_the_name_is_not_needed_again(lab, op, tail, over, facts):
    """The guest accepted nothing before, by the same read. `was_closed` is about before: a change that opens it says so too."""
    lab.state()["rules"][:] = [{"type": "out", "action": a, "enable": 1} for a in ("ACCEPT", "DROP")]
    same(request(lab, op, True, tail, over), 200, {"ok": True, "confirm_needed": False, "was_closed": True, "inbound_after": facts})
    same(request(lab, "rule_add", True, None, {}), 200, {"ok": True, "confirm_needed": False, "was_closed": True, "inbound_after": {**OPEN, "accept_rules": [0]}})
    assert request(lab, op, False, tail, over).status_code == 200


# the NICs whose flag `firewall=1` is missing, as the config has them; `null`: they could not be read, and then nothing is said about them
CONFIG = "/nodes/node1/qemu/251/config"
NIC = "virtio=BC:24:11:00:02:51,bridge=vmbr0"
NICS = {"all": ({"net0": f"{NIC},firewall=1", "net1": f"{NIC},firewall=1"}, []), "second": ({"net0": f"{NIC},firewall=1", "net1": NIC}, ["net1"]),
        "three": ({"net2": NIC, "net0": f"{NIC},firewall=0", "net10": NIC, "net1": f"{NIC},firewall=1"}, ["net0", "net2", "net10"]),
        "off": ({"net0": NIC}, ["net0"]), "none": ({}, []), "unread": ({"net0": f"{NIC},firewall=perhaps", "net1": NIC}, None)}


SAID, ONCE = "After this change the guest accepts no new inbound connection", "Once its firewall filters, the guest accepts no new inbound connection"


@pytest.mark.parametrize("nics", NICS)
def test_the_nics_that_are_not_filtered(lab, nics):
    """The name is asked for as without them; the facts and the words of the 409 name them."""
    nets, left = NICS[nics]
    lab.paths = {CONFIG: {"name": "web1", **nets}}
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    filters = {"unread": (False, ["unknown"])}.get(nics, (True, []) if nics in ("all", "second", "three") else (False, ["nic_off"]))
    facts = {**CLOSED, "filters_now": filters[0], "why": filters[1], "unfiltered_nics": left}
    words = ONCE if filters[1] else SAID
    if left:
        words += f"{'' if filters[1] else ' on its filtered NICs'} (not filtered: {', '.join(left)})"
    same(request(lab, "rule_delete", False, "/rules/0", {}), 409,
         {**CONFIRM, "detail": f"{words}. Type the guest's name to confirm.", "inbound_after": facts})
    same(request(lab, "rule_delete", True, "/rules/0", {}), 200, {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": facts})
    assert lab.sent() == [] and request(lab, "rule_delete", False, "/rules/0", {"confirm": "web1"}).status_code == 200


@pytest.mark.parametrize("on, why", [(0, "cluster_off"), ("perhaps", "unknown")])
@pytest.mark.parametrize("nics, words", [("all", ""), ("second", " on its filtered NICs (not filtered: net1)"), ("off", " (not filtered: net0)")])
def test_the_cluster_does_not_filter(lab, on, why, nics, words):
    """Nothing is filtered now, or that is not known. The name is asked for as before; the words say when it will be so."""
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}]
    body = {"digest": lab.digests()["rules"]}  # read before: with an `enable` that is no flag the page's GET fails
    lab.paths = {CONFIG: {"name": "web1", **NICS[nics][0]}, "/cluster/firewall/options": {"enable": on, "digest": "x"}}
    reasons = [why] if nics != "off" else ["nic_off"] if why == "unknown" else [why, "nic_off"]  # what is certain is enough
    facts = {**CLOSED, "filters_now": False, "why": reasons, "unfiltered_nics": NICS[nics][1]}
    same(lab.do("DELETE", "/rules/0", body), 409, {**CONFIRM, "detail": f"{ONCE}{words}. Type the guest's name to confirm.", "inbound_after": facts})
    same(lab.do("POST", "/check", check_body("rule_delete", "/rules/0", body)), 200, {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": facts})
    same(lab.do("POST", "/check", check_body("rule_delete", "/rules/0", {**body, "confirm": "web1"})), 200, {"ok": True, "confirm_needed": False, "was_closed": False, "inbound_after": facts})
    assert lab.sent() == []


@pytest.mark.parametrize("op, facts", [("rule_add", CLOSED_BY_RULE), ("rule_move", CLOSED_BY_RULE), ("rule_edit", CLOSED_BY_GROUP), *((f"rule_add {k}", CLOSED_BY_RULE) for k in DROP_ANY)])
def test_the_name_is_needed_because_of_one_rule(lab, op, facts):
    """`confirm` on adding and moving a rule; an ACCEPT rule below the one that closes is not in accept_rules."""
    lab.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1}, {**DROP_ALL, "enable": 1}]
    op, _, rule = op.partition(" ")
    tail, over = {"rule_add": (None, {"rule": DROP_ANY[rule] if rule else DROP_ALL}), "rule_move": ("/rules/1/move", {"to": 0}), "rule_edit": ("/rules/0", {"rule": {"type": "group", "action": "webservers", "enable": True}})}[op]
    if op == "rule_edit":
        lab.paths = {"/cluster/firewall/groups/webservers": [{**DROP_ALL, "enable": 1, "pos": 0, "digest": "x"}]}
    same(request(lab, op, False, tail, over), 409, {**CONFIRM, "inbound_after": facts})
    same(request(lab, op, True, tail, over), 200, {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": facts})
    same(request(lab, op, True, tail, {**over, "confirm": "web1"}), 200, {"ok": True, "confirm_needed": False, "was_closed": False, "inbound_after": facts})
    assert lab.sent() == [] and request(lab, op, False, tail, {**over, "confirm": "web1"}).status_code == 200


@pytest.mark.parametrize("op, tail, over, facts", [
    ("entry_delete", None, {"cidr": "10.20.1.0/24"}, CLOSED), ("entry_edit", None, {"cidr": "10.20.1.0/24", "nomatch": True}, CLOSED),
    ("entry_add", "/ipsets/zspare/entries", {"digest": "$ipset:zspare", "cidr": "128.0.0.0/1"}, {**CLOSED, "closed_by": {"pos": 1, "group": None}}),
    ("alias_edit", None, {"cidr": "0.0.0.0/0", "rename": None}, {**CLOSED, "closed_by": {"pos": 2, "group": None}}),
    ("alias_add", None, {"cidr": "0.0.0.0/0"}, {**CLOSED, "closed_by": {"pos": 3, "group": None}})])
def test_the_name_is_needed_for_what_a_rule_names(lab, op, tail, over, facts):
    """Rule 0 accepts from `members`; those below it drop from an IP set, an alias and one that does not exist yet; the last one accepts all."""
    g = lab.state()
    g["entries"]["members"], g["entries"]["zspare"] = [{"cidr": "10.20.1.0/24"}], [{"cidr": "0.0.0.0/1"}]
    drop = {"type": "in", "action": "DROP", "enable": 1}
    g["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": int(op in ("entry_delete", "entry_edit")), "proto": "tcp", "dport": "443", "source": "+guest/members"}, {**drop, "source": "+guest/zspare"},
                     {**drop, "source": "guest/spare"}, {**drop, "source": "guest/shop", "errors": {"source": "no such alias"}}, {"type": "in", "action": "ACCEPT", "enable": int(op not in ("entry_delete", "entry_edit"))}]
    over = filled(over, lab.digests())
    same(request(lab, op, False, tail, over), 409, {**CONFIRM, "inbound_after": facts})
    same(request(lab, op, True, tail, over), 200, {"ok": True, "confirm_needed": True, "was_closed": False, "inbound_after": facts})
    same(request(lab, op, True, tail, {**over, "confirm": "web1"}), 200, {"ok": True, "confirm_needed": False, "was_closed": False, "inbound_after": facts})
    assert lab.sent() == [] and request(lab, op, False, tail, {**over, "confirm": "web1"}).status_code == 200


@pytest.mark.parametrize("op, over, source, answer", [
    ("alias_add", {"name": "office"}, "office", TAKES_THE_CLUSTERS), ("alias_edit", {"rename": "office"}, "office", TAKES_THE_CLUSTERS),
    ("ipset_add", {"name": "printers"}, "+printers", TAKES_THE_CLUSTERS_SET), ("ipset_edit", {"rename": "printers"}, "+printers", TAKES_THE_CLUSTERS_SET),
    ("ipset_add", {"name": "vnet1-all"}, "+vnet1-all", TAKES_SDNS), ("ipset_edit", {"rename": "vnet1-all"}, "+vnet1-all", TAKES_SDNS)])
def test_a_name_that_takes_the_place_of_another(lab, op, over, source, answer):
    g = lab.state()
    g["rules"][0] = {"type": "in", "action": "ACCEPT", "enable": 0, "source": source}
    g["entries"]["members"].append({"cidr": "office"})
    for check in (False, True):
        same(request(lab, op, check, over=over), 409, answer)
    assert lab.sent() == []


@pytest.mark.parametrize("op, over, field", [("alias_edit", {"rename": None}, "cidr"), ("alias_edit", {"cidr": "10.20.0.81", "rename": "other"}, "rename"), ("alias_delete", {}, "name")])
def test_an_alias_that_a_reserved_set_names(lab, op, over, field):
    lab.state()["entries"]["ipfilter-net0"].append({"cidr": "guest/spare"})
    for check in (False, True):
        same(request(lab, op, check, over=over), 400, {"error": "invalid", "detail": INVALID + f"{field}: {RESERVED_ALIAS}", "errors": {field: RESERVED_ALIAS}})
    assert lab.sent() == []


@pytest.mark.parametrize("op, over, field", [("alias_add", {"name": "office"}, "name"), ("alias_edit", {"rename": "office"}, "rename")])
def test_a_name_that_a_reserved_set_uses(lab, op, over, field):
    lab.state()["entries"]["ipfilter-net0"].append({"cidr": "office"})
    for check in (False, True):
        same(request(lab, op, check, over=over), 400, {"error": "invalid", "detail": INVALID + f"{field}: {RESERVED_ALIAS}", "errors": {field: RESERVED_ALIAS}})
    assert lab.sent() == []


def test_the_version_of_an_address_is_a_number(lab):
    lab.do("POST", "/aliases", {"digest": lab.digests()["aliases"], "name": "six", "cidr": "2001:db8::/64"})
    d = lab.fire()
    assert {a["name"]: a["ipversion"] for a in d["aliases"]} == {"balancer": 4, "spare": 4, "six": 6}


@pytest.mark.parametrize("name", [n for n in RESULTS if n not in COMMON_WRITE])  # those are looked at where they are made
@pytest.mark.parametrize("op", REQUESTS)
def test_the_result_line_of_the_audit(make_lab, lab, op, name):  # noqa: F811
    stated = {**STATEMENTS, "saved, addresses not read": "outside"}.get(name)
    lab = lab if stated is None else make_lab(console_guest=stated)  # noqa: F811
    lab.paths = {"console guest": {INTERFACES[VM]: agent("10.20.0.50")}, **{k: {"/cluster/status": STATUS_READS[k]} for k in ("a node is offline", "a node is not listed")},
                 **{k: {STATUS_252: STATED_STATUS[k]} for k in ("stated guest stopped", "stated guest paused")}, "saved, addresses not read": {INTERFACES[VM]: 500}}.get(name, {})
    request(lab, op, over={"digest": "a" * 40} if name == "changed" else None, guest="node1/999" if name == "no such guest" else VM)
    assert lab.audit()[-1]["result"] == RESULTS[name]


def test_too_many(lab):
    body = {"op": "options", **filled(REQUESTS["options"][2], lab.digests())}
    r = [lab.c.post(lab.url("/check"), json=body) for _ in range(121)][-1]
    same(r, 429, {"error": "rate_limited", "detail": "Too many checks in a minute; wait a moment"})


def test_choices(lab):
    r = lab.do("GET", "/choices")
    assert r.status_code == 200 and r.json()["data"] == CHOICES


@pytest.mark.parametrize("how, blocked", [("", None), ("guard", NOT_SET), ("ops", NO_OPS), ("console", CONSOLE), ("agent", UNKNOWN), ("nftables", BACKEND), ("offline", OFFLINE),
                                          ("missing", MISSING), ("stopped", MISSING_STOPPED), ("paused", MISSING_PAUSED), ("contradiction", COUNT), ("twice", WHOLE_UNREAD), ("left guest", LEFT_GUEST), ("left node", LEFT_NODE), ("template", MISSING_TEMPLATE), ("unread", MISSING_UNREAD), ("stated", STATED), ("other", None), ("outside", None)])
def test_what_the_page_is_told(make_lab, how, blocked):  # noqa: F811
    lab = make_lab(role="viewer", sources=() if how == "guard" else ("10.20.0.50",), writes=how != "ops",
                   console_guest={"missing": 104, "stopped": 252, "paused": 252, "template": 901, "unread": 252, "stated": 251, "other": 252, "outside": "outside"}.get(how))  # noqa: F811
    lab.paths = {"console": {INTERFACES[VM]: agent("10.20.0.50")}, "nftables": {"/nodes/node1/firewall/options": {"nftables": 1, "digest": "x"}},
                 "stopped": {STATUS_252: {"status": "stopped"}}, "paused": {STATUS_252: STATED_STATUS["stated guest paused"]},
                 "contradiction": {"/cluster/status": STATUS_READS["a node is not listed"]}, "twice": {"/cluster/status": STATUS_READS["a node is listed twice"]}, "unread": {STATUS_252: 500},
                 "offline": {"/cluster/status": STATUS_READS["a node is offline"]}}.get(how, {})
    if how.startswith("left"):
        lab.up.cluster.resources.append(LEFT["a guest on a node that is gone" if how == "left guest" else "a node that is gone"])
    if how in ("agent", "other", "outside"):  # without an agent the last two can be changed: the admin has said where Overvisor runs
        lab.up.hook = lambda q: httpx.Response(500, json={"data": None, "message": "QEMU guest agent is not running"}) if "/agent/" in q.url.path else None
    d = lab.fire()
    assert (d["writable"], d["write_blocked"]) == (blocked is None, blocked)
    assert set(d) == {"kind", "options", "enabled", "nics", "rules", "aliases", "ipsets", "groups", "state", "verified", "cluster_enabled", "node_backend", "errors", "writable", "write_blocked",
                      *(["state_detail", "faults"] if how == "nftables" else [])}  # the example's files have a fault
    assert set(d["ipsets"][0]) == {"name", "comment", "digest", "entries", "entries_digest"}


def test_the_words_come_from_one_place():
    assert fwguard.check6((), set(), None, None, None, None) == NOT_SET
