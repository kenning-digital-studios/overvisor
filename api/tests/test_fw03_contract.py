# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3: one example answer per route and status, as literals, for the mock of the page's tests.
Every one of them is what the API really answers: the tests make the request and compare the whole body.

Paths are below /api/v1/clusters/{cid}/firewall. In a body `$groups`, `$aliases`, `$ipsets` is the digest of that list as `GET /firewall` shows it (on every
row; null for an empty list), `$group:web` that of the rules of a group (on every rule), `$ipset:x` the `entries_digest` of an IP set in
`GET /firewall/objects`. In the answer of a change `firewall` and `objects` are always null: it does not wait for the page's data, and the page asks
`GET /firewall` and `GET /firewall/objects` itself. The cluster is that of tests/fwlab.py. An answer has no other key than the ones here."""
import os
from urllib.parse import parse_qsl

import httpx
import pytest

from tests import pvemock
from tests.fwlab import WEB1, WEB2, dc, make_dc  # noqa: F401  (fixtures)
from tests.test_fw02_contract import CHOICES, LEFT, LEFT_FIX, STATED_STATUS, STATEMENTS, STATUS_252, STATUS_READS, WHOLE_UNREAD, cluster_status, filled, guard, same
from tests.test_fw02_write import INTERFACES, VM, agent, make_lab  # noqa: F401

SAVED = {"ok": True, "firewall": None, "objects": None}
RULE = {"type": "in", "action": "ACCEPT", "enable": True, "macro": None, "proto": "tcp", "source": "+dc/suppliers", "dest": None, "sport": None, "dport": "443",
        "log": "nolog", "comment": "Web"}  # `iface` may be there as null

# op → (method, path below /firewall, body): a request that is accepted
REQUESTS = {
    "group_add": ("POST", "/groups", {"digest": "$groups", "name": "dns", "comment": "Name servers"}),
    "group_edit": ("PUT", "/groups/webservers", {"digest": "$groups", "comment": "Later"}),  # the comment only: a group gets no new name
    "group_delete": ("DELETE", "/groups/spare", {"digest": "$groups", "confirm": "spare"}),
    "rule_add": ("POST", "/groups/webservers/rules", {"digest": "$group:webservers", "rule": RULE}),
    "rule_edit": ("PUT", "/groups/webservers/rules/2", {"digest": "$group:webservers", "rule": RULE}),
    "rule_move": ("POST", "/groups/webservers/rules/0/move", {"digest": "$group:webservers", "to": 1}),
    "rule_delete": ("DELETE", "/groups/webservers/rules/1", {"digest": "$group:webservers"}),
    "alias_add": ("POST", "/aliases", {"digest": "$aliases", "name": "shop", "cidr": "10.20.0.90", "comment": "The shop"}),
    "alias_edit": ("PUT", "/aliases/spare", {"digest": "$aliases", "cidr": "10.20.0.91", "comment": "Later", "rename": "extra"}),
    "alias_delete": ("DELETE", "/aliases/spare", {"digest": "$aliases", "confirm": "spare"}),
    "ipset_add": ("POST", "/ipsets", {"digest": "$ipsets", "name": "contractors", "comment": "Contractors"}),
    "ipset_edit": ("PUT", "/ipsets/printers", {"digest": "$ipsets", "comment": "Later", "rename": "later"}),
    "ipset_delete": ("DELETE", "/ipsets/printers", {"digest": "$ipsets", "confirm": "printers"}),
    "entry_add": ("POST", "/ipsets/suppliers/entries", {"digest": "$ipset:suppliers", "cidr": "10.20.3.0/24", "nomatch": False, "comment": "Third"}),
    "entry_edit": ("PUT", "/ipsets/suppliers/entries", {"digest": "$ipset:suppliers", "cidr": "10.20.5.0/24", "nomatch": True, "comment": None}),
    "entry_delete": ("DELETE", "/ipsets/suppliers/entries", {"digest": "$ipset:suppliers", "cidr": "10.20.5.0/24"}),
}
# who uses the object of these requests; [] for the others. So the checks console_guest and console_guest_unknown can meet these only
GUESTS = {**{op: [WEB1, WEB2] for op in ("group_edit", "rule_add", "rule_edit", "rule_move", "rule_delete")}, **{op: [WEB1] for op in ("entry_add", "entry_edit", "entry_delete")}}
# what `check` answers: the guests that use the object, and those of them that accept nothing new any more
CHECKED = {op: {"ok": True, "confirm_needed": False, "guests": GUESTS.get(op, []), "closes": []} for op in REQUESTS}

CHANGED = {"error": "changed", "detail": "The cluster's firewall was changed in the meantime. Nothing was saved: look at the current values and try again."}
IT = "Change it in Proxmox."


def no(check, reason, fix=IT):
    return {"check": check, "reason": reason, "fix": fix}


# ---- the refusals, in the order they are looked for ----

NOT_SET = no("guard_not_set", "The lockout guard is not set up for this cluster: Overvisor does not know its own addresses.",
             "Set firewall_guard.console_sources for this cluster in clusters.json, then restart the API.")
OFFLINE = no("cluster_not_whole", "Offline: node3.", "Bring every node back online and try again, or change it in Proxmox.")
NO_QUORUM = no("cluster_not_whole", "The cluster is not quorate. Offline: node3, node4, node5.", "Bring every node back online, then try again.")
COUNT = {**WHOLE_UNREAD, "reason": "Proxmox says that the cluster has 5 nodes, but lists 4 of them."}
LEFT_GUEST = no("cluster_not_whole", "Proxmox lists guest 260 on node9, but the cluster has no node of that name.", LEFT_FIX)
LEFT_NODE = no("cluster_not_whole", "Proxmox lists the node node9, but the cluster has no node of that name.", LEFT_FIX)
CORRECT = "orrect firewall_guard.console_guest for this cluster in clusters.json, then restart the API."
MISSING = no("console_guest_missing", "clusters.json says that Overvisor runs on guest 104, but this cluster has no guest with that number.", f"C{CORRECT}")
MISSING_STOPPED = {**MISSING, "reason": "clusters.json says that Overvisor runs on guest 252, but that guest is stopped."}
MISSING_PAUSED = {**MISSING, "reason": "clusters.json says that Overvisor runs on guest 252, but that guest does not run now: its state is paused."}
MISSING_TEMPLATE = {**MISSING, "reason": "clusters.json says that Overvisor runs on guest 901, but that guest is a template."}
MISSING_UNREAD = no("console_guest_missing", "clusters.json says that Overvisor runs on guest 252, but it could not be read whether that guest runs.",
                    f"Check guest 252 in Proxmox and try again. If Overvisor does not run on it: c{CORRECT}")
NFTABLES = no("backend_unverified", "node2 uses the nftables firewall. What that does with a change of the cluster's firewall was not checked.")
BACKEND_UNREAD = no("backend_unverified", "Which firewall node2 uses could not be read.")
VERSION = no("backend_unverified", "node3 has pve-firewall 6.1.2. This version of Overvisor was checked with 6.0 only.")
VERSION_NFT = no("backend_unverified", "node3 has proxmox-firewall 2.0.1. This version of Overvisor was checked with 1.2 only.")
VERSION_UNREAD = no("backend_unverified", "The version of pve-firewall on node3 could not be read.")
CHECK_THESE = "Check that in Proxmox and try again, or change it in Proxmox."
UNREAD_GUEST = no("usage_unknown", "It cannot be told who uses it. Not read: the firewall of guest 236 (helpdesk1).", CHECK_THESE)
UNREAD_NODE = no("usage_unknown", "It cannot be told who uses it. Not read: the rules of node4.", CHECK_THESE)
UNREAD_ODD = no("usage_unknown", "It cannot be told who uses it. Not read: 1 node in Proxmox's list that makes no sense.", CHECK_THESE)  # its name is none that a node can have
UNREAD_CLUSTER = no("usage_unknown", "It cannot be told who uses it. Not read: the rules of the cluster.", CHECK_THESE)
UNREAD_VNET = no("usage_unknown", "It cannot be told who uses it. Not read: the rules of the VNet vnet1.", CHECK_THESE)
CONSOLE = no("console_guest", "Guest 251 (web1) uses it. Overvisor runs on this guest: it has the address 10.20.0.50.")
UNKNOWN = no("console_guest_unknown", "Guest 251 (web1) uses it. Overvisor cannot tell whether it runs on this guest. Its addresses could not be read: guest agent: not running.",
             "Start the guest agent in the guest, state where Overvisor runs with firewall_guard.console_guest in clusters.json (docs/CONFIG.md), or change it in Proxmox.")
STATED = no("console_guest", "Guest 251 (web1) uses it. clusters.json says that Overvisor runs on this guest.")
DISAGREE_FIX = "Correct firewall_guard.console_guest or console_sources for this cluster in clusters.json and restart the API, or change it in Proxmox."
DISAGREE = no("console_guest", "Guest 251 (web1) uses it. This guest has Overvisor's address 10.20.0.50, but clusters.json says that Overvisor runs on guest 252.", DISAGREE_FIX)
DISAGREE_OUTSIDE = {**DISAGREE, "reason": "Guest 251 (web1) uses it. This guest has Overvisor's address 10.20.0.50, but clusters.json says that Overvisor runs outside this cluster."}
NO_OPS = no("writes_not_configured", "Writes not configured: the ops token is not installed", "Add an ops token for this cluster, or change it in Proxmox.")


# Phase 4: what reaches a node is judged by the evaluator (tests/test_fw04_contract.py), which needs admin_sources. This cluster has none, so all of it is
# refused, with these words. `who`: how it reaches a node, which `uses` of GET /firewall/objects tells
NO_ADMINS = no("guard_not_set", "The lockout guard is not set up for this cluster: Overvisor does not know where the admins come from.",
               "Set firewall_guard.admin_sources for this cluster in clusters.json, then restart the API.")


def reaches(who):
    return NO_ADMINS


OWN_NAME = {n: reaches(f"Proxmox itself uses the name {n} on every node.") for n in ("management", "blacklist", "local_network")}
HELD = reaches("The IP set management holds it, and Proxmox itself uses that IP set on every node.")  # an alias in it: no rule needs to name it
# (op, path or None, changes to the body, the refusal): on the cluster of tests/fwlab.py
REACHES = [
    # the three names, whatever the object is, also as a new name; upper case is the same name
    *(("ipset_add", None, {"name": n}, OWN_NAME[n.lower()]) for n in ("management", "blacklist", "local_network", "Blacklist")),
    ("alias_add", None, {"name": "local_network"}, OWN_NAME["local_network"]), ("alias_edit", None, {"rename": "local_network"}, OWN_NAME["local_network"]),
    ("ipset_edit", None, {"rename": "blacklist"}, OWN_NAME["blacklist"]), ("group_add", None, {"name": "management"}, OWN_NAME["management"]),
    ("ipset_edit", "/ipsets/management", {}, OWN_NAME["management"]), ("ipset_delete", "/ipsets/management", {}, OWN_NAME["management"]),
    ("entry_add", "/ipsets/management/entries", {}, OWN_NAME["management"]), ("entry_edit", "/ipsets/management/entries", {}, OWN_NAME["management"]),
    ("entry_delete", "/ipsets/management/entries", {}, OWN_NAME["management"]),
    # a rule of the cluster or of a node names it, on or off; a rule of the cluster first
    ("alias_edit", "/aliases/office", {"rename": None}, reaches("Rule 1 of the cluster names it.")),
    ("alias_edit", "/aliases/monitoring", {"rename": None}, reaches("Rule 3 of the cluster names it.")),
    ("alias_delete", "/aliases/office", {"confirm": "office"}, reaches("Rule 1 of the cluster names it.")),
    # rule 4 of the cluster and an entry of `management` name one that does not exist yet: both would work at once. Proxmox's own use is named first
    ("alias_add", None, {"name": "old-office"}, HELD), ("alias_edit", None, {"rename": "old-office"}, HELD),
]
# more of the cluster: (rules of node3, the change of the group webservers' rules or None, op, path, over, the refusal)
THROUGH = [
    ([{"type": "group", "action": "webservers", "enable": 0}], None, "rule_add", None, {}, reaches("Rule 0 of node3 names it.")),
    ([{"type": "in", "action": "ACCEPT", "enable": 1, "source": "+suppliers"}], None, "entry_add", None, {}, reaches("Rule 0 of node3 names it.")),
    ([{"type": "in", "action": "ACCEPT", "enable": 1, "source": "+dc/suppliers"}], None, "alias_edit", "/aliases/partners", {"rename": None},
     reaches("Rule 0 of node3 names it through the IP set suppliers.")),
    ([{"type": "group", "action": "webservers", "enable": 1}], {"type": "in", "action": "ACCEPT", "enable": 1, "dest": "+suppliers"}, "alias_edit", "/aliases/partners", {"rename": None},
     reaches("Rule 0 of node3 names it through the security group webservers and the IP set suppliers.")),
]
VNET = no("reaches_vnet", "Rule 0 of the VNet vnet1 names it. What the firewall of a VNet does with it was not checked.")

# The same for every route: name → (status, answer)
COMMON = {
    "signed out": (401, {"error": "unauthenticated", "detail": "missing token"}),
    "viewer": (403, {"error": "forbidden", "detail": "Needs overvisor-admins"}),
    "no intent header": (403, {"error": "csrf", "detail": "Missing X-Overvisor-Intent header"}),
    "no ops token": (503, {"error": "writes_not_configured", "detail": "Writes not configured: the ops token is not installed"}),
    "bad digest": (400, {"error": "invalid", "detail": "Not sent to Proxmox: digest: a digest is up to 64 hex characters", "errors": {"digest": "a digest is up to 64 hex characters"}}),
    "guard not set": (409, guard(NOT_SET)),
    "a node is offline": (409, guard(OFFLINE)),
    "not quorate": (409, guard(NO_QUORUM)),
    "cluster not read": (409, guard(WHOLE_UNREAD)),
    "a node is not listed": (409, guard(COUNT)),
    "a guest on a node that is gone": (409, guard(LEFT_GUEST)),
    "a node that is gone": (409, guard(LEFT_NODE)),
    "a node is listed twice": (409, guard(WHOLE_UNREAD)),
    "stated guest missing": (409, guard(MISSING)),
    "stated guest stopped": (409, guard(MISSING_STOPPED)),
    "stated guest paused": (409, guard(MISSING_PAUSED)),
    "stated guest a template": (409, guard(MISSING_TEMPLATE)),
    "stated guest not read": (409, guard(MISSING_UNREAD)),
    "nftables": (409, guard(NFTABLES)),
    "backend not read": (409, guard(BACKEND_UNREAD)),
    "another version": (409, guard(VERSION)),
    "another version of nftables": (409, guard(VERSION_NFT)),
    "version not read": (409, guard(VERSION_UNREAD)),
    "another version, and an update waits": (409, guard(VERSION)),  # what is installed counts, not what would be
    "a guest not read": (409, guard(UNREAD_GUEST)),
    "a node not read": (409, guard(UNREAD_NODE)),
    "a node with an odd name": (409, guard(UNREAD_ODD)),
    "the cluster's rules not read": (409, guard(UNREAD_CLUSTER)),
    "a VNet not read": (409, guard(UNREAD_VNET)),
    "changed": (409, CHANGED),
    "read fails": (502, {"error": "pve_error", "upstream_status": 400}),  # cluster/resources
}
# and for those that a guest uses
FOR_GUESTS = {
    "console guest": (409, guard(CONSOLE)),
    "no guest agent": (409, guard(UNKNOWN)),
    "stated guest": (409, guard(STATED)),
    "another guest is stated": (409, guard(DISAGREE)),
    "outside is stated": (409, guard(DISAGREE_OUTSIDE)),
}


def versions(waits=None, **other):
    """The answer of apt/versions. Both versions are the same when no update waits (seen on a real node). waits: the package that has one."""
    return [{"Package": n, "CurrentState": "Installed", "OldVersion": v, "Version": "6.0.10" if n == waits else v} for n, v in {**pvemock.FW_VERSIONS, **{k.replace("_", "-"): v for k, v in other.items()}}.items()]


PATHS = {**{k: {INTERFACES[VM]: agent("10.20.0.50")} for k in ("console guest", "another guest is stated", "outside is stated")},
         "nftables": {"/nodes/node2/firewall/options": {"nftables": 1, "digest": "x"}}, "backend not read": {"/nodes/node2/firewall/options": 500},
         "another version": {"/nodes/node3/apt/versions": versions(pve_firewall="6.1.2")}, "another version of nftables": {"/nodes/node3/apt/versions": versions(proxmox_firewall="2.0.1")},
         "version not read": {"/nodes/node3/apt/versions": 500}, "another version, and an update waits": {"/nodes/node3/apt/versions": versions("pve-firewall", pve_firewall="6.1.2")},
         "a node with an odd name": {"/cluster/status": [{**x, **({"nodes": 6} if x["type"] == "cluster" else {})} for x in cluster_status()] + [{"type": "node", "id": "node/node_6", "name": "node_6", "online": 1}]},
         "a guest not read": {"/nodes/node5/qemu/236/firewall/rules": 403}, "a node not read": {"/nodes/node4/firewall/rules": 500}, "the cluster's rules not read": {"/cluster/firewall/rules": 500},
         "a VNet not read": {"/cluster/sdn/vnets": [{"vnet": "vnet1", "zone": "zone1", "type": "vnet"}], "/cluster/sdn/vnets/vnet1/firewall/rules": 403},
         "read fails": {"/cluster/resources": 400},
         **{k: {STATUS_252: v} for k, v in STATED_STATUS.items()}, **{k: {"/cluster/status": v} for k, v in STATUS_READS.items()}}

# These too, but `check` sends and records nothing
COMMON_WRITE = {
    "Proxmox refuses": (502, {"error": "pve_refused", "upstream_status": 500, "detail": "disk full"}),
    "Proxmox names a parameter": (502, {"error": "pve_refused", "upstream_status": 400, "detail": "Parameter verification failed.", "errors": {"cidr": "no"}}),
    "Proxmox does not answer": (504, {"error": "write_uncertain", "detail": "The request reached Proxmox but no answer came back: it is not known whether the change was saved. "
                                                                                    "It was not sent again: look at the current values before you try again."}),
    "Proxmox's answer is lost": (504, {"error": "write_uncertain", "upstream_status": 596,
                                       "detail": "Proxmox answered 596: it is not known whether the change was saved. It was not sent again: look at the current values before you try again."}),
    "Proxmox saves and refuses": (504, {"error": "write_uncertain", "upstream_status": 500, "detail": "Proxmox answered 500 (disk full), and the cluster's firewall is not what it was before. "
                                        "It is not known whether this change was saved. It was not sent again: look at the current values before you try again."}),
    "Proxmox refuses, not read again": (504, {"error": "write_uncertain", "upstream_status": 500, "detail": "Proxmox answered 500 (disk full), and the cluster's firewall could not be read again. "
                                              "It is not known whether this change was saved. It was not sent again: look at the current values before you try again."}),
    "Proxmox says that the digest is old": (409, CHANGED),
    "audit": (500, {"error": "audit_failed", "detail": "The audit log could not be written, so nothing was sent to Proxmox."}),
}


def invalid(**errors):
    return {"error": "invalid", "detail": "Not sent to Proxmox: " + "; ".join(f"{k}: {t}" for k, t in errors.items()), "errors": errors}


ADDRESS = "an IP address or network, like 10.20.0.5 or 10.20.0.0/24"
TAKEN = "the cluster has one of that name already"
NAME = "2 to 64 letters, digits, - and _, starting with a letter"
GROUP = "2 to 18 letters, digits, - and _, starting with a letter"  # shorter than the others: Proxmox's own limit
NO_IFACE = "a rule of a security group has no interface here; a guest's rule that names the group can have one"
HAS_IFACE = "this rule has an interface, which Overvisor cannot set in a security group: change it in Proxmox"
FILTER = "reserved by Proxmox: a set of that name limits the addresses a guest's net{} may send from; change it in Proxmox"
# One route each: (op, other path or None, changes to the body, status, answer)
SPECIFIC = [
    ("group_add", None, {"name": "webservers"}, 400, invalid(name=TAKEN)),
    ("group_add", None, {"name": "a-name-that-is-long"}, 400, invalid(name=GROUP)),
    ("group_edit", None, {"rename": "other"}, 400, invalid(rename="unknown field")),
    ("group_edit", "/groups/gone", {}, 404, {"error": "not_found", "detail": "The cluster has no security group of that name"}),
    ("group_edit", "/groups/a.b", {}, 400, {"error": "bad_request", "detail": "not a name of a security group"}),
    ("group_delete", "/groups/backup-clients", {}, 409, {"error": "not_empty", "detail": "This security group still has 1 rule: remove it first", "rules": 1}),
    ("group_delete", None, {"confirm": None}, 409, {"error": "confirm_mismatch", "detail": "Type the name (spare) to confirm"}),
    ("rule_add", "/groups/gone/rules", {"digest": None}, 404, {"error": "not_found", "detail": "The cluster has no security group of that name"}),
    ("rule_add", None, {"rule": {"type": "group", "action": "spare", "enable": True}}, 400, invalid(type="a rule of a security group is in or out")),
    ("rule_add", None, {"rule": {**RULE, "type": "forward"}}, 400, invalid(type="Input should be 'in', 'out' or 'group'")),
    ("rule_add", None, {"rule": {**RULE, "iface": "net0"}}, 400, invalid(iface=NO_IFACE)),
    ("rule_add", None, {"rule": {**RULE, "source": "10.20.0.5/24"}}, 400, invalid(source="a network starts at its first address, like 10.20.0.0/24")),
    ("rule_edit", None, {"rule": {**RULE, "source": "+guest/members"}}, 400, invalid(source="the cluster has no alias or IP set like that")),
    ("rule_add", "/groups/backup-clients/rules", {"digest": "$group:backup-clients", "rule": {"type": "out", "action": "ACCEPT", "enable": True, "proto": "tcp", "dport": "8007",
                                                                                                "dest": "10.20.30.34"}}, 400, invalid(rule="the same rule is rule 0 already")),
    ("rule_edit", "/groups/webservers/rules/9", {}, 404, {"error": "not_found", "detail": "There is no rule 9"}),
    ("rule_edit", "/groups/webservers/rules/x", {}, 400, {"error": "bad_request", "detail": "a rule's position is a number"}),
    ("rule_move", None, {"to": 7}, 400, invalid(to="another position, from 0 to 2")),
    ("rule_delete", "/groups/webservers/rules/9", {}, 404, {"error": "not_found", "detail": "There is no rule 9"}),
    ("alias_add", None, {"name": "partners"}, 400, invalid(name=TAKEN)),
    ("alias_add", None, {"name": "x"}, 400, invalid(name=NAME)),
    ("alias_edit", "/aliases/gone", {}, 404, {"error": "not_found", "detail": "The cluster has no alias of that name"}),
    ("alias_delete", None, {"confirm": None}, 409, {"error": "confirm_mismatch", "detail": "Type the name (spare) to confirm"}),
    ("ipset_add", None, {"name": "suppliers"}, 400, invalid(name=TAKEN)),
    ("ipset_add", None, {"name": "ipfilter-net1"}, 400, invalid(name=FILTER.format(1))),
    ("ipset_edit", None, {"rename": "suppliers"}, 400, invalid(rename=TAKEN)),
    ("ipset_edit", None, {"rename": "ipfilter-net1"}, 400, invalid(rename=FILTER.format(1))),
    ("ipset_delete", None, {"confirm": "other"}, 409, {"error": "confirm_mismatch", "detail": "Type the name (printers) to confirm"}),
    ("entry_add", None, {"cidr": "10.20.0.0/33"}, 400, invalid(cidr=ADDRESS)),
    ("entry_add", None, {"cidr": "dc/gone"}, 400, invalid(cidr="the cluster has no alias like that")),
    ("entry_add", None, {"cidr": "10.20.0.68"}, 400, invalid(cidr="is in this IP set already")),
    ("entry_delete", None, {"cidr": "10.20.9.9"}, 404, {"error": "not_found", "detail": "This IP set has no such entry"}),
]
# 409 `in_use`: (op, path, changes, answer). A guest's rule or IP set, a rule of a group, an IP set of the cluster
IN_USE = [
    ("group_delete", "/groups/webservers", {"confirm": "webservers"},
     {"error": "in_use", "detail": "This security group is still used by rule 0 of guest 251 (web1), rule 0 of guest 252 (web2)", "used_by": [{**WEB1, "rule": 0}, {**WEB2, "rule": 0}]}),
    ("alias_delete", "/aliases/partners", {"confirm": "partners"},
     {"error": "in_use", "detail": "This alias is still used by IP set suppliers", "used_by": [{"ipset": "suppliers", "cidr": "dc/partners"}]}),
    ("alias_edit", "/aliases/partners", {}, {"error": "in_use", "detail": "This alias is still used by IP set suppliers", "used_by": [{"ipset": "suppliers", "cidr": "dc/partners"}]}),
    ("ipset_edit", "/ipsets/suppliers", {}, {"error": "in_use", "detail": "This IP set is still used by rule 2 of guest 251 (web1)", "used_by": [{**WEB1, "rule": 2}]}),
    ("ipset_delete", "/ipsets/suppliers", {"confirm": "suppliers"},
     {"error": "in_use", "detail": "This IP set is still used by rule 2 of guest 251 (web1)", "used_by": [{**WEB1, "rule": 2}]}),
]
OTHER_VERSION = {"error": "in_use", "detail": "This alias is still used by rule 0 of the security group backup-clients, rule 0 of guest 251 (web1): a rule that names it would mix IPv4 and IPv6",
                 "used_by": [{"group": "backup-clients", "rule": 0}, {**WEB1, "rule": 0}]}
# an alias that an entry of a guest's `ipfilter-net<n>` names: its address, a name that entry uses
FILTERS = "reserved by Proxmox: ipfilter-net0 of guest 251 (web1) names this alias and limits the addresses net0 may send from; change it in Proxmox"
# 409 `confirm_needed`: `confirm` is the name of the security group. `closes` has all of them, the words the first ten
CONFIRM = {"error": "confirm_needed", "detail": "After this change the firewall of guest 252 (web2) allows no new inbound connection. Type the name of the security group (webservers) to confirm.",
           "closes": [WEB2]}
CONFIRM_BOTH = {"error": "confirm_needed", "detail": "After this change the firewalls of 2 guests allow no new inbound connection: 251 (web1), 252 (web2). "
                "Type the name of the security group (webservers) to confirm.", "closes": [WEB1, WEB2]}

# the same for a change of an alias or an IP set: `confirm` in the bodies of alias_add, alias_edit, ipset_edit and entry_*, with the name of the object that the path
# names, or of the new alias. What the names in the guests' rules stand for is compared before and after: here web1's only ACCEPT is the one from `suppliers`
CONFIRM_ALIAS = {**CONFIRM, "detail": "After this change the firewall of guest 251 (web1) allows no new inbound connection. Type the name of the alias (partners) to confirm.", "closes": [WEB1]}
CONFIRM_SET = {**CONFIRM, "detail": "After this change the firewall of guest 251 (web1) allows no new inbound connection. Type the name of the IP set (suppliers) to confirm.", "closes": [WEB1]}
# 409 `in_use` for a new IP set, or a new name of one, that a rule names as `+vnet1-all`, without a scope, and that so far is SDN's
TAKES_SDNS = {"error": "in_use", "detail": "This name is still used by rule 3 of guest 251 (web1): there it means SDN's IP set, and would mean the cluster's instead", "used_by": [{**WEB1, "rule": 3}]}

# the audit's result line of a write. basis: only when a guest uses the object and the guard asked whether Overvisor runs on it
RESULTS = {
    "saved": {"status": 200, "guard": "passes", "basis": "addresses"},
    "console guest": {"status": 409, "error": f"lockout_guard: {CONSOLE['reason']} {CONSOLE['fix']}", "guard": "console_guest", "basis": "addresses"},
    "stated guest": {"status": 409, "error": f"lockout_guard: {STATED['reason']} {STATED['fix']}", "guard": "console_guest", "basis": "stated"},
    "stated guest missing": {"status": 409, "error": f"lockout_guard: {MISSING['reason']} {MISSING['fix']}", "guard": "console_guest_missing", "basis": "stated"},
    "nftables": {"status": 409, "error": f"lockout_guard: {NFTABLES['reason']} {NFTABLES['fix']}", "guard": "backend_unverified"},
    "a guest not read": {"status": 409, "error": f"lockout_guard: {UNREAD_GUEST['reason']} {UNREAD_GUEST['fix']}", "guard": "usage_unknown"},
    "changed": {"status": 409, "error": f"changed: {CHANGED['detail']}", "guard": "passes", "basis": "addresses"},
    "read fails": {"status": 502, "error": "PveHttpError", "guard": "not reached"},
}

# ---- GET /firewall/objects (every signed-in person): who uses each object, and why it cannot be changed; both are what the guard goes by, up to 60 s old ----


def used(level, pos=None, node=None, vnet=None, *via):
    """A rule that reaches a node or a VNet. level: `builtin` (Proxmox itself: `management`, `blacklist`, `local_network`; no pos), `cluster`, `node`, `vnet`."""
    return {"level": level, "node": node, "vnet": vnet, "pos": pos, "via": [{"kind": k, "name": n} for k, n in via]}


def uses(*rules, guests=()):
    """partial: something could not be read, so there may be more."""
    return {"rules": list(rules), "guests": list(guests), "partial": False}


OBJECTS_ANSWER = {
    "writable": True, "write_blocked": None,  # of the whole cluster, else the refusal that every object gets
    "groups": [{"group": "backup-clients", "uses": uses(), "write_blocked": None}, {"group": "spare", "uses": uses(), "write_blocked": None},
               {"group": "webservers", "uses": uses(guests=[WEB1, WEB2]), "write_blocked": None}],
    "aliases": [{"name": "monitoring", "uses": uses(used("cluster", 3), used("node", 0, "node3")), "write_blocked": reaches("Rule 3 of the cluster names it.")},
                {"name": "office", "uses": uses(used("cluster", 1), used("node", 0, "node1")), "write_blocked": reaches("Rule 1 of the cluster names it.")},
                {"name": "partners", "uses": uses(guests=[WEB1]), "write_blocked": None}, {"name": "spare", "uses": uses(), "write_blocked": None}],
    "ipsets": [{"name": "management", "entries_digest": "$ipset:management", "uses": uses(used("builtin"), used("cluster", 0)), "write_blocked": OWN_NAME["management"]},
               {"name": "printers", "entries_digest": None, "uses": uses(), "write_blocked": None},
               {"name": "suppliers", "entries_digest": "$ipset:suppliers", "uses": uses(guests=[WEB1]), "write_blocked": None}],
    "errors": [],
}
# GET /firewall/choices: what a rule of a security group, and an entry of an IP set of the cluster, may name
REFS = [{"type": "alias", "scope": "dc", "name": "monitoring", "ref": "dc/monitoring", "comment": None}, {"type": "alias", "scope": "dc", "name": "office", "ref": "dc/office", "comment": "Head office"},
        {"type": "alias", "scope": "dc", "name": "partners", "ref": "dc/partners", "comment": None}, {"type": "alias", "scope": "dc", "name": "spare", "ref": "dc/spare", "comment": None},
        {"type": "ipset", "scope": "dc", "name": "management", "ref": "+dc/management", "comment": "Who may reach the nodes"},
        {"type": "ipset", "scope": "dc", "name": "printers", "ref": "+dc/printers", "comment": "Not used yet"},
        {"type": "ipset", "scope": "dc", "name": "suppliers", "ref": "+dc/suppliers", "comment": "Suppliers"},
        {"type": "ipset", "scope": "sdn", "name": "vnet1-all", "ref": "+sdn/vnet1-all", "comment": "VNet vnet1"}]


def check_body(op, tail, body):
    """The body of `check` for the same change: `op`, the route's body, and `group`, `pos` or `name` from its path."""
    parts = tail.split("/")
    where = {}
    if len(parts) > 2:
        where["group" if parts[1] == "groups" else "name"] = parts[2]
    if len(parts) > 4:
        where["pos"] = int(parts[4]) if parts[4].isdigit() else parts[4]
    return {"op": op, **where, **body}


def request(lab, op, check=False, tail=None, over=None):
    method, path, body = REQUESTS[op]
    path, body = tail or path, filled({**body, **(over or {})}, lab.digests())
    return lab.do("POST", "/check", check_body(op, path, body)) if check else lab.do(method, path, body)


def situation(make, name):
    """The cluster in which COMMON or FOR_GUESTS answers `name`."""
    lab = make(role=None) if name == "signed out" else make(role="viewer") if name == "viewer" else make(sources=()) if name == "guard not set" else make(writes=False) if name == "no ops token" \
        else make(console_guest=STATEMENTS[name]) if name in STATEMENTS else make()
    lab.paths = PATHS.get(name, {})
    if name == "no intent header":
        lab.c.headers["X-Overvisor-Intent"] = ""
    if name == "a node with an odd name":
        lab.up.cluster.resources.append({"type": "node", "id": "node/node_6", "node": "node_6", "status": "online"})
    if name in LEFT:
        lab.up.cluster.resources.append(LEFT[name])
    if name == "no guest agent":
        lab.up.hook = lambda q: httpx.Response(500, json={"data": None, "message": "QEMU guest agent is not running"}) if "/agent/" in q.url.path else None
    return lab


def test_every_route_has_its_example():
    from app import fwcluster
    assert list(REQUESTS) == list(fwcluster.OPS)


@pytest.mark.parametrize("op", REQUESTS)
def test_accepted(dc, op):  # noqa: F811
    same(request(dc, op, check=True), 200, CHECKED[op])
    assert dc.sent() == [] and dc.audit() == []
    r = request(dc, op)
    same(r, 200, SAVED)
    assert len(dc.sent()) == 1 and dc.audit()[-1]["result"] == {k: v for k, v in RESULTS["saved"].items() if k != "basis" or op in GUESTS}


@pytest.mark.parametrize("name", [*COMMON, *FOR_GUESTS])
@pytest.mark.parametrize("op", REQUESTS)
def test_refused_the_same_way_everywhere(make_dc, op, name):  # noqa: F811
    lab = situation(make_dc, name)
    over = {"bad digest": {"digest": "xyz"}, "changed": {"digest": "a" * 40}}.get(name)
    for check in (True, False):
        r = request(lab, op, check, over=over)
        if name in FOR_GUESTS and op not in GUESTS:  # nobody uses it
            assert r.status_code == 200, r.text
            continue
        same(r, *(COMMON.get(name) or FOR_GUESTS[name]))
        assert lab.sent() == []
        if name in RESULTS and not check:
            assert lab.audit()[-1]["result"] == {k: v for k, v in RESULTS[name].items() if k != "basis" or op in GUESTS or name == "stated guest missing"}


@pytest.mark.parametrize("op, tail, over, refusal", REACHES)
def test_what_reaches_a_node(dc, op, tail, over, refusal):  # noqa: F811
    for check in (False, True):
        same(request(dc, op, check, tail, over), 409, guard(refusal))
    assert dc.sent() == []


@pytest.mark.parametrize("rules, inner, op, tail, over, refusal", THROUGH)
def test_what_reaches_a_node_through_others(dc, rules, inner, op, tail, over, refusal):  # noqa: F811
    dc.paths = {"/nodes/node3/firewall/rules": [{**r, "pos": i, "digest": "x"} for i, r in enumerate(rules)]}
    if inner:
        dc.dc["group_rules"]["webservers"].append(inner)
    for check in (False, True):
        same(request(dc, op, check, tail, over), 409, guard(refusal))
    assert dc.sent() == []


def test_an_alias_in_the_set_of_the_management(dc):  # noqa: F811
    dc.dc["entries"]["management"].append({"cidr": "dc/spare"})
    for op in ("alias_edit", "alias_delete"):
        for check in (False, True):
            same(request(dc, op, check), 409, guard(HELD))
    assert dc.sent() == []


@pytest.mark.parametrize("op", GUESTS)
def test_what_reaches_a_vnet(dc, op):  # noqa: F811
    rule = {"type": "group", "action": "webservers"} if not op.startswith("entry") else {"type": "forward", "action": "DROP", "dest": "+suppliers"}
    dc.paths = {"/cluster/sdn/vnets": [{"vnet": "vnet1", "zone": "zone1", "type": "vnet"}], "/cluster/sdn/vnets/vnet1/firewall/rules": [{**rule, "enable": 0, "pos": 0, "digest": "x"}]}
    for check in (False, True):
        same(request(dc, op, check), 409, guard(VNET))
    assert dc.sent() == []


@pytest.mark.parametrize("op, tail, over, status, answer", SPECIFIC)
def test_refused_for_one_route(dc, op, tail, over, status, answer):  # noqa: F811
    same(request(dc, op, tail=tail, over=over), status, answer)
    if answer["error"] == "confirm_mismatch":  # the typed name is the one thing that `check` reports instead of refusing
        same(request(dc, op, True, tail, over), 200, {**CHECKED[op], "confirm_needed": True})
    else:
        same(request(dc, op, True, tail, over), status, answer)
    assert dc.sent() == []


def test_a_rule_that_has_an_interface(dc):  # noqa: F811
    dc.dc["group_rules"]["webservers"][2]["iface"] = "net0"
    for rule in (RULE, {**RULE, "iface": "net0"}):
        for check in (False, True):
            same(request(dc, "rule_edit", check, over={"rule": rule}), 400, invalid(iface=NO_IFACE if rule.get("iface") else HAS_IFACE))
    assert dc.sent() == [] and request(dc, "rule_delete", tail="/groups/webservers/rules/2").status_code == 200


@pytest.mark.parametrize("op, tail, over, answer", IN_USE)
def test_in_use(dc, op, tail, over, answer):  # noqa: F811
    if op == "group_delete":
        dc.dc["group_rules"]["webservers"].clear()
    for check in (False, True):
        same(request(dc, op, check, tail, over), 409, answer)
    assert dc.sent() == []


def test_not_empty(dc):  # noqa: F811
    dc.state()["rules"].pop()
    for check in (False, True):
        same(request(dc, "ipset_delete", check, "/ipsets/suppliers", {"confirm": "suppliers"}), 409,
             {"error": "not_empty", "detail": "This IP set still has 4 entries: remove them first", "entries": 4})


def test_an_address_of_the_other_ip_version(dc):  # noqa: F811
    dc.dc["group_rules"]["backup-clients"][0]["source"] = "dc/spare"
    dc.state()["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 0, "source": "spare"})  # the bare form: the guest has no alias of its own of that name
    six = {"cidr": "2001:db8::81", "rename": None}
    for check in (False, True):
        same(request(dc, "alias_edit", check, over=six), 409, OTHER_VERSION)
    assert dc.sent() == [] and request(dc, "alias_edit", over={"rename": None}).status_code == 200
    same(request(dc, "alias_edit", True, "/aliases/partners", six), 200, {**CHECKED["alias_edit"], "guests": [WEB1]})  # an IP set may hold both versions


@pytest.mark.parametrize("op, tail, over, field", [("alias_edit", None, {"rename": None}, "cidr"), ("alias_edit", None, {"cidr": "10.20.0.81", "rename": "other"}, "rename"), ("alias_delete", None, {}, "name"),
                                                   ("alias_add", None, {"name": "gone"}, "name"), ("alias_edit", None, {"rename": "gone", "cidr": "10.20.0.81"}, "rename")])
def test_an_alias_that_the_ip_filter_of_a_guest_names(dc, op, tail, over, field):  # noqa: F811
    dc.state()["entries"]["ipfilter-net0"].append({"cidr": "gone" if "gone" in over.values() else "spare"})
    for check in (False, True):
        same(request(dc, op, check, tail, over), 400, invalid(**{field: FILTERS}))
    assert dc.sent() == []


def test_the_name_is_needed(dc):  # noqa: F811
    """web1 still accepts Ping; web2 has only the group."""
    dc.state("node5/252")["rules"][:] = [{"type": "group", "action": "webservers", "enable": 1}]
    dc.dc["group_rules"]["webservers"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1, "macro": "HTTPS"}]
    tail = "/groups/webservers/rules/0"
    for wrong in (None, "web2"):
        same(request(dc, "rule_delete", tail=tail, over={"confirm": wrong}), 409, CONFIRM)
        same(request(dc, "rule_delete", True, tail, {"confirm": wrong}), 200, {"ok": True, "confirm_needed": True, "guests": [WEB1, WEB2], "closes": [WEB2]})
    same(request(dc, "rule_delete", True, tail, {"confirm": "webservers"}), 200, {"ok": True, "confirm_needed": False, "guests": [WEB1, WEB2], "closes": [WEB2]})
    drop = {"rule": {"type": "in", "action": "DROP", "enable": True}}
    same(request(dc, "rule_add", over=drop), 409, CONFIRM_BOTH)  # before web1's own rule for Ping
    assert dc.sent() == [] and request(dc, "rule_delete", tail=tail, over={"confirm": "webservers"}).status_code == 200
    same(request(dc, "rule_add", True, over={**drop, "digest": None}), 200, {"ok": True, "confirm_needed": True, "guests": [WEB1, WEB2], "closes": [WEB1]})  # web2 was closed already


@pytest.mark.parametrize("op, tail, over, answer", [
    ("entry_delete", None, {"cidr": "dc/partners"}, CONFIRM_SET), ("entry_edit", None, {"cidr": "dc/partners"}, CONFIRM_SET), ("alias_edit", "/aliases/partners", {"cidr": "0.0.0.0/0", "rename": None}, CONFIRM_ALIAS)])
def test_the_name_is_needed_for_what_a_rule_names(dc, op, tail, over, answer):  # noqa: F811
    dc.state()["rules"][:] = [{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "8443", "source": "+dc/suppliers"}]
    dc.dc["entries"]["suppliers"][:] = [{"cidr": "dc/partners"}]
    facts = {"ok": True, "guests": [WEB1], "closes": [WEB1]}
    for wrong in (None, "web1"):
        same(request(dc, op, False, tail, {**over, "confirm": wrong}), 409, answer)
        same(request(dc, op, True, tail, {**over, "confirm": wrong}), 200, {**facts, "confirm_needed": True})
    right = {**over, "confirm": "partners" if op == "alias_edit" else "suppliers"}
    same(request(dc, op, True, tail, right), 200, {**facts, "confirm_needed": False})
    assert dc.sent() == []
    same(request(dc, op, False, tail, right), 200, SAVED)


@pytest.mark.parametrize("op, over", [("ipset_add", {"name": "vnet1-all"}), ("ipset_edit", {"rename": "vnet1-all"})])
def test_a_name_that_is_sdns(dc, op, over):  # noqa: F811
    dc.state()["rules"].append({"type": "in", "action": "ACCEPT", "enable": 1, "source": "+vnet1-all"})
    for check in (False, True):
        same(request(dc, op, check, over=over), 409, TAKES_SDNS)
    assert dc.sent() == []


@pytest.mark.parametrize("name", COMMON_WRITE)
@pytest.mark.parametrize("op", REQUESTS)
def test_refused_after_or_by_the_audit(dc, op, name):  # noqa: F811
    def hook(q):
        if q.method == "GET" or name == "audit":
            return None
        if name == "Proxmox says that the digest is old":
            return httpx.Response(500, json={"data": None, "message": "detected modified configuration - file changed by other user? Try again."})
        if name == "Proxmox refuses, not read again":
            dc.paths = {"/cluster/firewall/groups": 500, "/cluster/firewall/aliases": 500, "/cluster/firewall/ipset": 500}
        if name in ("Proxmox refuses", "Proxmox refuses, not read again"):
            return httpx.Response(500, json={"data": None, "message": "disk full"})
        if name in ("Proxmox's answer is lost", "Proxmox saves and refuses"):
            form = dict(parse_qsl(q.content.decode(), keep_blank_values=True)) if q.method != "DELETE" else dict(q.url.params)
            assert dc.up.cluster.write(q.method, q.url.path.removeprefix("/api2/json"), form)[0] == 200  # saved all the same
            return httpx.Response(596, json={"data": None}) if name == "Proxmox's answer is lost" else httpx.Response(500, json={"data": None, "message": "disk full"})
        if name == "Proxmox names a parameter":
            return httpx.Response(400, json={"data": None, "message": "Parameter verification failed.", "errors": {"cidr": "no"}})
        raise httpx.ReadTimeout("x", request=q)
    dc.up.hook = hook
    if name == "audit":
        os.chmod(dc.audit_dir, 0o500)
    try:
        r = request(dc, op)
    finally:
        os.chmod(dc.audit_dir, 0o700)
    same(r, *COMMON_WRITE[name])


# ---- the reads ----

@pytest.mark.parametrize("role", ["viewer", "admin"])
def test_objects(make_dc, role):  # noqa: F811
    lab = make_dc(role=role)
    want = {**OBJECTS_ANSWER, "ipsets": [filled(s, lab.digests()) for s in OBJECTS_ANSWER["ipsets"]]}
    assert lab.fire(tail="/objects") == want


@pytest.mark.parametrize("name, blocked", [("guard not set", NOT_SET), ("no ops token", NO_OPS), ("a node is offline", OFFLINE), ("stated guest missing", MISSING), ("stated guest paused", MISSING_PAUSED),
                                           ("nftables", NFTABLES), ("backend not read", BACKEND_UNREAD), ("another version", VERSION), ("version not read", VERSION_UNREAD), ("another version, and an update waits", VERSION)])
def test_objects_of_a_cluster_that_takes_no_change(make_dc, name, blocked):  # noqa: F811
    """Every object then has `write_blocked: null` of its own: the cluster's says it."""
    d = situation(make_dc, name).fire(tail="/objects")
    assert (d["writable"], d["write_blocked"]) == (False, blocked)
    assert d["groups"][2] == OBJECTS_ANSWER["groups"][2] and d["aliases"][1]["uses"] == OBJECTS_ANSWER["aliases"][1]["uses"]
    assert {x["write_blocked"] and x["write_blocked"]["check"] for k in ("groups", "aliases", "ipsets") for x in d[k]} == {None}


@pytest.mark.parametrize("name, blocked", [("console guest", CONSOLE), ("no guest agent", UNKNOWN), ("stated guest", STATED), ("outside is stated", DISAGREE_OUTSIDE)])
def test_objects_that_the_console_uses(make_dc, name, blocked):  # noqa: F811
    d = situation(make_dc, name).fire(tail="/objects")
    assert d["writable"] is True and d["groups"][2] == {**OBJECTS_ANSWER["groups"][2], "write_blocked": blocked}
    assert [x["write_blocked"] for x in d["aliases"]][2:] == [blocked, None] and d["groups"][0]["write_blocked"] is None


def test_objects_when_something_was_not_read(make_dc):  # noqa: F811
    """partial everywhere, and nothing can be changed; what is certain is still said first where the guard says it first."""
    d = situation(make_dc, "a guest not read").fire(tail="/objects")
    assert d["groups"][0] == {"group": "backup-clients", "uses": {**uses(), "partial": True}, "write_blocked": UNREAD_GUEST}
    assert d["ipsets"][0]["write_blocked"] == UNREAD_GUEST and d["errors"] == [{"scope": "guest.rules", "node": "node5", "vmid": 236, "error": "not_permitted"}]


def test_choices(dc):  # noqa: F811
    r = dc.do("GET", "/choices")
    assert r.status_code == 200 and r.json()["data"] == {"macros": CHOICES["macros"], "refs": REFS, "errors": []}


def test_too_many(dc):  # noqa: F811
    """120 checks a minute for one person, those of a guest's firewall counted with them."""
    body = {"op": "group_add", **filled(REQUESTS["group_add"][2], dc.digests()), "name": "x"}
    r = [dc.c.post(dc.url("/check"), json=body) for _ in range(121)][-1]
    same(r, 429, {"error": "rate_limited", "detail": "Too many checks in a minute; wait a moment"})
