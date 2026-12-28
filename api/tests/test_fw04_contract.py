# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: one example answer per route and status, as literals, for the mock of the page's tests. Every one of them is
what the API really answers: the tests make the request and compare the whole body. What is not here is as in test_fw03_contract.py.

    POST                 /firewall/rules                 {digest, rule}               a new rule is rule 0
    PUT, DELETE          /firewall/rules/{pos}           {digest, rule}; {digest}
    POST                 /firewall/rules/{pos}/move      {digest, to}                 to: the position it has afterwards
    PUT                  /firewall/options               {digest, policy_in}          null: not set any more, which is Proxmox's DROP
    POST                 /firewall/enable                {digest, enable, confirm}    confirm: the cluster's name, `name` in GET /firewall/doors
    POST                 /firewall/check                 {op, …}: the operations of phase 3 and cluster_rule_add, cluster_rule_edit, cluster_rule_move,
                                                         cluster_rule_delete, cluster_options, enable
    GET                  /firewall/doors                 every signed-in person: the table, live and with the firewall on
    GET                  /firewall/watch                 every signed-in person: the check after the last change. It asks Proxmox nothing: poll it every 2 s
                                                         while `state` is one of RUNNING

Until the routes are there these tests fail; the shapes are fixed.

Paths are below /api/v1/clusters/{cid}/firewall. In a body `$rules` and `$options` are the digests of the cluster's rules and options as `GET /firewall` shows
them; the others are those of phase 3. DOORS is the list of all doors, WATCH a watch (below). An answer has no other key than
the ones here. The cluster is that of tests/fwlab4.py."""
import os

import pytest

from tests.fwlab import WEB1, WEB2
from tests.fwlab4 import NODES, doors, make_doors, shut  # noqa: F401  (fixtures)
from tests.test_fw02_contract import cluster_status, filled, guard, same
from tests.test_fw02_write import make_lab  # noqa: F401
from tests.test_fw03_contract import CHANGED, IT, MISSING, NO_OPS, NOT_SET, OFFLINE, PATHS as PATHS_3, REQUESTS as REQUESTS_3, STATEMENTS, WHOLE_UNREAD, check_body as check_body_3, invalid, no

DOORS, WATCH = object(), object()
RULE = {"type": "in", "action": "ACCEPT", "enable": True, "macro": None, "proto": "tcp", "source": "dc/office", "dest": None, "sport": None, "dport": "9090", "log": "nolog", "comment": "Metrics"}

# op → (method, path below /firewall, body): a request that is accepted
REQUESTS = {
    "cluster_rule_add": ("POST", "/rules", {"digest": "$rules", "rule": RULE}),
    "cluster_rule_edit": ("PUT", "/rules/3", {"digest": "$rules", "rule": RULE}),
    "cluster_rule_move": ("POST", "/rules/0/move", {"digest": "$rules", "to": 1}),
    "cluster_rule_delete": ("DELETE", "/rules/3", {"digest": "$rules"}),
    "cluster_options": ("PUT", "/options", {"digest": "$options", "policy_in": "REJECT"}),
    "enable": ("POST", "/enable", {"digest": "$options", "enable": False, "confirm": "acme-lab"}),
}
# what the watch calls them
WHAT = {"cluster_rule_add": "a new rule 0 of the cluster", "cluster_rule_edit": "the change of rule 3 of the cluster", "cluster_rule_move": "the move of rule 0 of the cluster to position 1",
        "cluster_rule_delete": "the deletion of rule 3 of the cluster", "cluster_options": "the change of policy_in to REJECT", "enable": "turning on the cluster's firewall"}
# firewall, objects: always null. The answer does not wait for the page's data: the page asks GET /firewall and GET /firewall/objects itself, and reads what is saved now.
# The same holds for every operation of phase 3 on the cluster's objects.
SAVED = {"ok": True, "firewall": None, "objects": None, "watch": WATCH}
# "watch": null, and nothing new in GET /firewall/watch: turning the firewall off, because it closes no door; and every change of rules, `policy_in` or an object while the cluster's
# firewall is off before it and after it, because no node loads it. Turning it on always has a watch.

# ---- the doors ----

# peers_migration: migrations and replications without encryption, on their own ports; it passes when they are encrypted. served: the storage that the node serves to
# the other nodes, Ceph included; it passes when it serves none. Both are there for every node, always, one row each: when several storages do not get through, `by`
# is about the first, and `detail` ends with "The same is true of: …"
CHECKS = ["console", "admin_web", "admin_ssh", "peers_web", "peers_ssh", "peers_migration", "corosync", "served", "outbound", "overvisor_guest"]
# One row per node and check, for corosync one per link. link: null for every other check, and when no link is known. verdict: pass | blocked | unknown.
# by: what decides, or null (nothing of the firewall): {level: cluster, pos[, group, group_pos]} | {level: node, node, pos[, group, group_pos]} |
# {level: builtin, builtin: management|corosync|blacklist} | {level: policy, policy: policy_in|policy_out} | {level: option, option: enable|ndp, node: node3|null} |
# {level: option, option: enable, vmid}. detail: what lets it through, or what is wrong and the way out. The words are app/fweval.py's.
ROWS = {
    "passes by a rule": {"node": "node1", "check": "admin_web", "link": None, "verdict": "pass", "by": {"level": "cluster", "pos": 1}, "detail": "Let through by rule 1 of the cluster."},
    "passes by Proxmox's own rule": {"node": "node1", "check": "corosync", "link": 0, "verdict": "pass", "by": {"level": "builtin", "builtin": "corosync"},
                                     "detail": "Let through by Proxmox's own rule for corosync."},
    "the node's firewall is off": {"node": "node5", "check": "console", "link": None, "verdict": "pass", "by": {"level": "option", "option": "enable", "node": "node5"},
                                   "detail": "The firewall of node5 itself is off."},
    "serves nothing": {"node": "node1", "check": "served", "link": None, "verdict": "pass", "by": None, "detail": "No storage in Proxmox's list is on an address of node1."},
    "encrypted": {"node": "node1", "check": "peers_migration", "link": None, "verdict": "pass", "by": None, "detail": "Migrations are encrypted and go through SSH."},
}
# node3 serves an NFS storage to the other four, and no rule lets them in: STORAGE is what Proxmox's /storage has then beside the example's
STORAGE = {"storage": "nas3", "type": "nfs", "server": "10.20.0.23", "export": "/srv/nas3", "path": "/mnt/pve/nas3", "content": "images", "options": "vers=4.2", "shared": 1}
SERVED_ROW = {"node": "node3", "check": "served", "link": None, "verdict": "blocked", "by": {"level": "policy", "policy": "policy_in"},
              "detail": "The NFS storage nas3, which node3 serves to node1, node2, node4, node5. Tcp 2049 from 10.20.0.21 to 10.20.0.22 and others to 10.20.0.23 is not let through: "
                        "the cluster's policy_in DROP. Add the rule IN ACCEPT -p tcp -dport 2049 for these sources."}
# the same without vers=4 in its options: then NFS needs ports that are not fixed. "by" is still what stops the first that is missing
SERVED_UNKNOWN = {**SERVED_ROW, "verdict": "unknown",
                  "detail": "The NFS storage nas3, which node3 serves to node1, node2, node4, node5. Without vers=4 in its options NFS needs ports that are not fixed: set an option like vers=4.2 at the "
                            "storage, or let in everything from the nodes that use it. A connection from 10.20.0.21 to 10.20.0.22 and others to 10.20.0.23 is not let through: the cluster's policy_in DROP. "
                            "Add the rule IN ACCEPT for these sources, without ports."}
SERVED_OPEN = {**SERVED_ROW, "verdict": "pass", "by": {"level": "cluster", "pos": 0}, "detail": "Let through by rule 0 of the cluster."}
MIGRATION_ROW = {"node": "node3", "check": "peers_migration", "link": None, "verdict": "pass", "by": {"level": "builtin", "builtin": "management"},
                 "detail": "Let through by Proxmox's own rule for the IP set management."}  # with migration: insecure, on an iptables node
SHUT_ROW = {"node": "node1", "check": "admin_ssh", "link": None, "verdict": "blocked", "by": {"level": "cluster", "pos": 0},
            "detail": "Tcp 22 from 10.20.9.0 to 10.20.9.15 to 10.20.0.21 is not let through: rule 0 of the cluster. Add the rule IN ACCEPT -p tcp -dport 22 for these sources above it, "
                      "or change that rule."}
OFF_ROW = {"node": "node1", "check": "admin_ssh", "link": None, "verdict": "pass", "by": {"level": "option", "option": "enable", "node": None}, "detail": "The cluster's firewall is off."}

STARTS = [{"vmid": 224, "node": "node1", "name": "files1"}, {"vmid": 227, "node": "node2", "name": "cms1"}, {"vmid": 248, "node": "node3", "name": "stock1"},
          {"vmid": 250, "node": "node5", "name": "proxy1"}, WEB1, WEB2, {"vmid": 265, "node": "node1", "name": "queue1"}]

DARK = [g for g in STARTS if g["vmid"] in (250, 265)]

# GET /firewall/doors → data. Red is only "blocked". `live`: as it is; `on`: as it would be with the firewall on (the same when it is on).
# starts: what turning it on makes filter: the guests whose own firewall is on, and those of them that then accept no new inbound connection,
# whatever their rules said before: while it is off nothing filters. proxy1 has no rule, queue1 none that is on, and both the policy DROP.
# write_blocked: why this cluster takes none of these changes at all, as in GET /firewall/objects; turning the firewall off is always possible for an admin.
# enabled: null when it could not be read. errors: what could not be read, as in GET /firewall
DOORS_ANSWER = {"name": "acme-lab", "enabled": True, "digest": "$options", "writable": True, "write_blocked": None, "live": DOORS, "on": DOORS,
                "starts": {"guests": STARTS, "closes": DARK}, "watch": None, "errors": []}

# ---- check ----

# doors: every door after the change. guests, closes: for `enable: true` as `starts`; for an object of phase 3 as there; else empty
CHECKED = {op: {"ok": True, "confirm_needed": False, "guests": [], "closes": [], "doors": DOORS} for op in REQUESTS}
# Phase 3's operations get `doors` in `check`, and `watch` in the saved answer, only when a rule of the cluster or of a node, or Proxmox itself, uses the object

# ---- the refusals, in the order they are looked for ----

NO_ADMINS = no("guard_not_set", "The lockout guard is not set up for this cluster: Overvisor does not know where the admins come from.",
               "Set firewall_guard.admin_sources for this cluster in clusters.json, then restart the API.")
SILENT = no("endpoint_silent", "These addresses in clusters.json do not answer: 10.20.0.24:8006. Overvisor checks after the change whether all of them still do.",
            "Bring the node back, or take the address out of clusters.json and restart the API.")
WATCHED = {"error": "watch_running", "detail": "Overvisor is still checking the change before this one (a new rule 0 of the cluster). Wait until it has ended, or turn the cluster's firewall off."}
TOO_SLOW = no("read_too_slow", "Reading the firewall of 7 guests took longer than 20 s. That is too long to judge a change on.",
              "Try again when the nodes are less busy, or make the change in Proxmox.")
MOVING = no("ha_moving", "HA is moving vm:214 now.", "Wait until it has ended and try again.")
EVERY = "Nothing was sent: after a change every door must be open on every node."
ALREADY = f"{EVERY} One is not open now either. Until all are, only a change that opens all of them is let through, and turning the cluster's firewall off."


def door(row, rows, fix=EVERY):
    """409 `lockout_guard` of the evaluator: `check`, `node`, `link`, `verdict`, `by` are those of the first row that does not pass, `doors` has all of them."""
    words = {"console": "Overvisor to port 8006", "admin_web": "the admins to port 8006", "admin_ssh": "the admins to SSH", "peers_web": "the other nodes to port 8006",
             "peers_ssh": "the other nodes to SSH", "peers_migration": "migrations without encryption", "corosync": "corosync", "served": "the storage that the node serves to the others", "outbound": "what the node sends", "overvisor_guest": "the guest that carries Overvisor"}[row["check"]]
    reason = f"{row['node']}, {words}: {row['detail']}"
    return {"error": "lockout_guard", "detail": f"{reason} {fix}", "check": row["check"], "reason": reason, "fix": fix, "node": row["node"], "link": row["link"], "verdict": row["verdict"],
            "by": row["by"], "doors": rows}


SHUT_ROWS = [{**SHUT_ROW, "node": n, "detail": SHUT_ROW["detail"].replace("10.20.0.21", f"10.20.0.2{i}")} for i, n in enumerate(NODES[:4], 1)]  # node5's own firewall is off
DROP_SSH = {"type": "in", "action": "DROP", "enable": True, "proto": "tcp", "dport": "22", "source": "10.20.9.0/28"}

# The same for every route but `enable: false`: name → (status, answer)
COMMON = {
    "signed out": (401, {"error": "unauthenticated", "detail": "missing token"}),
    "viewer": (403, {"error": "forbidden", "detail": "Needs overvisor-admins"}),
    "no ops token": (503, {"error": "writes_not_configured", "detail": "Writes not configured: the ops token is not installed"}),
    "bad digest": (400, {"error": "invalid", "detail": "Not sent to Proxmox: digest: a digest is up to 64 hex characters", "errors": {"digest": "a digest is up to 64 hex characters"}}),
    "guard not set": (409, guard(NOT_SET)),
    "admins not set": (409, guard(NO_ADMINS)),
    "a node is offline": (409, guard(OFFLINE)),
    "cluster not read": (409, guard(WHOLE_UNREAD)),
    "stated guest missing": (409, guard(MISSING)),
    "an address is silent": (409, guard(SILENT)),
    "changed": (409, CHANGED),
    "read fails": (502, {"error": "pve_error", "upstream_status": 400}),
}
# and what holds for turning it off too
ALSO_OFF = ("signed out", "viewer", "no ops token", "bad digest", "changed")
PATHS = {**{k: PATHS_3[k] for k in ("a node is offline", "cluster not read", "read fails")}}

NO_IFACE = "a rule of the cluster has no interface here: it would have to exist on every node. Set it in Proxmox"
HAS_IFACE = "this rule has an interface, which Overvisor cannot set for the cluster: change it in Proxmox"
FORWARD = "this is a forward rule, which Overvisor does not change: change it in Proxmox"
# One route each: (op, other path or None, changes to the body, status, answer)
SPECIFIC = [
    ("cluster_rule_add", None, {"rule": DROP_SSH}, 409, door(SHUT_ROWS[0], SHUT_ROWS)),
    ("cluster_rule_add", None, {"rule": {**RULE, "iface": "vmbr0"}}, 400, invalid(iface=NO_IFACE)),
    ("cluster_rule_add", None, {"rule": {**RULE, "type": "forward"}}, 400, invalid(type="Input should be 'in', 'out' or 'group'")),
    ("cluster_rule_add", None, {"rule": {"type": "group", "action": "gone", "enable": True}}, 400, invalid(action="there is no security group of that name")),
    ("cluster_rule_add", None, {"rule": {**RULE, "source": "+guest/members"}}, 400, invalid(source="the cluster has no alias or IP set like that")),
    ("cluster_rule_add", None, {"digest": None}, 409, CHANGED),
    ("cluster_rule_edit", "/rules/2", {}, 400, invalid(type=FORWARD)),
    ("cluster_rule_edit", "/rules/9", {}, 404, {"error": "not_found", "detail": "There is no rule 9"}),
    ("cluster_rule_edit", "/rules/x", {}, 400, {"error": "bad_request", "detail": "a rule's position is a number"}),
    ("cluster_rule_move", None, {"to": 7}, 400, invalid(to="another position, from 0 to 4")),
    ("cluster_options", None, {"policy_in": "DROP"}, 400, invalid(policy_in="is DROP already")),
    ("cluster_options", None, {"policy_in": "drop"}, 400, invalid(policy_in="Input should be 'ACCEPT', 'REJECT' or 'DROP'")),
    ("cluster_options", None, {"policy_out": "DROP"}, 400, invalid(policy_out="unknown field")),
    ("enable", None, {"confirm": None}, 409, {"error": "confirm_mismatch", "detail": "Type the name (acme-lab) to confirm"}),
    ("enable", None, {"confirm": "acme"}, 409, {"error": "confirm_mismatch", "detail": "Type the name (acme-lab) to confirm"}),
    ("enable", None, {"enable": True}, 400, invalid(enable="the cluster's firewall is on already")),
]
AUDIT_FAILED = {"error": "audit_failed", "detail": "The audit log could not be written, so nothing was sent to Proxmox."}
STATE_FAILED = {"error": "state_failed", "detail": "The way back could not be written down, so nothing was sent to Proxmox."}
# Proxmox's own refusals (502 pve_refused, 504 write_uncertain, 409 changed) are those of phase 3. After write_uncertain there is a watch too: GET /firewall/watch.

# An object that a rule of the cluster or of a node names cannot be deleted or renamed. used_by has {level: cluster, rule} and {level: node, node, rule} beside
# the forms of phase 3: (op, path, changes, answer)
IN_USE = [
    ("alias_delete", "/aliases/office", {"confirm": "office"},
     {"error": "in_use", "detail": "This alias is still used by rule 1 of the cluster, rule 0 of node1", "used_by": [{"level": "cluster", "rule": 1}, {"level": "node", "node": "node1", "rule": 0}]}),
    ("alias_edit", "/aliases/office", {"rename": "head-office", "cidr": "10.20.9.0/24"},
     {"error": "in_use", "detail": "This alias is still used by rule 1 of the cluster, rule 0 of node1", "used_by": [{"level": "cluster", "rule": 1}, {"level": "node", "node": "node1", "rule": 0}]}),
]
# an object that reaches the nodes and may be changed: (op, path, changes to phase 3's request, what the watch calls it)
REACHING = [
    ("entry_add", "/ipsets/management/entries", {"digest": "$ipset:management", "cidr": "10.20.7.0/24"}, "a new entry 10.20.7.0/24 of the IP set management"),
    ("entry_delete", "/ipsets/management/entries", {"digest": "$ipset:management", "cidr": "dc/old-office"}, "the deletion of the entry dc/old-office of the IP set management"),
    ("alias_edit", "/aliases/office", {"rename": None, "cidr": "10.20.8.0/23", "comment": "Head office"}, "the change of the alias office"),
    ("ipset_add", None, {"name": "blacklist"}, "the new IP set blacklist"),
]
# and one that may not: SSH closes for the admins on the four nodes that filter. The answer is that of `door`
# for this one "unknown": rule 4 had an error before the change, and nobody can say what it means after it
CLOSING = ("entry_delete", "/ipsets/management/entries", {"digest": "$ipset:management", "cidr": "10.20.9.0/24"})

# ---- the watch ----

# the dialog says it before a change: these cannot be tried. Corosync: what is open stays open, so "quorate" does not prove that a corosync that is started again gets in
UNTESTED = ["SSH to the nodes", "the admins' addresses", "whether corosync gets in after a restart"]
# started, until: epoch seconds; `until` is when it passes if nothing fails, null once it has ended. ended: null while it runs
RUNNING = ("running", "undo_waiting", "undoing")
ENDED = ("passed", "undone", "undo_failed", "changed", "superseded", "interrupted")
NEW = "IN ACCEPT -source dc/office -p tcp -dport 9090"


def by_hand(place):
    """The four steps. place: where the rule is at that moment, or nothing when the list could not be read."""
    return [{**s, "text": s["text"].replace(NEW, NEW + place)} for s in WATCHES["undo_waiting"]["steps"]]


WATCHES = {
    # by_hand: while it runs, the steps for the case that nothing answers any more; the page keeps them, because it may not reach the API again. A rule is named by its text
    # and its position at that moment: "now rule 1", "which is not in the list now", or nothing when that could not be read. Empty once it has ended: then `steps` counts.
    # failed: what did not answer in the last look, in words. detail: a sentence for a person, null while it runs and nothing failed. steps: [{text, command}], what a person
    # can do now; empty unless it is needed. command: null, or one line for a node's console
    "running": {"op": "cluster_rule_add", "what": WHAT["cluster_rule_add"], "state": "running", "failed": [], "detail": None, "steps": []},
    "passed": {"op": "cluster_rule_add", "what": WHAT["cluster_rule_add"], "state": "passed", "failed": [], "detail": "All nodes answer, and the cluster is whole.", "steps": []},
    "undone": {"op": "cluster_rule_add", "what": WHAT["cluster_rule_add"], "state": "undone", "failed": ["10.20.0.24:8006 does not answer", "node4 is offline"],
               "detail": "After a new rule 0 of the cluster: 10.20.0.24:8006 does not answer; node4 is offline. Overvisor has taken the change back.", "steps": []},
    "undo_waiting": {"op": "cluster_rule_add", "what": WHAT["cluster_rule_add"], "state": "undo_waiting", "failed": ["the cluster is not quorate", "node3 is offline", "node4 is offline", "node5 is offline"],
                     "detail": "After a new rule 0 of the cluster: the cluster is not quorate; node3 is offline; node4 is offline; node5 is offline. The change cannot be taken back while no node with quorum "
                               "answers. Overvisor tries again for 30 minutes.",
                     "steps": [{"text": "On the console of every node: stop its firewall.", "command": "systemctl stop pve-firewall proxmox-firewall"},
                               {"text": "If the cluster still has no quorum: on one node only.", "command": "pvecm expected 1"},
                               {"text": f"In Proxmox, Datacenter, Firewall: delete the rule {NEW}.", "command": None},
                               {"text": "On the console of every node: start its firewall again.", "command": "systemctl start pve-firewall proxmox-firewall"}]},
}
WATCHES["undo_failed"] = {**WATCHES["undo_waiting"], "steps": by_hand(", now rule 0"), "state": "undo_failed", "failed": ["10.20.0.24:8006 does not answer", "node4 is offline"],
                          "detail": "After a new rule 0 of the cluster: 10.20.0.24:8006 does not answer; node4 is offline. Overvisor tried once to take the change back, and Proxmox refused it: disk full."}
WATCHES["changed"] = {**WATCHES["undo_failed"], "steps": by_hand(", now rule 1"), "state": "changed",
                      "detail": "After a new rule 0 of the cluster: 10.20.0.24:8006 does not answer; node4 is offline. Somebody has changed the cluster's firewall since, so Overvisor takes nothing back."}
# "changed" says: nothing was taken back, and why. With `steps` a person has to do something; without, there is nothing to do. It has these forms beside the one above:
# a door was not open before the change. Overvisor never sends the opposite then, and no step says to restore what was there
WATCHES["not open before"] = {"op": "cluster_rule_delete", "what": "the deletion of rule 0 of the cluster", "state": "changed", "failed": ["10.20.0.24:8006 does not answer", "node4 is offline"],
                              "detail": "After the deletion of rule 0 of the cluster: 10.20.0.24:8006 does not answer; node4 is offline. Before this change not every door was open (the admins to SSH: not open on "
                                        "node1, node2, node3, node4), so Overvisor does not take it back.",
                              "steps": [{"text": "On the console of every node: stop its firewall.", "command": "systemctl stop pve-firewall proxmox-firewall"},
                                        {"text": "If the cluster still has no quorum: on one node only.", "command": "pvecm expected 1"},
                                        {"text": "In Proxmox, Datacenter, Firewall: find the rule that stops the connection and change it. Do not undo the last change: it opened a door.", "command": None},
                                        {"text": "On the console of every node: start its firewall again.", "command": "systemctl start pve-firewall proxmox-firewall"}]}
# the doors are judged once more after the change. One is closed, by something else than this change: said once the time is over. `failed` has one line per kind of door
WATCHES["closed by another change"] = {"op": "cluster_rule_add", "what": WHAT["cluster_rule_add"], "state": "changed", "failed": ["the admins to port 8006: not open on node1, node2, node3, node4"],
                                       "detail": "After a new rule 0 of the cluster: the admins to port 8006: not open on node1, node2, node3, node4. Taking the change back would not repair that, so Overvisor "
                                                 "takes nothing back.",
                                       "steps": [{"text": "If Proxmox's web interface does not answer: on the console of every node, stop its firewall.", "command": "systemctl stop pve-firewall proxmox-firewall"},
                                                 {"text": "In Proxmox, Datacenter, Firewall: node1, the admins to port 8006: Tcp 8006 from 10.20.9.0 to 10.20.9.15 to 10.20.0.21 is not let through: the cluster's "
                                                          "policy_in DROP. Add the rule IN ACCEPT -p tcp -dport 8006 for these sources, or put them into the IP set management.", "command": None},
                                                 {"text": "If you stopped the firewall: start it again on every node.", "command": "systemctl start pve-firewall proxmox-firewall"}]}
# the change is not in Proxmox once the time is over: no answer came to it, or somebody took it back
WATCHES["not there"] = {"op": "cluster_rule_add", "what": WHAT["cluster_rule_add"], "state": "changed", "failed": [],
                        "detail": "All nodes answer, and the cluster is whole. But a new rule 0 of the cluster is not in Proxmox: it was not saved, or somebody has taken it back.", "steps": []}
# A door that this change closes together with somebody else's is a failure like a silent node: `undone`, with `failed` as in "closed by another change"
# the doors could not be judged once more: "passed" would say too much
WATCHES["doors not read"] = {"op": "cluster_rule_add", "what": WHAT["cluster_rule_add"], "state": "interrupted", "failed": [],
                             "detail": "After a new rule 0 of the cluster: all nodes answer, and the cluster is whole. But it could not be read again whether every door is open. Look at the access to the "
                                       "nodes.", "steps": []}
# undo_waiting has another reason when it is the audit log that cannot be written: `detail` names it
# superseded: the firewall was turned off meanwhile; interrupted: the check was not finished: the API stood still for more than 10 minutes, the doors
# could not be read again, or Overvisor itself failed. Both have a detail and no steps.

# the third step of `by_hand` right after each change, in "running" and in the answer of the change
HANDS = {"cluster_rule_add": f"delete the rule {NEW}, now rule 0.",
         "cluster_rule_edit": f"make the rule {NEW}, now rule 3, what it was: IN ACCEPT -source dc/monitoring -p udp -dport 161 (off).",
         "cluster_rule_move": "move the rule IN SSH(ACCEPT) -source +dc/management, now rule 1, back to position 0.",
         "cluster_rule_delete": "add the rule IN ACCEPT -source dc/monitoring -p udp -dport 161 (off) again; it was rule 3.",
         "cluster_options": "set Input Policy to DROP."}
for w_ in WATCHES.values():
    w_["by_hand"] = {"running": by_hand(", now rule 0"), "undo_waiting": w_["steps"]}.get(w_["state"], [])

# Activity: a row of its own with this action. Its params: {change: the audit id of the change, op, what, failed}
UNDO_ACTION = "firewall undo"
# the audit's lines of a saved change: attempt, `checked` with the verdicts before the call, result
CHECKED_LINE = {"doors": {"pass": 50, "blocked": 0, "unknown": 0}}


# ---- the tests ----

def check_body(op, tail, body):
    parts = tail.split("/")
    pos = {} if len(parts) < 3 else {"pos": int(parts[2]) if parts[2].isdigit() else parts[2]}
    return {"op": op, **pos, **body}


def request(lab, op, check=False, tail=None, over=None):
    if op in REQUESTS:
        method, path, body = REQUESTS[op]
        path, body = tail or path, filled({**body, **(over or {})}, lab.digests())
        return lab.do("POST", "/check", check_body(op, path, body)) if check else lab.do(method, path, body)
    method, path, body = REQUESTS_3[op]
    path, body = tail or path, filled({**body, **(over or {})}, lab.digests())
    return lab.do("POST", "/check", check_body_3(op, path, body)) if check else lab.do(method, path, body)


def all_doors(rows, nodes=NODES):
    assert [(r["node"], r["check"]) for r in rows] == [(n, c) for n in nodes for c in CHECKS] and all(set(r) == {"node", "check", "link", "verdict", "by", "detail"} for r in rows)
    return rows


def like(got, want):
    """The answer with DOORS and WATCH in the place of a right list and a right watch."""
    out = dict(got)
    for k, v in want.items():
        if v is DOORS:
            all_doors(out[k])
            out[k] = DOORS
        if v is WATCH:
            out[k] = WATCH if watch_is(out[k], WATCHES["running"], op=None) else out[k]
    return out


def watch_is(w, want, op="cluster_rule_add"):
    assert set(w) == {"id", "started", "until", "ended", *want}
    assert isinstance(w["id"], str) and isinstance(w["started"], (int, float))
    running = w["state"] in RUNNING
    assert (w["ended"] is None) == running and (w["until"] is not None) == (w["state"] == "running")
    skip = ("op", "what", "by_hand") if op is None else ()  # these are for the caller
    assert {k: v for k, v in w.items() if k in want and k not in skip} == {k: v for k, v in want.items() if k not in skip}
    return True


def situation(make, name):
    lab = make(role=None) if name == "signed out" else make(role="viewer") if name == "viewer" else make(sources=(), admins=(), console_guest=None) if name == "guard not set" \
        else make(admins=()) if name == "admins not set" else make(writes=False) if name == "no ops token" else make(console_guest=STATEMENTS[name]) if name in STATEMENTS else make()
    lab.paths = dict(PATHS.get(name, {}))
    if name == "an address is silent":
        lab.up.broken["https://10.20.0.24:8006"] = "connect"
    return lab


def test_every_route_has_its_example():
    from app import fwdoors
    assert list(REQUESTS) == list(fwdoors.OPS)


@pytest.mark.parametrize("op", REQUESTS)
def test_accepted(doors, op):  # noqa: F811
    want = CHECKED[op] if op != "enable" else {**CHECKED[op], "doors": DOORS}
    assert like(request(doors, op, check=True).json(), want) == want
    assert doors.sent() == [] and doors.audit() == []
    r = request(doors, op)
    assert r.status_code == 200, r.text
    want = SAVED if op != "enable" else {**SAVED, "watch": None}
    assert like(r.json(), want) == want
    assert len(doors.sent()) == 1
    if op != "enable":
        w = r.json()["watch"]
        assert (w["op"], w["what"]) == (op, WHAT[op])
        assert w["by_hand"] == [{**s, "text": f"In Proxmox, Datacenter, Firewall: {HANDS[op]}"} if s["command"] is None else s for s in WATCHES["running"]["by_hand"]]


def test_turning_it_on(doors):  # noqa: F811
    doors.dc["options"]["enable"] = 0
    body = {"enable": True, "confirm": None}
    got = request(doors, "enable", True, over=body).json()
    want = {**CHECKED["enable"], "confirm_needed": True, "guests": STARTS, "closes": DARK}
    assert like(got, want) == want and doors.sent() == []
    same(request(doors, "enable", over=body), 409, {"error": "confirm_mismatch", "detail": "Type the name (acme-lab) to confirm"})
    r = request(doors, "enable", over={**body, "confirm": "acme-lab"})
    assert r.status_code == 200 and r.json()["watch"]["what"] == WHAT["enable"] and doors.dc["options"]["enable"] == 1


@pytest.mark.parametrize("op", [op for op in REQUESTS if op != "enable"])
def test_no_watch_while_the_firewall_is_off(doors, op):  # noqa: F811
    """No node loads it, so the next change need not wait either. Turning it on has a watch (above)."""
    doors.dc["options"]["enable"] = 0
    for _ in range(2):
        assert like(request(doors, op, check=True).json(), CHECKED[op]) == CHECKED[op]
        r = request(doors, op) if op != "cluster_options" else request(doors, op, over={"policy_in": "ACCEPT" if doors.dc["options"].get("policy_in") == "REJECT" else "REJECT"})
        assert (r.status_code, r.json()) == (200, {**SAVED, "watch": None}), r.text
        doors.dc["options"].pop("policy_in", None)
        if op == "cluster_rule_add":
            doors.dc["rules"].pop(0)  # Proxmox has no use for the same rule twice
    assert doors.watch() is None and len(doors.sent()) == 2


def test_an_object_that_reaches_the_nodes_while_the_firewall_is_off(doors):  # noqa: F811
    doors.dc["options"]["enable"] = 0
    op, tail, over, _ = REACHING[0]
    r = request(doors, op, False, tail, over)
    assert (r.status_code, r.json()) == (200, {**SAVED, "watch": None}) and doors.watch() is None


def test_a_cluster_that_is_read_too_slowly(doors, monkeypatch):  # noqa: F811
    """The words say it: neither a guest nor a door is at fault."""
    import asyncio
    import httpx
    from app import fwview
    assert fwview.EVERYTHING_TIMEOUT == 20.0
    monkeypatch.setattr(fwview, "EVERYTHING_TIMEOUT", 0.3)
    get = httpx.AsyncClient.get

    async def slow(self, url, **kw):
        if "/251/firewall/" in str(url):
            await asyncio.sleep(1)
        return await get(self, url, **kw)
    monkeypatch.setattr(httpx.AsyncClient, "get", slow)
    want = guard(TOO_SLOW)
    n = len([r for r in doors.up.cluster.resources if r["type"] in ("qemu", "lxc")])
    want = {k: v.replace("7 guests", f"{n} guests").replace("20 s", "0.3 s") if isinstance(v, str) else v for k, v in want.items()}
    for check in (True, False):
        same(request(doors, "cluster_options", check), 409, want)
    assert doors.sent() == []


def test_turning_it_on_while_ha_moves_a_guest(doors):  # noqa: F811
    from tests import pvemock
    doors.dc["options"]["enable"] = 0
    doors.paths["/cluster/ha/status/current"] = [{**x, **({"state": "migrate", "crm_state": "migrate"} if x.get("sid") == "vm:214" else {})} for x in pvemock.load("ha_status")]
    for check in (True, False):
        same(request(doors, "enable", check, over={"enable": True}), 409, guard(MOVING))
    assert doors.sent() == []


@pytest.mark.parametrize("name", COMMON)
@pytest.mark.parametrize("op", REQUESTS)
def test_refused_the_same_way_everywhere(make_doors, op, name):  # noqa: F811
    lab = situation(make_doors, name)
    over = {"bad digest": {"digest": "xyz"}, "changed": {"digest": "a" * 40}}.get(name)
    for check in (True, False):
        r = request(lab, op, check, over=over)
        if op == "enable" and name == "cluster not read":  # then the name to type is not known, and Proxmox would hardly take a change
            assert r.status_code == 503 and lab.sent() == []
            continue
        if op == "enable" and name not in ALSO_OFF:
            assert r.status_code == 200, r.text
            continue
        same(r, *COMMON[name])
        assert lab.sent() == []


@pytest.mark.parametrize("op, tail, over, status, answer", SPECIFIC)
def test_refused_for_one_route(doors, op, tail, over, status, answer):  # noqa: F811
    same(request(doors, op, tail=tail, over=over), status, answer)
    r = request(doors, op, True, tail, over)
    if answer["error"] == "confirm_mismatch":
        assert r.status_code == 200 and r.json()["confirm_needed"] is True
    else:
        same(r, status, answer)
    assert doors.sent() == []


def test_a_rule_that_has_an_interface(doors):  # noqa: F811
    doors.dc["rules"][3]["iface"] = "vmbr0"
    same(request(doors, "cluster_rule_edit"), 400, invalid(iface=HAS_IFACE))
    assert doors.sent() == []


def test_while_a_door_is_shut(doors):  # noqa: F811
    """Only what opens all of them is let through, and turning the firewall off."""
    shut(doors)
    for check in (True, False):
        same(request(doors, "cluster_rule_add", check), 409, door({**SHUT_ROW, "by": {"level": "cluster", "pos": 1}, "detail": SHUT_ROW["detail"].replace("rule 0", "rule 1")},
                                                                  [{**r, "by": {"level": "cluster", "pos": 1}, "detail": r["detail"].replace("rule 0", "rule 1")} for r in SHUT_ROWS], ALREADY))
    assert doors.sent() == [] and request(doors, "cluster_rule_delete", tail="/rules/0").status_code == 200


def test_off_while_a_door_is_shut(doors):  # noqa: F811
    shut(doors)
    assert request(doors, "enable").status_code == 200 and doors.dc["options"]["enable"] == 0


def test_doors(doors):  # noqa: F811
    want = filled(DOORS_ANSWER, doors.digests())
    got = doors.fire(tail="/doors")
    assert like(got, want) == want
    for row in ROWS.values():
        assert row in got["live"] and row in got["on"], [r for r in got["live"] if (r["node"], r["check"]) == (row["node"], row["check"])]


def test_doors_of_a_shut_one(doors):  # noqa: F811
    shut(doors)
    got = doors.fire(tail="/doors")
    assert [r for r in got["live"] if r["verdict"] != "pass"] == SHUT_ROWS and got["on"] == got["live"]
    doors.dc["options"]["enable"] = 0
    got = doors.fire(tail="/doors")
    assert OFF_ROW in got["live"] and got["enabled"] is False and [r for r in got["on"] if r["verdict"] != "pass"] == SHUT_ROWS


def with_storage(lab, **over):
    from tests import pvemock
    lab.paths["/storage"] = [*pvemock.load("storage_cfg"), {**STORAGE, **over}]
    return lab


def test_doors_of_a_node_that_serves_storage(doors):  # noqa: F811
    with_storage(doors)
    got = doors.fire(tail="/doors")
    assert [r for r in got["live"] if r["verdict"] != "pass"] == [SERVED_ROW]
    with_storage(doors, options="soft")
    assert [r for r in doors.fire(tail="/doors")["live"] if r["verdict"] != "pass"] == [SERVED_UNKNOWN]
    doors.paths = {"/storage": 500}
    assert {(r["check"], r["verdict"], r["detail"]) for r in doors.fire(tail="/doors")["live"] if r["verdict"] != "pass"} == {
        ("served", "unknown", f"It could not be read which storages {n} serves to the other nodes.") for n in NODES[:4]}


def test_doors_with_migrations_that_are_not_encrypted(doors):  # noqa: F811
    doors.paths["/cluster/options"] = {"migration": {"type": "insecure"}}
    got = doors.fire(tail="/doors")
    assert MIGRATION_ROW in got["live"] and all(r["verdict"] == "pass" for r in got["live"])


def test_a_storage_that_a_node_serves_stays_open(doors):  # noqa: F811
    """What went wrong on the test cluster: the firewall is not turned on without a rule for it, the rule can be added first, and is then not taken away."""
    with_storage(doors)
    doors.dc["options"]["enable"] = 0
    on = {"enable": True, "confirm": "acme-lab"}
    for check in (True, False):
        same(request(doors, "enable", check, over=on), 409, door(SERVED_ROW, [SERVED_ROW]))
    assert doors.sent() == []
    rule = {"type": "in", "action": "ACCEPT", "enable": True, "proto": "tcp", "dport": "2049", "source": "10.20.0.0/24"}
    doors.dc["rules"].insert(0, {**rule, "enable": 1})
    assert SERVED_OPEN in request(doors, "enable", True, over=on).json()["doors"] and request(doors, "enable", over=on).status_code == 200


def test_the_rule_for_the_storage_is_not_taken_away(doors):  # noqa: F811
    with_storage(doors)
    doors.dc["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "2049", "source": "10.20.0.0/24"})
    same(request(doors, "cluster_rule_delete", tail="/rules/0"), 409, door(SERVED_ROW, [SERVED_ROW]))
    assert doors.sent() == [] and request(doors, "cluster_rule_add").status_code == 200


@pytest.mark.parametrize("name, blocked", [("guard not set", NOT_SET), ("admins not set", NO_ADMINS), ("no ops token", NO_OPS), ("a node is offline", OFFLINE), ("stated guest missing", MISSING)])
def test_doors_of_a_cluster_that_takes_no_change(make_doors, name, blocked):  # noqa: F811
    d = situation(make_doors, name).fire(tail="/doors")
    assert (d["writable"], d["write_blocked"]) == (False, blocked)


@pytest.mark.parametrize("op, tail, over, answer", IN_USE)
def test_in_use(doors, op, tail, over, answer):  # noqa: F811
    for check in (True, False):
        same(request(doors, op, check, tail, over), 409, answer)
    assert doors.sent() == []


@pytest.mark.parametrize("op, tail, over, what", REACHING)
def test_an_object_that_reaches_the_nodes(doors, op, tail, over, what):  # noqa: F811
    want = {"ok": True, "confirm_needed": False, "guests": [], "closes": [], "doors": DOORS}
    assert like(request(doors, op, True, tail, over).json(), want) == want
    r = request(doors, op, False, tail, over)
    assert r.status_code == 200 and set(r.json()) == set(SAVED) and r.json()["watch"]["what"] == what, r.text


def test_an_object_that_would_close_a_door(doors):  # noqa: F811
    for check in (True, False):
        r = request(doors, CLOSING[0], check, *CLOSING[1:])
        assert r.status_code == 409 and (r.json()["check"], r.json()["node"], r.json()["verdict"]) == ("admin_ssh", "node1", "unknown") and len(r.json()["doors"]) == 4
    assert doors.sent() == []


def test_the_audit_cannot_be_written(doors):  # noqa: F811
    os.chmod(doors.audit_dir, 0o500)
    try:
        same(request(doors, "cluster_rule_add"), 500, AUDIT_FAILED)
    finally:
        os.chmod(doors.audit_dir, 0o700)
    assert doors.sent() == []


def test_the_way_back_cannot_be_written(doors, state_dir):  # noqa: F811
    os.chmod(state_dir, 0o500)
    try:
        same(request(doors, "cluster_rule_add"), 500, STATE_FAILED)
        assert request(doors, "enable").status_code == 200  # it needs no way back
    finally:
        os.chmod(state_dir, 0o700)
    assert len(doors.sent()) == 1


def test_one_change_at_a_time(doors):  # noqa: F811
    assert doors.watch() is None and request(doors, "cluster_rule_add").status_code == 200
    watch_is(doors.watch(), WATCHES["running"])
    for op in ("cluster_rule_delete", "cluster_options", "alias_add"):
        for check in (True, False):
            same(request(doors, op, check), 409, WATCHED)
    assert len(doors.sent()) == 1
    assert request(doors, "enable").status_code == 200
    assert doors.watch()["state"] == "superseded"


def test_the_audit_has_the_verdicts_before_the_call(doors):  # noqa: F811
    request(doors, "cluster_rule_add")
    lines = doors.audit()
    assert [x["phase"] for x in lines] == ["attempt", "checked", "result"] and lines[1]["result"] == CHECKED_LINE and len({x["id"] for x in lines}) == 1


assert cluster_status and IT and UNTESTED and ENDED and UNDO_ACTION
