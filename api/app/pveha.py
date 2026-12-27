# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived from pve-ha-manager 5.2.8 (src/PVE/HA: Rules.pm, Rules/*.pm, Manager.pm, Usage.pm, Tools.pm).
# Copyright (C) 2015-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
# Modified: re-implemented in Python, 2026-12-18.
"""N1-01 review fixes F8, F9, F13, F14, F16: the HA rules and the balancer's movable set exactly as Proxmox has them.

A line-by-line port of pve-ha-manager 5.2.8 (c86bca4, PVE 9.3.1); the files are in docs/reference/pve-ha-manager-5.2.8/
and every function cites the lines it ports:

  * compile_rules(): PVE::HA::Rules->transform() then ->compile() (Rules.pm 441-471, 508-525), as Manager.pm 1161-1166
    calls them with the configured cluster nodes (NodeStatus list_nodes): the feasibility checks of NodeAffinity.pm
    (233-280, 292-327, 339-375), ResourceAffinity.pm (147-175, 188-218, 235-290) and Rules.pm (622-675, 694-744,
    763-830) drop every rule in conflict, all at once; then the transforms run in plugin order (node affinity,
    resource affinity, global): NodeAffinity.pm 390-412 (a negative node-affinity rule becomes its complement),
    ResourceAffinity.pm 306-335 (connected positive rules merged) and 388-428 (implicit negative rules),
    Rules.pm 855-883 (the positive group joins its node-affinity rule); plugin_compile (NodeAffinity.pm 185-215,
    ResourceAffinity.pm 104-131). Disabled rules (the `disable` key present, Rules.pm 569; the API keeps the key only
    when it is set, API2/HA/Rules.pm 276 and 328) are left out everywhere.
  * movable_bundles(): Manager.pm 147-187 get_active_stationary_movable_resource_bundles.
  * candidates(): Manager.pm 195-229 get_resource_migration_candidates, with NodeAffinity.pm 435-456
    get_node_affinity, ResourceAffinity.pm 504-543 get_resource_affinity, 600-608 apply_negative_resource_affinity and
    Usage.pm 106-133 get_used_service_nodes.

Proxmox reads no tags here (a `pinned` tag is not a limit) and nothing about devices. HA groups are not ported: PVE 9
has migrated them to rules (Manager.pm 1148-1160).

Beside Proxmox's result, each function records *why* a resource is left out (`explain`), with the rule ids, so the
panel's Why can say exactly what keeps a guest from being a candidate. Rule ids of merged or implicit rules are mapped
back to the rules the user wrote."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MOVING = ("migrate", "relocate")


SID_RE = re.compile(r"[a-z]+:\S+")  # Tools.pm 33-41 pve_verify_ha_resource_id


def split_list(text) -> list[str]:
    """PVE::Tools::split_list: commas, semicolons, NUL and white space separate; empty items dropped."""
    items = text if isinstance(text, list) else re.split(r"[,;\0\s]+", str(text or ""))
    return [str(x).strip() for x in items if str(x).strip()]


def _sids(text) -> list[str]:
    """`resources` as Rules.pm decode_value reads it (201-204): each id that is not a valid HA resource id ("100", a
    bare VMID) is left out silently, as pve_verify_ha_resource_id with noerr does."""
    return [x for x in split_list(text) if SID_RE.fullmatch(x)]


def _nodes(text) -> dict[str, int]:
    """`nodes` with priorities (Tools.pm 118-128: a node without one has priority 0); bad entries are skipped as
    decode_plugin_value does with noerr (NodeAffinity.pm 122-140)."""
    items = split_list(text)
    out: dict[str, int] = {}
    for x in items:
        name, _, prio = str(x).strip().partition(":")
        if not name:
            continue
        if prio and not prio.isdigit():
            continue
        out[name] = int(prio or 0)
    return out


@dataclass
class Compiled:
    """The compiled rules (Rules.pm compile): node_affinity[sid] = {node: priority} with the rule id it came from,
    positive[sid] / negative[sid] = the other sids, with the user's rule ids for each pair; `dropped` is what
    transform() logs ("Drop rule …")."""
    node_affinity: dict[str, dict[str, int]] = field(default_factory=dict)
    node_affinity_rule: dict[str, str] = field(default_factory=dict)
    positive: dict[str, set[str]] = field(default_factory=dict)
    negative: dict[str, set[str]] = field(default_factory=dict)
    pair_rules: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    dropped: list[str] = field(default_factory=list)
    dropped_ids: set[str] = field(default_factory=set)  # the rule ids transform() drops (for UI-04's rule list)


@dataclass
class Rule:
    """One HA rule as the user wrote it, read as Proxmox reads it (Rules.pm decode_value, set_rule_defaults 274-289).
    `nodes` is {node: priority} (node affinity only, priority 0 when absent); `order` is its position in the API's
    answer; `disabled` is `exists($rule->{disable})` (Rules.pm 569; the API keeps the key only when set)."""
    id: str
    type: str
    resources: list[str]
    affinity: str | None
    nodes: dict[str, int] = field(default_factory=dict)
    strict: bool = False
    disabled: bool = False
    order: int = 0
    comment: str | None = None


def parse_rules(rules_raw: list[dict]) -> list[Rule]:
    """Every node- and resource-affinity rule, enabled or not, in the API's order."""
    out: list[Rule] = []
    for i, r in enumerate(rules_raw or []):
        if not isinstance(r, dict) or r.get("type") not in ("node-affinity", "resource-affinity"):
            continue
        na = r["type"] == "node-affinity"
        out.append(Rule(id=str(r.get("rule") or f"rule{i}"), type=r["type"], resources=_sids(r.get("resources")),
                        affinity=(r.get("affinity") or "positive") if na else r.get("affinity"),
                        nodes=_nodes(r.get("nodes")) if na else {},
                        strict=na and str(r.get("strict") or 0) not in ("0", "False", "false", ""),
                        disabled=r.get("disable") is not None, order=i, comment=r.get("comment")))
    return out


def _parse(rules_raw: list[dict]) -> dict[str, dict]:
    """The enabled rules with their defaults, in the shape the checks and transforms below work on."""
    rules: dict[str, dict] = {}
    for r in parse_rules(rules_raw):
        if r.disabled:
            continue
        x = {"type": r.type, "resources": dict.fromkeys(r.resources, 1), "order": r.order, "origin": {r.id},
             "affinity": r.affinity}
        if r.type == "node-affinity":
            x["nodes"] = dict(r.nodes)
            x["strict"] = r.strict
        rules[r.id] = x
    return rules


def _args(rules: dict[str, dict]) -> dict:
    """get_check_arguments (Rules.pm 372-387): the node-affinity, resource-affinity, positive and negative subsets."""
    na = {k: v for k, v in rules.items() if v["type"] == "node-affinity"}
    ra = {k: v for k, v in rules.items() if v["type"] == "resource-affinity"}
    return {"na": na, "ra": ra, "pos": {k: v for k, v in ra.items() if v["affinity"] == "positive"},
            "neg": {k: v for k, v in ra.items() if v["affinity"] == "negative"}}


def _disjoint(rules: dict[str, dict]) -> list[dict]:
    """Rules/Helpers.pm 46-74 find_disjoint_rules_resource_sets (sorted by each rule's lowest resource id, 7-20)."""
    def lowest(rid):
        return sorted(rules[rid]["resources"])[0] if rules[rid]["resources"] else ""
    out: list[dict] = []
    for rid in sorted(sorted(rules), key=lowest):
        res = rules[rid]["resources"]
        for e in out:
            if set(res) & set(e["resources"]):
                e["ruleids"].append(rid)
                e["resources"].update(res)
                break
        else:
            out.append({"ruleids": [rid], "resources": dict(res)})
    return out


def _multi_priority(rule: dict) -> bool:
    """Rules.pm 595-603 $has_multiple_priorities."""
    return len(set(rule["nodes"].values())) > 1


def _errors(rules: dict[str, dict], cluster_nodes: list[str]) -> dict[str, dict[str, list[str]]]:
    """check_feasibility (Rules.pm 403-423): every registered check on the same rule set; the rules they name."""
    a = _args(rules)
    nodes = set(cluster_nodes)
    err: dict[str, dict[str, list[str]]] = {}  # rule id -> option -> messages, as $errors in Rules.pm 403-423

    def bad(rid, msg, opt="resources"):
        err.setdefault(rid, {}).setdefault(opt, []).append(msg)

    # NodeAffinity.pm 233-275 check_single_resource_reference
    by_sid: dict[str, list[str]] = {}
    for rid, r in a["na"].items():
        for sid in r["resources"]:
            by_sid.setdefault(sid, []).append(rid)
    for rid, sid in sorted((rid, sid) for sid, rids in by_sid.items() if len(rids) > 1 for rid in rids):
        bad(rid, f"resource '{sid}' is already used in another node affinity rule")
    # NodeAffinity.pm 292-327 check_nonempty_negative_nodes_complement
    for rid, r in a["na"].items():
        if r["affinity"] == "negative" and not (nodes - set(r["nodes"])):
            bad(rid, "negative node affinity rule must not specify all cluster nodes", "nodes")
    # NodeAffinity.pm 339-375 check_unprioritized_negative_nodes
    for rid, r in a["na"].items():
        if r["affinity"] == "negative" and any(r["nodes"].values()):
            bad(rid, "negative node affinity rule must not specify node priorities", "nodes")
    # ResourceAffinity.pm 147-175 check_resource_affinity_resources_count
    for rid, r in a["ra"].items():
        if len(r["resources"]) < 2:
            bad(rid, "rule is ineffective as there are less than two resources")
    # ResourceAffinity.pm 188-218 check_negative_resource_affinity_resources_count
    for rid, r in a["neg"].items():
        if len(r["resources"]) > len(cluster_nodes):
            bad(rid, "rule defines more resources than available nodes")
    # ResourceAffinity.pm 235-290 check_inter_resource_affinity_rules_consistency
    for e in _disjoint(a["pos"]):
        for nid, n in a["neg"].items():
            if len(set(e["resources"]) & set(n["resources"])) >= 2:
                bad(nid, "rule shares two or more resources with a positive resource affinity rule")
                for pid in e["ruleids"]:
                    bad(pid, "rule shares two or more resources with a negative resource affinity rule")
    # Rules.pm 622-675 check_single_priority_node_affinity_in_resource_affinity_rules
    for rid, r in a["ra"].items():
        paired = [nid for nid, n in a["na"].items() if set(r["resources"]) & set(n["resources"])]
        if any(_multi_priority(a["na"][nid]) for nid in paired):
            bad(rid, "resources are in node affinity rules with multiple priorities")
            for nid in paired:
                bad(nid, "resources are in a resource affinity rule and cannot be in a node affinity rule with "
                         "multiple priorities")
    # Rules.pm 694-744 check_single_node_affinity_per_positive_resource_affinity_rule
    for e in _disjoint(a["pos"]):
        paired = [nid for nid, n in a["na"].items() if set(e["resources"]) & set(n["resources"])]
        if len(paired) > 1:
            for pid in e["ruleids"]:
                bad(pid, "resources are in multiple node affinity rules")
            for nid in paired:
                bad(nid, "at least one resource is in a positive resource affinity rule and there are other "
                         "resources in at least one other node affinity rule already")
    # Rules.pm 763-830 check_negative_resource_affinity_node_affinity_consistency
    for gid, g in a["neg"].items():
        allowed: set[str] = set()
        located: set[str] = set()
        paired = []
        for nid, n in a["na"].items():
            common = set(g["resources"]) & set(n["resources"])
            if not common:
                continue
            eff = nodes - set(n["nodes"]) if n["affinity"] == "negative" else set(n["nodes"])
            located |= common
            allowed |= eff
            paired.append(nid)
        if len(allowed) < len(located):
            bad(gid, "two or more resources are restricted to less nodes than available to the resources")
            for nid in paired:
                bad(nid, "at least one resource is in a negative resource affinity rule and this rule would restrict "
                         "these to less nodes than available to the resources")
    return err


def compile_rules(rules_raw: list[dict], cluster_nodes: list[str]) -> Compiled:
    """Rules.pm transform (441-471) then compile (508-525), as the CRM master does (Manager.pm 1161-1166)."""
    rules = _parse(rules_raw)
    out = Compiled()
    errs = _errors(rules, cluster_nodes)
    for rid in sorted(errs):  # Rules.pm 446-457: sorted by rule id, then option
        for opt in sorted(errs[rid]):
            for msg in errs[rid][opt]:
                out.dropped.append(f"Drop rule '{rid}', because {msg}.")
        out.dropped_ids.add(rid)
        rules.pop(rid, None)
    nodes = set(cluster_nodes)

    # NodeAffinity.pm 390-412 invert_negative_node_affinity_rules
    for r in _args(rules)["na"].values():
        if r["affinity"] == "negative":
            r["nodes"] = {n: 0 for n in nodes - set(r["nodes"])}
            r["affinity"] = "positive"
    # ResourceAffinity.pm 306-335 merge_connected_positive_resource_affinity_rules
    for e in _disjoint(_args(rules)["pos"]):
        if len(e["ruleids"]) < 2:
            continue
        first = rules[e["ruleids"][0]]
        merged = {"type": "resource-affinity", "affinity": "positive", "resources": e["resources"],
                  "order": first["order"], "origin": set().union(*(rules[r]["origin"] for r in e["ruleids"]))}
        for rid in e["ruleids"]:
            del rules[rid]
        rules["_merged-" + "-".join(e["ruleids"])] = merged
    # ResourceAffinity.pm 388-428 create_implicit_negative_resource_affinity_rules
    a = _args(rules)
    for pid, p in a["pos"].items():
        separated: dict[str, dict[str, set[str]]] = {}  # csid -> {sid: origin rule ids}
        for nid, n in a["neg"].items():
            for sid in p["resources"]:
                if sid not in n["resources"]:
                    continue
                for csid in n["resources"]:
                    if csid != sid:
                        separated.setdefault(csid, {})[sid] = n["origin"]
        for csid, by in separated.items():
            src = set().union(*by.values())
            for sid in p["resources"]:
                if sid in by:
                    continue
                rules[f"_implicit-negative-{pid}-{sid}-{csid}"] = {
                    "type": "resource-affinity", "affinity": "negative", "resources": {sid: 1, csid: 1},
                    "order": len(rules), "origin": src | p["origin"]}
    # Rules.pm 855-883 create_implicit_positive_resource_affinity_node_affinity_rules
    a = _args(rules)
    for p in a["pos"].values():
        for n in a["na"].values():
            if set(p["resources"]) & set(n["resources"]):
                n["resources"].update(dict.fromkeys(p["resources"], 1))
                break

    # NodeAffinity.pm 185-215 plugin_compile: a non-strict rule gets every other cluster node at priority -1
    for rid, r in sorted(_args(rules)["na"].items(), key=lambda kv: kv[1]["order"]):
        eff = dict(r["nodes"])
        if not r["strict"]:
            for n in cluster_nodes:
                eff.setdefault(n, -1)
        for sid in r["resources"]:
            out.node_affinity[sid] = eff
            out.node_affinity_rule[sid] = ", ".join(sorted(r["origin"]))
    # ResourceAffinity.pm 104-131 plugin_compile
    for r in _args(rules)["ra"].values():
        side = out.positive if r["affinity"] == "positive" else out.negative
        for sid in r["resources"]:
            for csid in r["resources"]:
                if csid != sid:
                    side.setdefault(sid, set()).add(csid)
                    out.pair_rules.setdefault((sid, csid), set()).update(r["origin"])
    return out


def used_service_nodes(online: set[str], sd: dict) -> tuple[str | None, str | None]:
    """Usage.pm 106-133 get_used_service_nodes."""
    st, node, target = sd.get("state"), sd.get("node"), sd.get("target")
    if st in ("stopped", "request_start"):
        return None, None
    cur = tgt = None
    if st in ("started", "request_stop", "fence", "freeze", "error", "recovery", "migrate", "relocate"):
        cur = node if node in online else None
    if st in ("migrate", "relocate", "request_start_balance"):
        tgt = target if target is not None and target in online else None
    return cur, tgt


def movable_bundles(ss: dict[str, dict], auto: dict[str, bool], c: Compiled,
                    explain: dict[str, dict] | None = None) -> dict[str, list[str]]:
    """Manager.pm 147-187: {leader: [sids]} of the started, movable, non-moving HA resources with their positive
    resource-affinity partners on the same node. `auto[sid]` is the resource's auto-rebalance (Config.pm 121: 1 unless
    set to 0). `explain[sid]` gets why a started resource is left out."""
    explain = explain if explain is not None else {}
    bundles: dict[str, list[str]] = {}
    for sid in sorted(ss):
        sd = ss[sid]
        if sd.get("state") != "started":
            explain.setdefault(sid, {"why": "state", "state": sd.get("state")})
            continue
        if not auto.get(sid, False):
            explain.setdefault(sid, {"why": "auto_off"})
            continue
        resources, nodes, blocked = [sid], {sd.get("node")}, None
        for csid in sorted(c.positive.get(sid, ())):
            if csid not in ss:
                continue
            cst, cnode = ss[csid].get("state"), ss[csid].get("node")
            if cst in MOVING:
                blocked = {"why": "partner_moving", "partner": csid}
                break
            if cst != "started":
                continue
            if not auto.get(csid, False):
                blocked = {"why": "partner_auto_off", "partner": csid}
                break
            nodes.add(cnode)
            resources.append(csid)
        if blocked:
            explain.setdefault(sid, {**blocked, "rules": sorted(c.pair_rules.get((sid, blocked["partner"]), ()))})
            continue
        resources.sort()
        if len(nodes) > 1:
            other = next(x for x in resources if x != sid and ss[x].get("node") != sd.get("node"))
            explain.setdefault(sid, {"why": "partner_elsewhere", "partner": other, "node": ss[other].get("node"),
                                     "rules": sorted(c.pair_rules.get((sid, other), ()))})
            continue
        bundles[resources[0]] = resources
    return bundles


def candidates(ss: dict[str, dict], auto: dict[str, bool], c: Compiled, online: set[str],
               explain: dict[str, dict] | None = None) -> list[dict]:
    """Manager.pm 195-229: [{leader, nodes, resources}] that load_balance() chooses among (bruteforce or topsis).
    `explain[leader]` gets {"why": "no_target", "rules": […]} for a bundle that has no target node."""
    explain = explain if explain is not None else {}
    out = []
    for leader, members in sorted(movable_bundles(ss, auto, c, explain).items()):
        cur = ss[leader].get("node")
        # NodeAffinity.pm 435-456 get_node_affinity: the preferred (highest-priority) online nodes, or every online
        # node without a rule
        rules: set[str] = set()
        if leader in c.node_affinity:
            by_prio: dict[int, set[str]] = {}
            for n, prio in c.node_affinity[leader].items():
                if n in online:
                    by_prio.setdefault(prio, set()).add(n)
            preferred = by_prio[max(by_prio)] if by_prio else set()
            if preferred != online:
                rules.add(c.node_affinity_rule[leader])
        else:
            preferred = set(online)
        # ResourceAffinity.pm 504-543 get_resource_affinity (separate) and 600-608 apply_negative_resource_affinity
        targets = set(preferred)
        for csid in sorted(c.negative.get(leader, ())):
            if csid not in ss:
                continue
            cur_c, tgt_c = used_service_nodes(online, ss[csid])
            hit = {x for x in (cur_c, tgt_c) if x is not None}
            if hit & (targets - {cur}):
                rules.update(c.pair_rules.get((leader, csid), ()))
            targets -= hit
        targets.discard(cur)
        if not targets:
            for sid in members:
                explain.setdefault(sid, {"why": "no_target", "leader": leader, "members": members,
                                         "rules": sorted(rules)})
            continue
        out.append({"leader": leader, "nodes": sorted(targets), "resources": members})
    return out


def resource_affinity(c: Compiled, sid: str, online: set[str], ss: dict[str, dict]) -> tuple[dict[str, int], set[str]]:
    """ResourceAffinity.pm 504-543 get_resource_affinity: ({node: keep-together partners on it}, {nodes with a keep-apart partner})."""
    together: dict[str, int] = {}
    separate: set[str] = set()
    for csid in c.positive.get(sid, ()):
        if csid in ss:
            cur, tgt = used_service_nodes(online, ss[csid])
            node = tgt if tgt is not None else cur
            if node is not None:
                together[node] = together.get(node, 0) + 1
    for csid in c.negative.get(sid, ()):
        if csid in ss:
            separate |= {x for x in used_service_nodes(online, ss[csid]) if x is not None}
    return together, separate


def choices(c: Compiled, sid: str, node: str, failback: bool, online: set[str], ss: dict[str, dict]) -> list[str]:
    """LXC-01: the nodes the HA manager chooses among for a started `sid` that runs on `node`; it stays when `node` is one of them. Manager.pm
    344-412 select_service_node with the preference `none`, as next_state_started (1619-1626) calls it. `online`: with `node`. `ss[sid]` may
    have `maintenance_node`, the node it left for maintenance: HA sends it back there as soon as nothing else decides (386-387)."""
    allowed = online & set(c.node_affinity[sid]) if sid in c.node_affinity else online
    together, separate = resource_affinity(c, sid, online, ss)
    if not failback and node in allowed and (node in together or node not in separate):  # 363-373
        return [node]
    preferred, home = placement(c, sid, online, ss), ss.get(sid, {}).get("maintenance_node")
    return [home] if home in preferred else preferred


def places_container(rules_raw: list[dict], rule: str) -> bool:
    """LXC-01: this rule names a container, or enabled keep-together rules join a guest of it to one, directly or through others."""
    rules = parse_rules(rules_raw)
    reached = {sid for r in rules if r.id == rule for sid in r.resources}
    groups = [set(r.resources) for r in rules if r.type == "resource-affinity" and r.affinity == "positive" and not r.disabled]
    while more := [g for g in groups if g & reached and not g <= reached]:
        reached.update(*more)
    return any(sid.startswith("ct:") for sid in reached)


def placement(c: Compiled, sid: str, online: set[str], ss: dict[str, dict]) -> list[str]:
    """UI-04 (moved here from harules.py): the nodes Proxmox chooses among when `sid` has to leave its node, i.e.
    Manager.pm 344-412 select_service_node up to the scoring (CRS picks one of these at that moment; never predicted).
    `online`: the HA-online nodes (online, not in maintenance), without the node it leaves; `ss`: {sid: {state, node,
    target}}. Empty: it cannot be placed.
      * NodeAffinity.pm 435-456 get_node_affinity: the highest-priority class of the rule's online nodes, or every
        online node without a rule; none → undef (Manager.pm 359)
      * ResourceAffinity.pm 504-543 get_resource_affinity with Usage.pm 106-133 (used_service_nodes): a keep-together
        partner counts at its target, else its current node; a keep-apart partner at both
      * ResourceAffinity.pm 600-608 apply_negative, then 566-598 apply_positive (the partners' majority node among
        those left), as Manager.pm 382-383 order them."""
    if sid in c.node_affinity:
        allowed = {n: p for n, p in c.node_affinity[sid].items() if n in online}
        top = max(allowed.values(), default=None)
        pri = {n for n, p in allowed.items() if p == top}
    else:
        pri = set(online)
    if not pri:
        return []
    together, separate = resource_affinity(c, sid, online, ss)
    pri -= separate
    together = {n: k for n, k in together.items() if n in pri}
    if together:
        # `sort keys` then a stable sort by count, highest first (ResourceAffinity.pm 579-582)
        pri = {sorted(sorted(together), key=lambda n: -together[n])[0]}
    return sorted(pri)
