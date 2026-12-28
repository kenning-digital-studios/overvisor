# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: random requests through the routes, against the slow model of tests/fwevalmodel.py, which knows nothing of the application. After every request
that Proxmox got, the model asks the configuration that Proxmox has then: is a door closed? None may be. A refusal sends nothing, `check` says what the write
does, and what is taken back is as it was.

The way back: the model also says what each door was before the change, and what it is without the change once somebody else has changed something at the same moment.
Overvisor's opposite opens a door again and closes none, or it is not sent."""
import copy
import json
import os
import random
import time

import pytest

from app import fwwatch
from tests import fwevallab, pvemock
from tests import fwevalmodel as model
from tests.fwlab4 import ADMINS, NODES, doors, make_doors  # noqa: F401  (fixtures)
from tests.test_fw02_write import make_lab  # noqa: F401
from tests.test_fw03_contract import check_body
from tests.test_fw03_review_model import ask as ask_object
from tests.test_fw04_contract import ENDED
from tests.test_fw04_watch import plain, wait

ROUNDS = int(os.environ.get("FW04_ROUNDS", "14"))  # more by hand
AT = {n: f"10.20.0.2{n[-1]}" for n in NODES}
GUESTS = ("node1/251", "node5/252", "node3/205")
OPEN = [{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "8006", "source": ADMINS}, {"type": "in", "action": "ACCEPT", "enable": 1, "macro": "SSH", "source": ADMINS}]


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    for k, v in (("STEP", 0.002), ("WAIT", 0.002), ("JUDGE_AGAIN", 0.002)):
        monkeypatch.setattr(fwwatch, k, v)


def put(lab, rng):
    """A random cluster in Proxmox. Most have the doors open to begin with, else there would be little to send."""
    w, _ = fwevallab.random_world(rng)
    while model.IP(w["nodes"]["node1"]["addresses"][0]).version != 4:
        w, _ = fwevallab.random_world(rng)
    d, few = lab.dc, rng.random() < .6
    d["options"] = {k: v for k, v in w["options"].items() if k in ("enable", "policy_in", "policy_out")} | {"enable": int(rng.random() < .9)}
    d["rules"] = [*(OPEN if rng.random() < .85 else []), *(w["rules"][:2] if few else w["rules"])]
    d["aliases"] = [{"name": a, "cidr": c} for a, c in w["aliases"].items()]
    # tests/fwevallab.py also makes what Proxmox's own API would not take twice
    d["entries"] = {s: list({e["cidr"]: e for e in rows}.values()) for s, rows in w["ipsets"].items()}
    d["ipsets"], d["group_rules"] = [{"name": s} for s in d["entries"]], w["groups"]
    d["groups"] = [{"group": g} for g in w["groups"]]
    nft = [n for n in NODES if rng.random() < .3] if rng.random() < .5 else []
    nodes = {n: {"options": {"nftables": 1} if n in nft else {}, "rules": [] if few else [fwevallab.random_rule(rng, 4, "node", True) for _ in range(rng.choice([0, 0, 0, 1]))]} for n in NODES}
    lab.paths = {f"/nodes/{n}/firewall/{k}": x[k] if k == "options" else [{**r, "pos": i, "digest": "d"} for i, r in enumerate(x[k])] for n, x in nodes.items() for k in x}
    lab.paths["/cluster/sdn/vnets"] = []
    storages, datacenter = serves(lab, random.Random(rng.random()))
    lab.paths |= {"/storage": storages, "/cluster/options": datacenter}
    for g in GUESTS:
        lab.state(g).update(options={"enable": 1}, rules=[], aliases=[], ipsets=[], entries={})
    return nodes


def serves(lab, rng):
    """In every other cluster a node serves storage to the others, or migrations are not encrypted; mostly somebody has written the rule for it."""
    if rng.random() < .5:
        return [], {}
    at = AT[rng.choice(NODES)]
    row, ports = rng.choice([({"type": "nfs", "server": at, "options": "vers=4.2"}, "2049"), ({"type": "cifs", "server": at}, "445"), ({"type": "iscsi", "portal": f"{at}:3261"}, "3261"), ({"type": "rbd"}, "3300,6789,6800:7300")])
    if rng.random() < .85:
        lab.dc["rules"].insert(0, {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": ports, "source": "10.20.0.0/24"})
    return [{"storage": "store1", **row}], {"migration": {"type": rng.choice(["secure", "insecure"])}}


def shut(lab, nodes, dc=None):
    """The doors that the model finds closed on the cluster as Proxmox has it now, or with other lists. Never by changing those of the lab: the check after a change reads them."""
    d = copy.deepcopy(lab.dc if dc is None else dc)
    w = {"options": d["options"], "rules": d["rules"], "groups": d["group_rules"], "aliases": {a["name"]: a["cidr"] for a in d["aliases"]}, "ipsets": d["entries"], "guests": [], "vnets": {},
         "storages": lab.paths.get("/storage", []), "datacenter": lab.paths.get("/cluster/options", {}),
         "links": [{"port": 5405, "addresses": AT}], "nodes": {n: {**x, "addresses": [AT[n]], "local": "10.20.0.0/24"} for n, x in nodes.items()}}
    if not d["options"]["enable"]:
        return []
    return [(n, c, p) for n in NODES for c in ("console", "admin_web", "admin_ssh", "peers_web", "peers_ssh", "peers_migration", "corosync", "served", "outbound")
            if (p := model.check(w, n, c, ["10.20.0.50"], [ADMINS], 0 if c == "corosync" else None))]


def body_of(r):
    return {"type": r["type"], "action": r["action"], "enable": bool(r["enable"]), **{k: r[k] for k in ("macro", "proto", "source", "dest", "sport", "dport") if k in r}}


def ask(rng, lab):
    """(op, method, path, body): right but for the doors."""
    d, digest = lab.dc, lab.digests()
    what = rng.choice(["rule", "rule", "rule", "options", "enable", "object", "object"])
    if what == "enable" and d["options"]["enable"] and rng.random() < .7:
        what = "rule"  # once it is off, nothing is checked afterwards any more
    if what == "object":
        got = ask_object(rng, d)
        return got and got[:4]
    if what == "options":
        return "cluster_options", "PUT", "/options", {"digest": digest["options"], "policy_in": rng.choice([p for p in ("ACCEPT", "DROP", "REJECT", None) if p != d["options"].get("policy_in")])}
    if what == "enable":
        return "enable", "POST", "/enable", {"digest": digest["options"], "enable": not d["options"]["enable"], "confirm": "acme-lab"}
    rows, new = d["rules"], fwevallab.random_rule(rng, 4, "group", True)
    while new["type"] == "forward":
        new = fwevallab.random_rule(rng, 4, "group", True)
    verb = rng.choice(["add", "edit", "move", "delete", "delete"]) if rows else "add"
    pos = rng.randrange(len(rows) or 1)
    return {"add": ("cluster_rule_add", "POST", "/rules", {"digest": digest["rules"], "rule": body_of(new)}), "edit": ("cluster_rule_edit", "PUT", f"/rules/{pos}", {"digest": digest["rules"], "rule": body_of(new)}),
            "move": ("cluster_rule_move", "POST", f"/rules/{pos}/move", {"digest": digest["rules"], "to": rng.randrange(len(rows) or 1)}),
            "delete": ("cluster_rule_delete", "DELETE", f"/rules/{pos}", {"digest": digest["rules"]})}[verb]


@pytest.mark.parametrize("seed", range(6))
def test_no_request_is_sent_after_which_a_door_is_closed(doors, monkeypatch, state_dir, seed):  # noqa: F811
    def heal(q):
        if q.method != "GET":
            doors.heal()
    rng, sent, said, back, opened, closed_there, repaired = random.Random(4100 + seed), {}, {}, 0, 0, 0, 0
    for i in range(ROUNDS * 4):  # more when chance made too few that are checked and taken back
        if i >= ROUNDS and opened >= ROUNDS / 2 and back >= ROUNDS / 7:
            break
        nodes = put(doors, rng)
        for _ in range(6):
            asked = ask(rng, doors)
            if asked is None:
                continue
            op, method, tail, body = asked
            before, n = copy.deepcopy(doors.dc), len(doors.up.writes)
            would = doors.do("POST", "/check", {"op": op, "pos": int(tail.split("/")[2]), **body} if op.startswith("cluster_rule_") and op != "cluster_rule_add" else check_body(op, tail, body))
            assert len(doors.up.writes) == n, "check sent something"
            cut = rng.random() < .3  # then the check after it goes on until a node is cut off; else it passes at the first look
            monkeypatch.setattr(fwwatch, "WATCH_FOR", 1000.0 if cut else 0.0)
            r = doors.do(method, tail, body)
            if r.status_code != 200:
                word = r.json().get("check") or r.json()["error"]
                said[word] = said.get(word, 0) + 1
                assert r.status_code < 500 and len(doors.up.writes) == n and doors.dc == before, (asked, r.text)
                assert (would.status_code, would.json()) == (r.status_code, r.json()) or would.json().get("confirm_needed"), (asked, would.text, r.text)
                if word in ("console", "admin_web", "admin_ssh"):
                    closed_there += 1
                continue
            sent[op] = sent.get(op, 0) + 1
            assert would.status_code == 200 and len(doors.up.writes) == n + 1, (asked, would.text)
            watched = r.json().get("watch") is not None
            assert watched == (doors.dc["options"]["enable"] == 1 and "doors" in would.json()), (asked, before)  # none while no node loads it
            changed = copy.deepcopy(doors.dc)
            was_shut = shut(doors, nodes, before)
            if watched or "doors" in would.json() and op != "enable":  # every door was judged
                assert shut(doors, nodes) == [], (asked, before, nodes)
                opened += 1
                assert {x["verdict"] for x in would.json()["doors"]} == {"pass"} and len({(x["node"], x["check"]) for x in would.json()["doors"]}) == 50
            elif op != "enable":  # it reaches no node: then no door of one is another than before
                assert shut(doors, nodes) == was_shut, (asked, before, nodes)
            if watched and cut:
                doors.up.hook = heal
                doors.cut("node4")
                w = wait(doors, "undone", "passed", "changed", "undo_failed")
                doors.up.hook = None
                if json.loads((state_dir / "firewall-watch-acme-lab.json").read_text())["shut"]:  # a door was not open before: the opposite would close it again
                    assert w["state"] == "changed" and "Before this change not every door was open" in w["detail"] and plain(doors.dc) == plain(changed), (asked, w)
                    repaired += 1
                    doors.heal()
                    continue
                assert was_shut == [], (asked, before, w)  # what the model finds shut, Overvisor knew
                if plain(changed) == plain(before):  # it set what was there already, so there is nothing to take back
                    assert w["state"] == "changed" and "The change is not there any more" in w["detail"] and plain(doors.dc) == plain(before), (asked, w)
                    doors.heal()
                    continue
                assert w["state"] == "undone" and plain(doors.dc) == plain(before), (asked, w)
                back += 1
            elif watched:
                wait(doors, "passed")
    print(f"seed {seed}: sent {sum(sent.values())} {sent}; watched {opened}; taken back {back}, not because it was a repair {repaired}; refused {said}")
    assert opened >= ROUNDS / 2 and back >= ROUNDS / 7 and sum(said.values()) >= ROUNDS and closed_there >= ROUNDS / 7


def over(lab):
    """The end of the check. It goes on for LATE when the doors cannot be read."""
    end = time.monotonic() + 10
    for i in range(10_000):
        w = lab.watch()
        if w["state"] in ENDED:
            return w
        assert time.monotonic() < end, w
        if i and i % 100 == 0:
            lab.clock.t += fwwatch.LATE
            lab.sign_in()
        time.sleep(0.005)


CHANGED = ("options", "rules", "aliases", "entries", "group_rules")


def other(rng, lab):
    """What somebody else changes in Proxmox at the same moment. It says which list."""
    d, what = lab.dc, rng.choice(["rule", "gone", "alias", "entry", "entry", "policy", "group"])
    new = fwevallab.random_rule(rng, 4, "group", True)
    if what == "rule":
        d["rules"].insert(0, {**new, "type": "in" if new["type"] == "forward" else new["type"]})
    elif what == "gone" and d["rules"]:
        d["rules"].pop(rng.randrange(len(d["rules"])))
    elif what == "alias" and d["aliases"]:
        rng.choice(d["aliases"])["cidr"] = rng.choice(["10.20.77.0/24", "10.20.0.0/24", "10.20.9.0/24"])
    elif what == "entry" and d["entries"]:
        rows = d["entries"][rng.choice(sorted(d["entries"]))]
        rows.pop(rng.randrange(len(rows))) if rows and rng.random() < .7 else rows.append({"cidr": f"10.20.{rng.randrange(60, 90)}.0/24"})
    elif what == "policy":
        d["options"]["policy_in"] = "DROP"
    elif what == "group" and any(d["group_rules"].values()):
        rng.choice([rows for rows in d["group_rules"].values() if rows]).pop()


@pytest.mark.parametrize("seed", range(4))
def test_the_way_back_opens_a_door_and_closes_none(doors, monkeypatch, seed):  # noqa: F811
    """Somebody changes something else in the moment between the last look at the lists and the call. The model says which doors are shut then, and which without Overvisor's change.
    Now and then a node is cut off as well: then the opposite is only sent when it closes nothing."""
    monkeypatch.setattr(fwwatch, "WATCH_FOR", 0.0)
    rng, said = random.Random(4900 + seed), {}
    for i in range(ROUNDS * 6):
        if i >= ROUNDS * 2 and said.get("opened again", 0) > 1 and said.get("changed", 0) > 1:
            break
        nodes = put(doors, rng)
        d = doors.dc
        aim = i >= ROUNDS * 2 and said.get("opened again", 0) < 2  # chance made too few of these: a rule and the set let the admins in, and both go
        if aim or rng.random() < .8:  # open to begin with, by more than one way in: then two changes together may close what each alone does not
            doors.paths |= {"/storage": [], "/cluster/options": {}, **{f"/nodes/{n}/firewall/{k}": x for n in NODES for k, x in (("rules", []), ("options", {}))}}
            nodes = {n: {"options": {}, "rules": []} for n in NODES}
            d["options"].pop("policy_out", None)
            d["entries"].pop("blacklist", None)
            d["entries"]["management"] = [{"cidr": ADMINS}, {"cidr": "10.20.0.0/24"}]
            d["ipsets"] = [{"name": s} for s in d["entries"]]
            d["rules"][:] = copy.deepcopy(OPEN if aim else rng.choice([OPEN, OPEN[:1], OPEN[1:], []])) + [r for r in d["rules"][2:] if rng.random() < .3]
        d["options"]["enable"] = 1
        rows, digest = d["rules"], doors.digests()
        verb = "delete" if aim else rng.choice(["delete", "delete", "add", "policy", "entry"])
        if verb == "delete" and rows:
            asked = "DELETE", f"/rules/{rng.randrange(min(2, len(rows)))}", {"digest": digest["rules"]}
        elif verb == "policy":
            asked = "PUT", "/options", {"digest": digest["options"], "policy_in": next(p for p in ("DROP", "REJECT") if p != d["options"].get("policy_in"))}
        elif verb == "entry" and d["entries"].get("management"):
            asked = "DELETE", "/ipsets/management/entries", {"digest": digest["ipset:management"], "cidr": d["entries"]["management"][0]["cidr"]}
        else:
            asked = "POST", "/rules", {"digest": digest["rules"], "rule": body_of(rng.choice([{**OPEN[0], "dport": "8006"}, {**OPEN[0], "dport": "22"}]))}
        before, cut, theirs, both = copy.deepcopy(d), not aim and rng.random() < .3, {}, aim or rng.random() < .4

        def hook(q):
            if q.method != "GET" and not theirs:
                if both and doors.dc["entries"].get("management"):
                    doors.dc["entries"]["management"].pop(0)  # the other way in for the admins
                else:
                    other(rng, doors)
                theirs.update(copy.deepcopy(doors.dc))
                if cut:
                    doors.cut("node4")
            elif q.method != "GET":
                doors.heal()
        doors.up.hook, n = hook, len(doors.up.writes)
        r = doors.do(*asked)
        if r.status_code != 200:
            doors.up.hook = None
            doors.heal()
            assert r.status_code in (400, 404, 409, 502), r.text
            word = r.json()["error"]
            said[word] = said.get(word, 0) + 1
            if (doors.watch() or {}).get("state") in fwwatch.RUNNING:
                over(doors)
            continue
        after = copy.deepcopy(doors.dc)
        own = [k for k in CHANGED if after[k] != theirs[k]]
        w = over(doors)
        doors.up.hook = None
        doors.heal()
        now, then = {(a, b) for a, b, _ in shut(doors, nodes, after)}, {(a, b) for a, b, _ in shut(doors, nodes, theirs)}
        what = f"{asked} {own}\nbefore {before}\ntheirs {theirs}\nafter {after}\nshut {now}, without {then}\n{w}"
        said[w["state"]] = said.get(w["state"], 0) + 1
        if w["state"] == "undone":
            steps = len(doors.up.writes) - n - 1  # a deleted rule comes back in up to three
            assert (steps == 1 or 1 < steps <= 3 and asked[0] == "DELETE") and plain(doors.dc) == plain(theirs), what  # its own change, and nothing of the other's
            assert then <= now and (cut or now - then), what
            word = "opened again" if now - then else "a node was cut off"
            said[word] = said.get(word, 0) + 1
        else:
            assert len(doors.up.writes) == n + 1 and plain(doors.dc) == plain(after), what
            if w["state"] == "passed":
                assert not now, what
            elif w["state"] == "changed" and not cut and now - then and then <= now and "Somebody has changed" not in w["detail"] and "Before this change" not in w["detail"]:
                word = "left closed"  # stricter than the model: it names what it could not tell, see below
                said[word] = said.get(word, 0) + 1
    print(f"seed {seed}: {said}")
    assert said.get("undone", 0) > 3 and said.get("opened again", 0) > 1 and said.get("passed", 0) > 3 and said.get("changed", 0) > 1 and said.get("left closed", 0) <= 2, said


def test_the_model_sees_a_closed_door(doors):  # noqa: F811
    """`shut` itself."""
    nodes = {n: {"options": {}, "rules": []} for n in NODES}
    doors.dc["rules"][:] = copy.deepcopy(OPEN)
    assert shut(doors, nodes) == []
    doors.dc["rules"].insert(0, {"type": "in", "action": "DROP", "enable": 1, "proto": "tcp", "dport": "22", "source": "10.20.9.3"})
    assert {(n, c) for n, c, _ in shut(doors, nodes)} == {(n, "admin_ssh") for n in NODES}
    doors.dc["rules"][0]["source"] = AT["node2"]
    assert {(n, c) for n, c, _ in shut(doors, nodes)} == {(n, "peers_ssh") for n in NODES if n != "node2"}


@pytest.mark.parametrize("seed", range(2))
def test_a_repair_loads_nothing_that_closes_a_door(doors, monkeypatch, seed):  # noqa: F811
    """A rule that iptables refuses is among the cluster's rules, or in a group, and with it other rules that were saved and are not loaded. It is repaired: when that is
    sent, the model finds every door open with all that was held back; when the model finds one closed, nothing was sent."""
    monkeypatch.setattr(fwwatch, "WATCH_FOR", 0.0)
    rng, said = random.Random(4700 + seed), {}
    for i in range(ROUNDS * 4):
        nodes = put(doors, rng)
        doors.dc["options"]["enable"] = 1
        nft = any(n["options"].get("nftables") for n in nodes.values())
        group, bad = rng.random() < .5 and not nft, {"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": rng.choice(["08080", "9:010", "22:22,80"])}
        rows = doors.dc["rules"]
        if rng.random() < .6:  # the doors are open, but for one rule that may close one
            doors.paths |= {"/storage": [], "/cluster/options": {}, **{f"/nodes/{n}/firewall/rules": [] for n in NODES}}
            nodes = {n: {**x, "rules": []} for n, x in nodes.items()}
            doors.dc["options"].pop("policy_out", None)
            doors.dc["entries"] |= {k: [] for k in ("blacklist",) if k in doors.dc["entries"]}
            rows[:] = [*([fwevallab.random_rule(rng, 4, "group", True)] if rng.random() < .5 else []), *copy.deepcopy(OPEN)]
        if group:
            doors.dc["groups"].append({"group": "ours"})
            rows.append({"type": "group", "action": "ours", "enable": 1})
            rows = doors.dc["group_rules"]["ours"] = [dict(r) for r in OPEN[:rng.randrange(3)]]
        pos = rng.randrange(len(rows) + 1)
        rows.insert(pos, bad)
        n, tail = len(doors.up.writes), f"/groups/ours/rules/{pos}" if group else f"/rules/{pos}"
        r = doors.do("DELETE", tail, {"digest": pvemock.GuestFirewalls.digest(rows), "confirm": "ours"})
        if r.status_code == 200:
            assert shut(doors, nodes) == [], (doors.dc, nodes)
            wait(doors, "passed")
        else:
            assert r.status_code == 409 and len(doors.up.writes) == n and bad in rows, r.text
        word = (group, "sent" if r.status_code == 200 else r.json().get("check") or r.json()["error"])
        said[word] = said.get(word, 0) + 1
    print(said)
    assert all(said.get((g, "sent"), 0) > 2 for g in (True, False)) and sum(n for (_, w), n in said.items() if w in ("console", "admin_web", "admin_ssh", "peers_ssh", "corosync")) > 2, said
