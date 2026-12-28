# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01 phase 1, second independent review: the fix round. The marks (xfail)
went with fix round 2. The page's findings are in e2e/network.review.spec.js."""
import random

import pytest

from app.netstate import comment_of
from app.redact import redact_text
from tests.test_net01 import ifaces
from tests.test_net01_diff import hunk
from tests.test_net01_fix1 import chips, whole
from tests.test_net01_review import LAN, MAIN, SAN, VNETS, ZONE, eth, guest, row
from tests.test_net01_review_model import NODE


# ---- 1: a bridge that Proxmox does not list, with guests on it ----

@pytest.mark.parametrize("over", [{"guests": guest("virtio=A,bridge=vmbr9")}, {"zones": [{**ZONE, "bridge": "vmbr9"}], "vnets": VNETS}], ids=["guests", "zone"])
def test_a_bridge_that_is_not_listed_may_run_on_a_card_that_belongs_to_nothing(over):
    """vmbr9 may be made in a file of interfaces.d. The unknown goes to the other bridges, which vmbr9 is not, and leaves out the card it may run on."""
    assert chips([*LAN, eth("eno3")], "eno3", **over)


def test_a_port_that_is_not_listed_marks_the_free_cards():
    """The rule of the module for the same question one level lower: this one is right."""
    assert chips([*LAN, eth("eno3"), row("vmbr1", "bridge", bridge_ports="bond9")], "eno3", "unknown")


# ---- 2: secrets ----

@pytest.mark.parametrize("text", [
    "+#wpa-psk hunter2", "+#wireless-key hunter2",  # an option that somebody has switched off
    "+#up curl -u admin:hunter2 https://10.20.0.9/", "+#down sshpass -p hunter2 ssh 10.20.0.9", "+##post-up curl -u admin:hunter2 https://10.20.0.9/",
    "-\tpost-up \\\n-\t  curl -u admin:hunter2 https://10.20.0.9/", "-\tpost-up curl\\\n-\t  -u admin:hunter2 https://10.20.0.9/"],
    ids=["psk", "wireless-key", "up", "down", "two-marks", "command-on-the-next-line", "no-space-before-the-backslash"])
def test_a_secret_in_a_line_that_is_switched_off_or_goes_on(text):
    assert "hunter2" not in redact_text(text)


def test_the_second_line_of_a_command_in_a_comment():
    """In the diff it is cut; the comment of the interface is cut line by line, so there it is not."""
    assert "hunter2" not in comment_of({"comments": "post-up curl \\\n  -u admin:hunter2 https://10.20.0.9/\n"})


# ---- 3: the type ----

@pytest.mark.parametrize("name, rows, changes, was", [
    ("vmbr0", [eth("eno1"), row("vmbr0", "OVSBridge", ovs_ports="eno1", **MAIN)],
     hunk(" iface vmbr0 inet static", " \taddress 10.20.0.21/24", " \tgateway 10.20.0.1", "-\tbridge-ports eno1", "-\tbridge-stp off", "-\tbridge-fd 0",
          "+\tovs_type OVSBridge", "+\tovs_ports eno1", " "), "bridge"),
    ("eno2", [*LAN, row("eno2", "OVSPort", ovs_bridge="vmbr1"), row("vmbr1", "OVSBridge", ovs_ports="eno2")],
     hunk(" iface eno2 inet manual", "+\tovs_type OVSPort", "+\tovs_bridge vmbr1", " "), "eth")], ids=["bridge", "card"])
def test_a_staged_type_is_not_given_as_the_running_one(name, rows, changes, was):
    got = ifaces(whole(rows, changes))[name]
    assert got["staged"] == "changed"
    assert (got["running"] or {}).get("type", got["type"]) in (was, "unknown")


# ---- 4: a storage that is served by name ----

@pytest.mark.parametrize("server", [NODE, f"{NODE}.acme.example"])
@pytest.mark.parametrize("over", [{"nodes": "node2,node3"}, {"disable": 1}], ids=["for-the-others", "disabled"])
def test_the_node_that_serves_a_storage_by_its_name(server, over):
    """The node itself serves the storage, by its name. While the storage is on here, the name is unknown; else nothing is said, though the name is this node's own."""
    assert chips([*LAN, SAN], "eno2", storage=[{"storage": "nas", "type": "nfs", "server": server, **over}])


# ---- right: SDN's waiting values against a running list that is made first ----

def pair(r):
    """(what runs, what will run, the same as Proxmox's list with `pending`), as a real cluster answers."""
    now, later, listed = [], [], []
    for k in range(r.randint(1, 3)):
        a, b = ({"zone": f"z{k}", "type": "vlan", "bridge": r.choice(["vmbr1", "vmbr2"]), **({"nodes": r.choice([NODE, "node2", f"node2,{NODE}"])} if r.random() < .6 else {})}
                for _ in "ab")
        kind = r.choice(["same", "new", "changed", "deleted"])
        if kind == "same":
            now, later, listed = [*now, a], [*later, a], [*listed, a]
        elif kind == "new":
            later.append(b)
            listed.append({"zone": b["zone"], "type": "vlan", "state": "new", "pending": {k: v for k, v in b.items() if k not in ("zone", "type")}})
        elif kind == "deleted":
            now.append(a)
            listed.append({**a, "state": "deleted", "pending": {}})
        else:
            now, later = [*now, a], [*later, b]
            wait = {f: b.get(f, "deleted") for f in ("bridge", "nodes") if a.get(f) != b.get(f)}
            listed.append({**a, **({"state": "changed", "pending": wait} if wait else {})})
    return now, later, listed


def test_waiting_sdn_values_change_nothing_that_runs():
    rows = [*LAN, *(x for n in (1, 2) for x in (eth(f"eno{n + 2}"), row(f"vmbr{n}", "bridge", bridge_ports=f"eno{n + 2}")))]
    r, seen = random.Random("net01 review2 sdn"), 0
    for _ in range(1500):
        now, later, listed = pair(r)

        # a zone that runs has a row with its type there
        runs = [{"type": "network", "network-type": "zone", "network": z["zone"], "zone-type": z["type"], "node": NODE, "status": "available"} for z in now]

        def said(zones):
            return {n: {(c["what"], c["detail"]): c["after"] for c in i["carries"]} for n, i in ifaces(whole(rows, zones=zones, resources=runs)).items()}
        a, b, got = said(now), said(later), said(listed)
        for n in got:
            assert {k for k, after in got[n].items() if not after} == a[n].keys(), (n, listed)
            assert {k for k, after in got[n].items() if after} == b[n].keys() - a[n].keys(), (n, listed)
            seen += any(got[n].values())
        assert "deleted" not in repr(got)
    assert seen > 500


@pytest.mark.parametrize("changes", ["nonsense", 7])
def test_a_diff_that_cannot_be_read_leaves_no_interface_free(changes):
    for i in ifaces(whole([*LAN, SAN, eth("eno3")], changes)).values():
        assert any(c["what"] == "unknown" and not c["after"] for c in i["carries"]), i["iface"]
