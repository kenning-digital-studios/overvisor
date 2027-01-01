# SPDX-License-Identifier: AGPL-3.0-or-later
"""Small corrections: what a person may do on one path, names for groups, the chart of a new guest, the kept lists after a backup, a storage whose size is hidden."""
import json
import re
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from app import attention as att
from app import personpve
from app.pve import PveError
from app.site import SiteError, parse_site
from tests.conftest import ENDPOINTS, OPS_TOKEN_ID
from tests.test_attention import NODES, STORE, facts
from tests.test_bkp02 import world  # noqa: F401  the fixture
from tests.test_cluster_roles import HOME_ADMIN, LAB_ADMIN, LAB_VIEW, two  # noqa: F401  the fixture
from tests.test_personpve import ADMIN, lab  # noqa: F401  the fixture
from tests.test_site import MIN

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = json.loads(Path(__file__).with_name("cln.example.json").read_text())
MAY = "/api/v1/clusters/acme-lab/pve-signin/may"


# ---- what this person may do on one path ----

def may(p, on, status=200):
    r = p.ask("GET", MAY, params={"on": on})
    assert r.status_code == status, r.text
    return r.json()


def asked(lab):  # noqa: F811
    return lab.pve["acme-lab"].asked(personpve.PERMISSIONS)


def test_may_gives_the_privileges_of_exactly_one_path(lab):  # noqa: F811
    p, pve = lab.person(role="viewer"), lab.pve["acme-lab"]
    p.sign_in()
    for on, path, name in (("vms/104", "/vms/104", "guest"), ("storage/nas", "/storage/nas", "storage"), ("nodes/node1", "/nodes/node1", "node"), ("cluster", "/", "cluster")):
        want = EXAMPLE["may"][name]
        pve.perms[path] = {x: 1 for x in want["data"]["privileges"]}
        before, got = len(asked(lab)), may(p, on)
        assert got["data"] == want["data"] and set(got) == set(want)
        assert len(asked(lab)) == before + 1 and "authorization" not in asked(lab)[-1][4]
    pve.perms["/vms/105"] = {}
    assert may(p, "vms/105")["data"] == EXAMPLE["may"]["nothing_allowed"]["data"]


def test_a_privilege_that_holds_only_there_counts(lab):  # noqa: F811
    p = lab.person()
    p.sign_in()
    lab.pve["acme-lab"].perms["/vms/104"] = {"VM.Audit": 1, "VM.PowerMgmt": 0}
    assert may(p, "vms/104")["data"]["privileges"] == ["VM.Audit", "VM.PowerMgmt"]


def test_may_is_kept_a_minute_for_that_sign_in_alone(lab):  # noqa: F811
    p, other, pve = lab.person(), lab.person("viewer@acme.example", 2), lab.pve["acme-lab"]
    p.sign_in(), other.sign_in()
    n, first = len(asked(lab)), may(p, "vms/104")
    lab.clock.t += 59
    pve.perms["/vms/104"] = {"VM.Audit": 1}
    assert may(p, "vms/104") == first and len(asked(lab)) == n + 1
    assert may(other, "vms/104")["data"]["privileges"] == ["VM.Audit"]
    lab.clock.t += 2
    assert may(p, "vms/104")["data"]["privileges"] == ["VM.Audit"]
    lab.clock.t += 61
    pve.broken["", personpve.PERMISSIONS] = httpx.ReadTimeout("slow")
    assert may(p, "vms/104")["data"] is None, "an older answer than a minute is none"
    del pve.broken["", personpve.PERMISSIONS]
    may(p, "vms/104")
    p.ask("DELETE", p.at("acme-lab"))
    assert may(p, "vms/104")["data"] is None, "kept after the sign-out"


@pytest.mark.parametrize("answer", [httpx.Response(500), httpx.Response(403), httpx.Response(200, json={"data": []}), httpx.Response(200, json={"data": {"/vms/104": 1}})])
def test_may_is_null_when_it_is_not_known(lab, answer):  # noqa: F811
    p = lab.person()
    assert may(p, "vms/104")["data"] is EXAMPLE["may"]["not_signed_in"]["data"] is None and not asked(lab)
    p.sign_in()
    lab.pve["acme-lab"].broken["", personpve.PERMISSIONS] = answer
    got = may(p, "vms/104")
    assert got["data"] is None and set(got) == set(EXAMPLE["may"]["no_answer"])


def test_may_ends_a_sign_in_that_proxmox_no_longer_takes_and_is_null_without_the_setting(lab):  # noqa: F811
    p = lab.person()
    p.sign_in()
    lab.pve["acme-lab"].disabled.add(f"{ADMIN}@entra")
    assert may(p, "vms/104")["data"] is None and p.state()["signed_in"] is False
    lab.open(lab.entry("acme-lab", person_signin=None))
    n = len(asked(lab))
    assert may(p, "vms/104")["data"] is None and len(asked(lab)) == n


@pytest.mark.parametrize("on", ["", "vms", "vms/", "vms/99", "vms/104/x", "vms/../access", "storage/", "storage/a b", "storage/a/b", "nodes/node9", "nodes/", "cluster/", "/", "/vms/104", "access/users",
                                "pool/x", "vms/104\n"])
def test_may_takes_its_four_forms_only(lab, on):  # noqa: F811
    p = lab.person()
    p.sign_in()
    n = len(asked(lab))
    assert may(p, on, 400)["error"] == "bad_request" and len(asked(lab)) == n
    assert p.ask("GET", MAY).status_code == 400


def test_may_does_not_ask_about_what_the_cluster_does_not_have(lab):  # noqa: F811
    p = lab.person(role="viewer")
    p.sign_in()
    n = len(asked(lab))
    for on in (*(f"vms/{vmid}" for vmid in range(100_000, 100_600)), "storage/gone"):
        assert may(p, on)["data"] is None
    assert len(asked(lab)) == n and not lab.signins._allowed._entries


def test_may_keeps_the_newest_200_answers_of_a_cluster(lab):  # noqa: F811
    p = lab.person(role="viewer")
    p.sign_in(), p.sign_in("lab2")
    lab.pve["acme-lab"].resources = [{"type": "qemu", "vmid": v, "node": "node1"} for v in range(1000, 1201)]
    p.ask("GET", MAY.replace("acme-lab", "lab2"), params={"on": "vms/104"})
    for v in range(1000, 1201):
        assert may(p, f"vms/{v}")["data"]
    n = len(asked(lab))
    assert len(lab.signins._allowed._entries) == 201, "200 here, and the other cluster's"
    may(p, "vms/1001"), may(p, "vms/1200")
    assert len(asked(lab)) == n
    may(p, "vms/1000")
    assert len(asked(lab)) == n + 1, "the oldest went first"


# ---- names for groups ----

def test_group_names_are_cleaned_and_limited():
    def names(v):
        return parse_site(json.dumps({**MIN, "group_names": v}))
    assert parse_site(json.dumps(MIN)).group_names == {}
    s = names({LAB_VIEW.upper(): " Lab \n view\u202eers ", "Night shift": "Nights"})
    assert (s.group_name(LAB_VIEW), s.group_name("Night shift"), s.group_name("night shift"), s.group_name("x")) == ("Lab viewers", "Nights", None, None)
    assert len(names({"g": "x" * 300}).group_name("g")) == 200 and len(names({f"g{i}": "x" for i in range(200)}).group_names) == 200
    for bad in ([], "x", {"g": ""}, {"g": " \n"}, {"g": 5}, {"g": None}, {"": "x"}, {"g" * 201: "x"}, {f"g{i}": "x" for i in range(201)}, {LAB_VIEW: "a", LAB_VIEW.upper(): "b"}):
        with pytest.raises(SiteError, match="group_names"):
            names(bad)


def test_group_names_go_to_who_sees_the_groups_and_give_no_role(two):  # noqa: F811
    s = two.settings
    named = replace(s, site=replace(s.site, group_names={LAB_VIEW: "Lab viewers", LAB_ADMIN: s.admin_group, "elsewhere": "Not shown"}))
    tc = two.open(s.admin_group, settings=named)
    got = tc.get("/api/v1/clusters").json()
    assert got["group_names"] == {LAB_VIEW: "Lab viewers", LAB_ADMIN: s.admin_group}
    assert set(got) == set(EXAMPLE["clusters"]["named"])
    assert next(r for r in got["data"] if r["id"] == "lab2")["access"] == {"view": [LAB_VIEW], "admin": [LAB_ADMIN]}, "the ids stay as they are"
    for group in (HOME_ADMIN, LAB_ADMIN):  # admin of one cluster only
        r = two.as_(tc, group).get("/api/v1/clusters")
        assert "group_names" not in r.json() and "Lab viewers" not in r.text
    assert two.as_(tc, "Lab viewers").get("/api/v1/clusters").status_code == 403
    plain = two.open(s.admin_group).get("/api/v1/clusters").json()
    assert set(plain) == set(EXAMPLE["clusters"]["without_names"])


# ---- the chart of a guest that is seconds old ----

GUEST, NODE = "/api/v1/vms/node4/214/rrd", "/api/v1/nodes/node4/rrd"
NO_FILE = "RRD error: rrdcached@unix:/var/run/rrdcached.sock: rrd_fetch_r failed: opening '/var/lib/rrdcached/db/pve-vm-9.0/987': No such file or directory"


def chart_says(upstream, status, text):
    seen = []

    def override(path, params):
        if path.endswith("/rrddata"):
            seen.append(path)
            return status, {"data": None, "message": text}
    upstream.override = override
    return seen


@pytest.mark.parametrize("url", [GUEST, NODE])
def test_a_chart_without_data_yet_is_empty_and_marks_no_endpoint(make, upstream, url):
    c = make()
    c.get("/api/v1/cluster/status")
    seen = chart_says(upstream, 500, NO_FILE)
    r = c.get(url)
    assert r.status_code == 200 and r.json()["data"] == EXAMPLE["chart"]["no_data_yet"]["data"] and set(r.json()) == set(EXAMPLE["chart"]["no_data_yet"])
    assert c.app.state.client.bad_endpoints() == {} and len(seen) == 1


@pytest.mark.parametrize("text", ["got timeout", "unable to open file '/etc/pve/nodes/node4/qemu-server/214.conf' - No such file or directory"])
def test_another_error_of_a_chart_is_an_error_and_marks_no_endpoint_either(make, upstream, text):
    c = make()
    seen = chart_says(upstream, 500, text)
    r = c.get(GUEST)
    assert (r.status_code, r.json()["error"]) == (502, "pve_error") and c.app.state.client.bad_endpoints() == {} and len(seen) == 1


@pytest.mark.parametrize("status", [502, 595])
def test_an_endpoint_that_cannot_serve_is_still_marked_by_a_chart(make, upstream, status):
    c = make()
    seen = chart_says(upstream, status, NO_FILE)
    assert c.get(GUEST).status_code == 503
    assert len(seen) == len(ENDPOINTS) == len(c.app.state.client.bad_endpoints())


def test_the_same_words_about_something_else_still_mark_it(make, upstream):
    upstream.override = lambda path, params: (500, {"data": None, "message": NO_FILE}) if path == "/cluster/ha/rules" else None
    c = make()
    with pytest.raises(PveError):
        c.portal.call(c.app.state.client.get, "/cluster/ha/rules")
    assert len(c.app.state.client.bad_endpoints()) == len(ENDPOINTS)


# ---- a new backup shows at once ----

@pytest.mark.parametrize("seen_in", ["task", "list"])
def test_a_backup_that_ended_drops_the_lists_of_the_backup_server_once(world, upstream, clock, seen_in):  # noqa: F811
    world()
    upid = upstream.cluster.new_task("node1", "vzdump", "205", user=OPS_TOKEN_ID, start=int(clock.wall()) - 60)

    def read_again() -> bool:
        """Whether the page that looks at the task reads the server's lists of snapshots again."""
        clock.t += 6  # the list of tasks is kept some seconds
        assert world.client.get(f"/api/v1/tasks/node1/{upid}" if seen_in == "task" else "/api/v1/tasks").status_code == 200
        n = len(world.pbs.calls)
        world()
        return any(r.url.path.endswith("/snapshots") for r in world.pbs.calls[n:])
    assert not read_again(), "it still runs"
    upstream.cluster.tasks[upid].update(status="stopped", exitstatus="OK", endtime=int(clock.wall()))
    assert read_again()
    assert not read_again(), "more than once"


# ---- a storage whose size Proxmox hides ----

def test_a_backup_storage_without_a_size_was_not_checked():
    pbs = {**STORE, "storage": "backup-a", "plugintype": "pbs", "content": "backup"}
    for hidden in ({"disk": 0, "maxdisk": 0}, {"disk": None, "maxdisk": None}):
        p = facts([*NODES, {**pbs, **hidden}])["storage"]
        assert (p.items, p.unread, p.note) == ([], "Size not known: backup-a", None)
        assert p.checked("acme-lab", "storage")["state"] == "unknown"
        assert facts([*NODES, pbs, {**pbs, "node": "node2", **hidden}])["storage"] == att.Part(), "another node gave it"
    tank = {**STORE, "storage": "tank", "plugintype": "dir", "content": "iso,backup", "disk": 0, "maxdisk": 0}
    assert facts([*NODES, tank])["storage"].unread == "Size not known: tank on node1"
    assert facts([*NODES, {**pbs, "status": "unknown", "disk": None, "maxdisk": None}])["storage"].unread == "Could not be read: backup-a"


# ---- the documents ----

def test_no_test_looks_for_the_heading_of_an_unreleased_version():
    """It is another one after the release, and the test would fail then."""
    words = " ".join(("Next", "version"))
    files = [f for d in ("api/tests", "scripts", "src", "tests", "tierguard/tests") for f in (ROOT / d).rglob("*") if re.search(r"(?:^test_.*\.py|\.(?:test|spec)\.\w+|\.Tests\.ps1)\Z", f.name)]
    assert len(files) > 150
    assert [str(f.relative_to(ROOT)) for f in files if words in f.read_text()] == []
