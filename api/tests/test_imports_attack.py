# SPDX-License-Identifier: AGPL-3.0-or-later
"""Attacks on the import of VMs: app/imports.py and the import part of app/content.py."""
import copy
import json
import re

import httpx
import pytest

from tests.conftest import WRITE_HEADERS as H
from tests.importlab import ESX, GIB, LOCAL, MIB, Lab, ova
from tests.lab2mock import LAB2_HOST_RE
from tests.test_cluster_roles import HOME_ADMIN, LAB_ADMIN, UNKNOWN
from tests.test_cluster_roles import two  # noqa: F401  the fixture
from tests.test_content_import import Sink
from tests.test_imports_write import NEVER, ONE, TWO, body_for, plan, send
from tests.test_prov import audit_lines, wait_job, writes_sent

LIST = "/api/v1/nodes/node2/storage/{}/content?content=import"


@pytest.fixture
def lab(upstream):
    upstream.override = lab = Lab()
    return lab


@pytest.fixture
def admin(make, lab):
    return make(role="admin")


def look(c, volume, storage=None):
    return c.get(f"/api/v1/nodes/node2/storage/{storage or volume.split(':')[0]}/import", params={"volume": volume})


# ---- names and paths ----

@pytest.mark.parametrize("volume", [
    "local:import/../one-disk.ova", "local:import/./one-disk.ova", "local:import//one-disk.ova", "local:import/one-disk.ov", "local:import/one-disk", "local:import/one-disk.ova ",
    " local:import/one-disk.ova", "local:import/one-disk%2Eova", "local:import%2Fone-disk.ova", "local:import/one-disk.ova,format=raw", "local:import/one-disk.ova/one-disk-disk1.vmdk",
    "LOCAL:import/one-disk.ova", "import/one-disk.ova", "/var/lib/vz/import/one-disk.ova", "san-vm:vm-214-disk-0", "local:import/One-disk.ova", "local:import/one-disk.ova\u200b", ""])
def test_only_the_exact_volume_of_the_list(admin, lab, upstream, volume):
    good = body_for(admin, ONE)
    lab.asked.clear()
    assert look(admin, volume, "local").status_code in (400, 404)
    for route in ("/api/v1/imports", "/api/v1/imports/plan"):
        assert admin.post(route, json={**good, "volume": volume}, headers=H).status_code in (400, 404)
    assert lab.asked == [] and writes_sent(upstream) == []


def test_a_volume_of_another_storage(admin, lab, upstream):
    v = ESX + "busy/busy.vmx"
    assert look(admin, v, "local").status_code == 404 and look(admin, ONE, "esx-lab").status_code == 404
    lab.row = lambda volid: {"volid": ONE, "size": 5}  # a list that names another storage's file
    assert look(admin, ONE, "esx-lab").status_code == 404
    assert writes_sent(upstream) == [] and lab.asked == []


def test_a_name_that_begins_another_name(admin, lab, upstream):
    """a.ova and a.ova.ova: the disk of the one is no disk of the other."""
    short, long = LOCAL + "a.ova", LOCAL + "a.ova.ova"
    for v in (short, long):
        lab.things[v] = (MIB, ova("a.ova.ova", {"scsi0": ("d.vmdk", GIB)}))
    assert look(admin, short).json()["data"]["disks"] == []
    assert plan(admin, body_for(admin, long))["params"]["scsi0"] == f"san-vm:0,import-from={long}/d.vmdk"


@pytest.mark.parametrize("inner", ["a%2Fb.vmdk", "a%00.vmdk", "a;b.vmdk", "a\"b.vmdk", "a'b.vmdk", "ä.vmdk", "a:b.vmdk", "$(x).vmdk", "a,ssd=1.vmdk", "..vmdk", "x/../y.vmdk", "/etc/x.vmdk", "\u00a0.vmdk", "a.vmdk\n"])
def test_an_inner_disk_name_that_proxmox_does_not_allow(admin, lab, inner):
    lab.things[ONE][1]["disks"]["scsi1"] = {"volid": f"{ONE}/{inner}", "size": 1}
    d = look(admin, ONE).json()["data"]
    assert [x["key"] for x in d["disks"]] == ["scsi0"] and "disk_unsupported" in [p["code"] for p in d["problems"]]


@pytest.mark.parametrize("inner", ["di\u017fk.vmdk", "dis\u212a.vmdk"])
def test_letters_that_only_look_like_ascii_when_case_is_ignored(admin, lab, inner):
    lab.things[ONE][1]["disks"]["scsi1"] = {"volid": f"{ONE}/{inner}", "size": 1}
    assert [x["key"] for x in look(admin, ONE).json()["data"]["disks"]] == ["scsi0"]


@pytest.mark.parametrize("inner", ["a = b+c.vmdk", " a.vmdk", "-a.raw"])
def test_an_inner_disk_name_with_spaces_and_equals_signs(admin, lab, inner):
    lab.things[ONE][1]["disks"]["scsi0"]["volid"] = f"{ONE}/{inner}"
    assert plan(admin, body_for(admin, ONE))["params"]["scsi0"] == f"san-vm:0,import-from={ONE}/{inner}"


@pytest.mark.parametrize("path", ["Büro (alt)/srv 100% = +1.vmx", "日本/日本.vmx", "a&b#c?d/x.vmx"])
def test_an_esxi_name_with_signs_reaches_proxmox_as_it_is(admin, lab, path):
    v = ESX + path
    lab.things[v] = (0, copy.deepcopy(lab.things[ESX + "busy/busy.vmx"][1]))
    assert v in [r["volid"] for r in admin.get(LIST.format("esx-lab")).json()["data"]]
    assert look(admin, v).status_code == 200 and lab.asked[-1] == v


# ---- numbers ----

@pytest.mark.parametrize("value", ["-1", -1, 0, "0", 1.5, "1.5", "1e3", "0x10", " 2", "2 ", "٣", "9" * 30, 2**70, True, [], {}, ""])
def test_numbers_that_are_none(admin, lab, value):
    meta = lab.things[ONE][1]
    meta["create-args"].update(cores=value, sockets=value, memory=value)
    meta["disks"]["scsi0"]["size"] = value
    d = look(admin, ONE).json()["data"]
    assert (d["vm"]["cores"], d["vm"]["sockets"], d["vm"]["memory"], d["disks"][0]["size"]) == (1, 1, 512, None)
    assert "not known" in " ".join(plan(admin, body_for(admin, ONE))["warnings"])


@pytest.mark.parametrize("field", ["cores", "sockets", "memory", "vmid"])
@pytest.mark.parametrize("value", ["2", -1, 0, 2.5, 2**70, True, [2], {}])
def test_numbers_of_a_request(admin, upstream, field, value):
    assert plan(admin, body_for(admin, ONE, **{field: value}), 400)["error"] == "bad_request"


def test_a_size_that_fills_the_storage(admin, lab, upstream):
    lab.things[ONE][1]["disks"]["scsi0"]["size"] = str(2**53 - 1)
    assert send(admin, body_for(admin, ONE), 409)["error"] == "no_space" and writes_sent(upstream) == []


# ---- the same thing twice ----

def test_two_cards_with_the_same_mac(admin, lab):
    mac = {"model": "e1000", "macaddr": "00:50:56:01:02:03"}
    lab.things[ONE][1]["net"] = {"net0": mac, "net1": {**mac, "macaddr": mac["macaddr"].lower()}}
    body = body_for(admin, ONE)
    for n in body["nets"]:
        n["keep_mac"] = True
    r = admin.post("/api/v1/imports/plan", json=body, headers=H)
    assert r.status_code == 400 or any("same MAC" in w or "twice" in w for w in r.json()["data"]["warnings"])


def test_a_raw_body_with_a_key_twice(admin, upstream):
    """The last one counts everywhere, so nothing is checked that is not sent."""
    raw = json.dumps(body_for(admin, ONE))[:-1] + ', "target": "nowhere"}'
    r = admin.post("/api/v1/imports", content=raw, headers={**H, "Content-Type": "application/json"})
    assert r.status_code == 400 and writes_sent(upstream) == []


# ---- who ----

@pytest.mark.parametrize("method, path", [("GET", "/nodes/node2/storage/local/import?volume=local:import/one-disk.ova"), ("POST", "/imports/plan"), ("POST", "/imports")])
def test_a_cluster_without_a_role_is_as_one_that_does_not_exist(two, method, path):  # noqa: F811
    tc = two.open(LAB_ADMIN)
    ways = [tc.request(method, f"/api/v1/clusters/{cid}{path}", json={} if method == "POST" else None, headers=H) for cid in ("acme-lab", "no-such")]
    assert [(r.status_code, r.json()) for r in ways] == [(404, UNKNOWN)] * 2
    assert two.upstream.calls == [] and two.lab.calls == []


def test_a_viewer_can_look_and_not_plan(make, lab, upstream, audit_dir):
    viewer = make(role="viewer")
    body = body_for(viewer, ONE)
    for route in ("/api/v1/imports/plan", "/api/v1/imports", "/api/v1/clusters/acme-lab/imports"):
        assert viewer.post(route, json=body, headers=H).status_code == 403
    assert writes_sent(upstream) == [] and not list(audit_dir.iterdir())


def test_two_clusters_with_a_storage_of_the_same_name(two):  # noqa: F811
    """Each cluster has its own file `x.ova` on `local`: the lists and descriptions stay apart, and a `seen` of the one is none of the other."""
    labs = {}
    for cid, name in (("acme-lab", "from-home"), ("lab2", "from-lab")):
        labs[cid] = lab = Lab()
        lab.things = {LOCAL + "x.ova": (MIB, ova("x.ova", {"scsi0": (f"{name}.vmdk", GIB)}, name=name)), LOCAL + f"only-{name}.ova": (MIB, 500)}
    two.upstream.override = labs["acme-lab"]

    def there(request):
        path = request.url.path[len("/api2/json"):]
        got = labs["lab2"](re.sub("lab-[ab]", "node1", path), dict(request.url.params)) if request.method == "GET" and "storage" in path else None
        return httpx.Response(got[0], json=got[1]) if got else two.lab.handler(request)
    two.upstream.router.route(host__regex=LAB2_HOST_RE, port=8006).mock(side_effect=there)
    tc = two.open(HOME_ADMIN, LAB_ADMIN)
    got = {}
    for _ in range(2):  # the second time from the cache, where there is one
        for cid, node, name, other in (("acme-lab", "node2", "from-home", "from-lab"), ("lab2", "lab-a", "from-lab", "from-home")):
            base = f"/api/v1/clusters/{cid}/nodes/{node}/storage/local"
            text = tc.get(f"{base}/content?content=import").text
            assert f"only-{name}" in text and other not in text
            r = tc.get(f"{base}/import", params={"volume": LOCAL + "x.ova"})
            assert r.json()["data"]["vm"]["name"] == name and other not in r.text
            got[cid] = r.json()["data"]["seen"]
            assert tc.get(f"{base}/import", params={"volume": LOCAL + f"only-{other}.ova"}).status_code == 404
    assert got["acme-lab"] != got["lab2"]


# ---- an ESXi volume ----

def test_nothing_is_written_to_an_esxi_host(admin, upstream):
    v = ESX + "print server/print server.vmx"
    for path, sent in (("upload?content=import&filename=a.ova", None), ("download-url", {"url": "https://images.example.org/a.ova", "filename": "a.ova", "content": "import", "checksum": "a" * 64, "checksum_algorithm": "sha256"})):
        assert admin.post(f"/api/v1/nodes/node2/storage/esx-lab/{path}", json=sent, headers=H).status_code == 400
    r = admin.request("DELETE", "/api/v1/nodes/node2/storage/esx-lab/content", json={"volume": v, "confirm": "print server"}, headers=H)
    assert r.status_code == 400 and writes_sent(upstream) == []


@pytest.mark.parametrize("silent", [False, True])
@pytest.mark.parametrize("what", ["content", "import-metadata"])
def test_an_esxi_host_that_is_off_says_nothing_about_the_cluster(admin, upstream, what, silent):
    """Proxmox answers 500 for it, or nothing. The nodes of the cluster are well, so none may be left aside."""
    v = ESX + "busy/busy.vmx"
    lab, answered = upstream.override, []

    def override(path, params):
        if path.endswith("/storage/esx-lab/" + what):
            answered.append(path)
            if silent:
                raise httpx.ReadTimeout("timed out")
            return 500, {"data": None, "message": "no route to host"}
        return lab(path, params)
    upstream.override = override
    if what == "content":
        admin.get(LIST.format("esx-lab"))
    else:
        look(admin, v)
    assert len(answered) >= 1
    assert admin.app.state.client._bad_until == {}


@pytest.mark.parametrize("status, detail", [(500, "esx-lab did not answer"), (596, None)])
def test_the_list_names_the_storage_that_does_not_answer(admin, lab, status, detail):
    lab.content_status = status
    r = admin.get(LIST.format("esx-lab"))
    assert (r.status_code, r.json()["error"]) == (502, "pve_error") and (detail is None or detail in r.json()["detail"])


# ---- between the plan and the import ----

def test_the_file_is_another_one_with_the_same_size(admin, lab, upstream):
    body = body_for(admin, ONE)
    plan(admin, body)
    real = lab.row
    lab.row = lambda v: {**real(v), "ctime": 1_791_000_001}
    assert send(admin, body, 409)["error"] == "import_changed" and writes_sent(upstream) == []


def test_the_order_of_proxmoxs_answer_is_no_change(admin, lab):
    lab.things[TWO][1]["warnings"] += [{"type": "x"}, {"type": "y"}]
    body = body_for(admin, TWO)
    meta = lab.things[TWO][1]
    for k in ("disks", "net", "create-args"):
        meta[k] = dict(reversed(meta[k].items()))
    meta["warnings"].reverse()
    plan(admin, body)


def test_the_vm_id_is_taken_between_the_plan_and_the_import(admin, upstream):
    body = body_for(admin, ONE, vmid=700)
    plan(admin, body)
    upstream.cluster.taken.add(700)
    assert send(admin, body, 409)["error"] == "vmid_taken" and writes_sent(upstream) == []


def test_a_vm_of_somebody_else_is_not_called_a_rest_of_the_import(admin, upstream):
    """The import fails, its ID is free again, and another person's VM has it when the job looks: that VM is theirs."""
    upstream.cluster.fail_types = {"qmcreate"}
    upstream.cluster.polls_until_done = 3

    def hook(request):
        if request.method == "POST" and request.url.path.endswith("/nodes/node2/qemu"):
            upstream.cluster.resources = [*upstream.cluster.resources, {"type": "qemu", "vmid": 100, "node": "node1", "name": "payroll", "status": "running"}]
    upstream.hook = hook
    job = wait_job(admin, send(admin, body_for(admin, ONE))["job"])
    detail = job["chains"][0]["steps"][0]["detail"]
    assert job["status"] == "failed" and "delete it" not in detail, detail


# ---- an answer that is not certain ----

@pytest.mark.parametrize("kind", ["timeout", "596"])
def test_the_person_is_told_that_it_may_be_running(admin, upstream, audit_dir, kind):
    def hook(request):
        if request.method == "POST":
            if kind == "timeout":
                raise httpx.ReadTimeout("timed out", request=request)
            return httpx.Response(596)
    upstream.hook = hook
    got = send(admin, body_for(admin, ONE), 504)
    assert got["error"] == "write_uncertain" and "VM 100 on node2" in got["detail"] and "may be running" in got["detail"]
    assert len(writes_sent(upstream)) == 1 and audit_lines(audit_dir)[-1]["result"]["status"] == 504


# ---- hostile texts ----

def test_nothing_of_a_hostile_file_is_in_the_audit_log_or_the_job(admin, lab, upstream, audit_dir):
    meta = lab.things[LOCAL + "hostile.ova"][1]
    meta["create-args"]["name"] = "<script>evil</script>\u202e"
    out = send(admin, body_for(admin, LOCAL + "hostile.ova", name="clean"))
    text = json.dumps([audit_lines(audit_dir), wait_job(admin, out["job"]), admin.get("/api/v1/jobs").json()])
    assert not re.search(r"evil|hookscript|monitor|snippets|hostpci|\\u202e|x{50}", text)
    assert not NEVER & set(writes_sent(upstream)[0][2])


def test_control_characters_never_leave_the_api(admin):
    text = json.dumps(look(admin, LOCAL + "hostile.ova").json(), ensure_ascii=False)
    assert not re.search("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e]", text)


@pytest.mark.parametrize("meta", [None, [], "x", 5, {}, {"type": "vm"}, {"type": "vm", "create-args": []}, {"type": "lxc", "create-args": {}},
                                  {"type": "vm", "create-args": {}, "disks": [], "net": "x", "warnings": {}}, {"type": "vm", "create-args": {"boot": {}, "name": 7}, "disks": {"": None, "scsi0": 5}}])
def test_an_answer_of_another_form(admin, lab, upstream, meta):
    lab.things[ONE] = (MIB, meta)
    d = look(admin, ONE).json()["data"]
    assert "stop" in [p["level"] for p in d["problems"]]
    assert send(admin, body_for(admin, ONE, disks=[{"key": "scsi0"}]), 409)["error"] == "not_importable" and writes_sent(upstream) == []


# ---- the upload ----

@pytest.mark.parametrize("length", ["5", "2000", "-1", "x"])
def test_an_upload_with_a_wrong_length_is_no_file(admin, length):
    sink = Sink()
    admin.app.state.ops._http = httpx.AsyncClient(transport=sink)
    r = admin.post("/api/v1/nodes/node2/storage/local/upload?content=import&filename=n.ova", content=iter([b"x" * 1000]), headers={**H, "Content-Length": length})
    assert r.status_code >= 400, r.text


# ---- the lists that were there before ----

@pytest.mark.parametrize("content", ["iso", "vztmpl", "backup"])
def test_the_other_lists_have_no_import_file(admin, upstream, content):
    storage = "backup-a" if content == "backup" else "local"
    r = admin.get(f"/api/v1/nodes/node2/storage/{storage}/content?content={content}")
    if r.status_code == 200:
        assert all("import/" not in x["volid"] for x in r.json()["data"])
    asked = [c for c in upstream.calls if "/content" in c.url.path]
    assert all(c.url.params.get("content") == content for c in asked)
    assert r.status_code == 200 and asked
