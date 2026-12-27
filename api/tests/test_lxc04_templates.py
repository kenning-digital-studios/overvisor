# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 4: Proxmox's list of container templates, the download of one, and a container that becomes a template."""
import asyncio
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from tests import apidoc
from tests.conftest import WRITE_HEADERS as H
from tests.lxc04 import CTS, DEBIAN, body, writes
from tests.pvemock import load
from tests.test_lxc02_actions import audit_lines, refused

LIST = "/api/v1/nodes/node2/appliances"
DOWNLOAD = "/api/v1/nodes/node2/storage/local/appliances"
ALPINE = "alpine-3.24-default_20260612_amd64.tar.xz"
CONVERT = f"{CTS}/node1/313/template"  # wiki1: stopped, no snapshots, not in HA


@pytest.fixture
def admin(make):
    return make(role="admin")


# ---- the list ----

def test_the_list_has_seven_fields_and_a_viewer_may_read_it(make, upstream):
    r = make(role="viewer").get(LIST)
    rows = r.json()["data"]
    assert r.status_code == 200 and len(rows) == len(upstream.cluster.appliances) == 9
    assert all(set(x) == {"template", "headline", "os", "version", "section", "architecture", "infopage"} for x in rows)
    assert next(x for x in rows if x["template"] == ALPINE) == {
        "template": ALPINE, "headline": "LXC default image for alpine 3.24", "os": "alpine", "version": "20260612", "section": "system", "architecture": "amd64",
        "infopage": "https://images.acme.example/alpine-3.24-default"}
    assert upstream.writes == []  # with the read token


def test_the_list_is_cached(admin, upstream, clock):
    def reads():
        return sum(c.url.path.endswith("/aplinfo") for c in upstream.calls)
    admin.get(LIST), admin.get(LIST)
    assert reads() == 1
    clock.t += 301
    admin.get(LIST)
    assert reads() == 2


def test_what_the_list_leaves_out(admin, upstream):
    good = upstream.cluster.appliances[0]
    upstream.cluster.appliances = [
        {**good, "infopage": "javascript:alert(1)", "headline": {"a": 1}}, {**good, "template": "https://images.acme.example/x.tar.zst"}, {**good, "template": "../x.tar.zst"},
        {**good, "template": "image.tar"}, {"os": "x"}, "text", None]
    row, = admin.get(LIST).json()["data"]
    assert (row["template"], row["infopage"], row["headline"]) == (good["template"], None, None)


def test_an_unknown_node(admin, upstream):
    refused(admin.get("/api/v1/nodes/node9/appliances"), 400, "bad_request")
    refused(admin.post("/api/v1/nodes/node9/storage/local/appliances", json={"template": ALPINE}, headers=H), 400, "bad_request")
    assert not any("aplinfo" in str(c.url) for c in upstream.calls)


# ---- the download ----

def test_a_download_is_one_call_and_a_task(admin, upstream, audit_dir):
    r = admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H)
    assert r.status_code == 202 and set(r.json()) == {"upid", "node"} and r.json()["upid"].split(":")[5] == "download"
    call = ("POST", "/nodes/node2/aplinfo", {"storage": "local", "template": ALPINE})
    assert writes(upstream) == [call] and apidoc.check_call(*call) == []
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] and lines[0]["target"] == {"node": "node2", "storage": "local"} and lines[0]["params"] == {"template": ALPINE}


@pytest.mark.parametrize("storage,template,status,code", [
    ("san-vm", ALPINE, 400, "bad_request"), ("nope", ALPINE, 404, "not_found"), ("local", "alpine-9.9-default_1_amd64.tar.xz", 404, "not_found"),
    ("local", DEBIAN.split("/")[1], 409, "exists")])
def test_a_download_that_is_refused(admin, upstream, storage, template, status, code):
    refused(admin.post(f"/api/v1/nodes/node2/storage/{storage}/appliances", json={"template": template}, headers=H), status, code)
    assert writes(upstream) == []


def test_the_name_must_be_in_the_list_as_it_is_now(admin, upstream):
    assert ALPINE in admin.get(LIST).text  # cached from here on
    upstream.cluster.appliances = [a for a in upstream.cluster.appliances if a["template"] != ALPINE]
    refused(admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H), 404, "not_found")
    assert ALPINE in admin.get(LIST).text and writes(upstream) == []


@pytest.mark.parametrize("body", [{}, {"template": "https://images.acme.example/x.tar.zst"}, {"template": "../x.tar.zst"}, {"template": "x.tar"}, {"template": ALPINE, "url": "https://x.example/"},
                                  {"template": ALPINE, "storage": "local"}, {"template": 5}])
def test_a_download_body_that_is_refused(admin, upstream, body):
    refused(admin.post(DOWNLOAD, json=body, headers=H), 400, "bad_request")
    assert upstream.calls == []


# ---- a file that is being downloaded, and the storage's list after its download ----

def content(node, storage="local", kind="vztmpl"):
    return f"/api/v1/nodes/{node}/storage/{storage}/content?content={kind}"


def content_reads(upstream, node="node2", storage="local", kind="vztmpl"):
    return sum(c.method == "GET" and c.url.path.endswith(f"/nodes/{node}/storage/{storage}/content") and c.url.params["content"] == kind for c in upstream.calls)


def end(admin, upid):
    """Follow the task, as the page does, until it has ended."""
    states = [admin.get(f"/api/v1/tasks/{upid.split(':')[1]}/{upid}").json()["data"]["status"] for _ in range(2)]
    assert states == ["running", "stopped"]


def test_the_list_is_read_again_after_the_download(admin, upstream):
    """F2 of the UI review. The clock stands still: nothing here is read again because it is old."""
    volid = f"local:vztmpl/{ALPINE}"
    upid = admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).json()["upid"]
    before = content_reads(upstream)
    assert volid not in admin.get(content("node2")).text and content_reads(upstream) == before + 1
    admin.get(f"/api/v1/tasks/node2/{upid}")  # it runs: the list is kept
    assert volid not in admin.get(content("node2")).text and content_reads(upstream) == before + 1
    upstream.cluster.content["local"].append({"volid": volid, "content": "vztmpl", "format": "txz", "size": 3_000_000, "ctime": 1_791_188_205})
    assert volid not in admin.get(content("node2")).text and content_reads(upstream) == before + 1
    assert admin.get(f"/api/v1/tasks/node2/{upid}").json()["data"]["status"] == "stopped"
    assert volid in admin.get(content("node2")).text and content_reads(upstream) == before + 2
    admin.get(f"/api/v1/tasks/node2/{upid}")  # its end counts once
    admin.get(content("node2"))
    assert content_reads(upstream) == before + 2


@pytest.mark.parametrize("started_by", ["overvisor", "download-url", "somebody", "before the restart"])
def test_what_the_end_of_a_download_drops(make, admin, upstream, started_by):
    """The task does not name its storage. Overvisor knows it for what it started; for another download every storage's list goes."""
    nas = {"storage": "nas", "type": "nfs", "shared": 1, "content": "iso,vztmpl"}
    upstream.override = lambda path, params: (200, {"data": [*load("storage_cfg"), nas]}) if path == "/storage" else None
    c = admin
    if started_by == "somebody":
        upid = upstream.cluster.new_task("node2", "download", ALPINE, user="root@pam")
    elif started_by == "download-url":
        upid = c.post("/api/v1/nodes/node2/storage/local/download-url", json={"url": "https://images.acme.example/x.iso", "filename": "x.iso", "content": "iso", "checksum": "a" * 64, "checksum_algorithm": "sha256"}, headers=H).json()["upid"]
    else:
        upid = c.post(DOWNLOAD, json={"template": ALPINE}, headers=H).json()["upid"]
    if started_by == "before the restart":
        c = make(role="admin")
    lists = [("node2", "local", "vztmpl"), ("node2", "local", "iso"), ("node1", "local", "vztmpl"), ("node2", "nas", "iso")]

    def read():
        before = [content_reads(upstream, *x) for x in lists]
        assert [c.get(content(*x)).status_code for x in lists] == [200] * 4
        return [content_reads(upstream, *x) - n for x, n in zip(lists, before)]
    assert read() == [1, 1, 1, 1] and read() == [0, 0, 0, 0]
    end(c, upid)
    assert read() == [1, 1, 1, 0 if started_by in ("overvisor", "download-url") else 1]
    assert read() == [0, 0, 0, 0]


@pytest.mark.parametrize("kind,id_", [("vzdump", "214"), ("qmstart", "214"), ("imgdel", ""), ("imgcopy", ""), ("vzcreate", "330"), ("aptupdate", "")])
def test_the_end_of_another_task_keeps_the_lists(admin, upstream, kind, id_):
    upid = upstream.cluster.new_task("node2", kind, id_)
    admin.get(content("node2"))
    end(admin, upid)
    admin.get(content("node2"))
    assert content_reads(upstream) == 1


KEYS = ("resources", "live", "nodes", "ha_status", "tasks", "vm:config:node4:214", "vm:config:node2:218", "content:node2:local:vztmpl:", "content:node1:nas:iso:", "backups:node2:backup-a:214",
        "view:backups", "view:overview", "storage_cfg", "storage:node2", "appliances:node2")
GENERAL = {"resources", "live", "nodes", "ha_status", "tasks"}
BACKUP = {"backups:node2:backup-a:214", "view:backups", "view:overview"}


@pytest.mark.parametrize("kind,id_,dropped", [
    ("qmstart", "214", GENERAL | {"vm:config:node4:214"}), ("vzcreate", "330", GENERAL), ("vzdump", "", GENERAL | BACKUP), ("vzdump", "214", GENERAL | BACKUP | {"vm:config:node4:214"}),
    ("imgdel", "", GENERAL), ("imgcopy", "", GENERAL), ("aptupdate", "", GENERAL),
    ("download", ALPINE, GENERAL | {"content:node2:local:vztmpl:", "content:node1:nas:iso:"})])
def test_everything_that_the_end_of_a_task_drops(admin, upstream, kind, id_, dropped):
    """The whole cache, for each kind of task: only a download's end is new."""
    entries = admin.app.state.ops01.cache._entries
    upid = upstream.cluster.new_task("node2", kind, id_, user="root@pam")
    entries.clear()
    entries.update(dict.fromkeys(KEYS))
    end(admin, upid)
    assert set(KEYS) - set(entries) == dropped


def test_a_second_download_of_the_same_file_waits_for_the_first(admin, upstream, audit_dir):
    upid = admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).json()["upid"]
    lines, sent = audit_lines(audit_dir), writes(upstream)
    out = refused(admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H), 409, "busy")
    assert out["detail"] == f"{ALPINE} is being downloaded on node2 now: wait for that task to end"
    assert writes(upstream) == sent and audit_lines(audit_dir) == lines  # refused before the attempt line
    asked = [c for c in upstream.calls if c.url.path.endswith("/nodes/node2/tasks")]
    query = {"source": "active", "typefilter": "download", "limit": "500"}  # without `source` Proxmox lists the ended ones only
    assert [dict(c.url.params) for c in asked] == [query] * 2 and apidoc.check_call("GET", "/nodes/node2/tasks", query) == []
    end(admin, upid)  # still in Proxmox's `active` list, with its end time
    assert admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).status_code == 202


def test_whoever_started_it_and_to_whichever_storage(admin, upstream):
    upstream.cluster.new_task("node2", "download", ALPINE, user="root@pam")
    refused(admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H), 409, "busy")
    assert writes(upstream) == []


@pytest.mark.parametrize("node,kind,id_", [("node2", "download", "debian-12-standard_12.12-1_amd64.tar.zst"), ("node1", "download", ALPINE), ("node2", "imgdel", ALPINE),
                                           ("node2", "download", f"x{ALPINE}")])
def test_what_does_not_stand_in_the_way_of_a_download(admin, upstream, node, kind, id_):
    """Another file, another node, another kind of task."""
    upstream.cluster.new_task(node, kind, id_)
    assert admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).status_code == 202


@pytest.mark.parametrize("answer,status,code,more", [
    (None, 503, "cluster_unreachable", {}), (500, 503, "cluster_unreachable", {}), (403, 502, "pve_unauthorized", {"upstream_status": 403}), (400, 502, "pve_error", {"upstream_status": 400})])
def test_no_download_when_the_running_tasks_cannot_be_read(admin, upstream, audit_dir, answer, status, code, more):
    def hook(request):
        if request.url.path.endswith("/nodes/node2/tasks"):
            if answer is None:
                raise httpx.ConnectError("no route", request=request)
            return httpx.Response(answer, json={"data": None})
    upstream.hook = hook
    out = refused(admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H), status, code)
    assert out == {"error": code, **more, "detail": f"The running tasks of node2 could not be read, so Overvisor cannot say whether {ALPINE} is being downloaded already. Nothing was sent"}
    assert writes(upstream) == [] and not list(audit_dir.glob("*.jsonl"))


# ---- from the second look of the review (finding 6 and its guards) ----

def test_finding_6_two_clicks_at_the_same_moment_start_two_downloads(admin, upstream, monkeypatch):
    """Each looks before the other has started its task. The reads take a little, as over a network."""
    client = admin.app.state.clusters[admin.app.state.default_cluster].app.state.client
    real = client.get

    async def slow(*a, **k):
        await asyncio.sleep(0.05)
        return await real(*a, **k)
    monkeypatch.setattr(client, "get", slow)
    with ThreadPoolExecutor(2) as pool:
        answers = list(pool.map(lambda _: admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).status_code, range(2)))
    assert len(writes(upstream)) == 1 and sorted(answers) == [202, 409]


def test_the_note_of_one_create_is_not_in_the_next_answer(admin, upstream):
    """`note` is a field of the class with an empty default: only the one exception may get it."""
    def hook(request):
        if request.method == "POST":
            raise httpx.ReadTimeout("timed out", request=request)
    upstream.hook = hook
    first = admin.post(CTS, json=body(vmid=330, password="c4nary-Pa55"), headers=H)
    assert first.status_code == 504 and "container 330 on node2" in first.text and "c4nary" not in first.text and "$6$" not in first.text
    second = admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H)
    assert second.status_code == 504 and second.json()["detail"].endswith("check the task list before retrying.")


def test_a_shared_storage_is_read_again_through_every_node(admin, upstream):
    """Started on node2, read through node1 and node2."""
    for r in upstream.cluster.resources:
        if r.get("storage") == "files-smb":
            r["content"] = "images,vztmpl"
    real = upstream.cluster.read

    def read(path, params):
        got = real(path, params)
        if path == "/storage" or got is None:
            from tests.pvemock import load
            if path == "/storage":
                return 200, {"data": [{**s, "content": "images,vztmpl"} if s["storage"] == "files-smb" else s for s in load("storage_cfg")]}
        return got
    upstream.cluster.read = read
    upstream.cluster.write = (lambda write: lambda m, p, q: (200, {"data": upstream.cluster.new_task("node2", "download", q["template"])})
                              if p.endswith("/aplinfo") else write(m, p, q))(upstream.cluster.write)
    r = admin.post(DOWNLOAD.replace("/local/", "/files-smb/"), json={"template": ALPINE}, headers=H)
    assert r.status_code == 202, r.text
    places = [("node1", "files-smb"), ("node2", "files-smb"), ("node2", "local")]

    def new_reads():
        before = [content_reads(upstream, *x) for x in places]
        assert [admin.get(content(*x)).status_code for x in places] == [200] * 3
        return [content_reads(upstream, *x) - n for x, n in zip(places, before)]
    assert new_reads() == [1, 1, 1] and new_reads() == [0, 0, 0]
    end(admin, r.json()["upid"])
    assert new_reads() == [1, 1, 0]


def test_the_record_of_a_download_goes_with_its_end(admin, upstream):
    ctx = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.kit.ctx
    upid = admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).json()["upid"]
    assert ctx.download_to == {upid: "local"}
    end(admin, upid)
    assert ctx.download_to == {}


def test_another_letter_case_is_another_name_and_not_in_proxmoxs_list(admin, upstream, audit_dir):
    upstream.cluster.new_task("node2", "download", ALPINE, user="root@pam")
    refused(admin.post(DOWNLOAD, json={"template": ALPINE.replace("alpine", "Alpine", 1)}, headers=H), 404, "not_found")
    assert writes(upstream) == [] and [x["phase"] for x in audit_lines(audit_dir)] == ["attempt", "result"]


def test_a_download_that_could_not_be_started_is_not_refused_for_ever(admin, upstream):
    """However it ends, the file is no longer being started: the next request goes its own way."""
    ctx = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.kit.ctx
    real, seen = upstream.cluster.write, []

    def fails(answer):
        def write(method, path, params):
            seen.append(set(ctx.downloads_starting))
            if isinstance(answer, Exception):
                raise answer
            return answer
        return write
    for answer, status in (((500, {"data": None, "message": "no space\n"}), 502), (httpx.ReadTimeout("timed out"), 504), (RuntimeError("odd"), 500)):
        upstream.cluster.write = fails(answer)
        try:
            assert admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).status_code == status
        except RuntimeError:  # the test client passes on what the API did not expect
            assert status == 500
        assert seen.pop() == {("node2", ALPINE)} and ctx.downloads_starting == set()
    upstream.cluster.write = real
    refused(admin.post(DOWNLOAD.replace("/local/", "/san-vm/"), json={"template": ALPINE}, headers=H), 400, "bad_request")  # refused by Overvisor itself
    upstream.hook = lambda request: httpx.Response(500, json={"data": None}) if request.url.path.endswith("/nodes/node2/tasks") else None
    refused(admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H), 503, "cluster_unreachable")  # the look at the tasks failed
    upstream.hook = None
    assert ctx.downloads_starting == set()
    assert admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).status_code == 202
    assert ctx.downloads_starting == set()


def test_what_a_download_that_is_being_started_stands_in_the_way_of(admin, upstream, audit_dir):
    """The same file on the same node, to any storage: the sentence of a running download, no call and no audit line. Not another file or node."""
    starting = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.kit.ctx.downloads_starting
    starting.add(("node2", ALPINE))
    for storage in ("local", "san-vm"):
        out = refused(admin.post(f"/api/v1/nodes/node2/storage/{storage}/appliances", json={"template": ALPINE}, headers=H), 409, "busy")
        assert out == {"error": "busy", "detail": f"{ALPINE} is being downloaded on node2 now: wait for that task to end"}
    assert starting == {("node2", ALPINE)}  # a refused request does not take out the entry of the first
    assert writes(upstream) == [] and not list(audit_dir.glob("*.jsonl"))
    assert admin.post(DOWNLOAD.replace("/node2/", "/node1/"), json={"template": ALPINE}, headers=H).status_code == 202
    starting.clear()
    others = {("node1", ALPINE), ("node2", "debian-12-standard_12.12-1_amd64.tar.zst")}
    starting.update(others)
    assert admin.post(DOWNLOAD, json={"template": ALPINE}, headers=H).status_code == 202
    assert starting == others


# ---- a container becomes a template ----

def convert(admin, upstream, path=CONVERT, vmid=313, **more):
    return admin.post(path, json={"confirm": upstream.cluster.containers[vmid]["config"]["hostname"], "digest": upstream.cluster.containers[vmid]["config"]["digest"], **more}, headers=H)


def test_a_conversion_is_one_call_without_a_task(admin, upstream, audit_dir):
    r = convert(admin, upstream)
    assert (r.status_code, r.json()) == (200, {"ok": True, "task": "vztemplate"})
    assert writes(upstream) == [("POST", "/nodes/node1/lxc/313/template", {})] and apidoc.check_call(*writes(upstream)[0]) == []
    assert upstream.cluster.containers[313]["row"]["template"] == 1
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] and lines[0]["target"] == {"node": "node1", "vmid": 313}
    refused(convert(admin, upstream), 409, "template")  # one-way, and not twice


@pytest.mark.parametrize("change,code", [
    ({"status": "running"}, "wrong_state"), ({"lock": "backup"}, "state_unknown"), ({"hookscript": "local:snippets/x"}, "not_managed"), ({"unprivileged": None}, "not_managed"),
    ({"features": "keyctl=1"}, "not_managed")])
def test_a_container_that_cannot_become_one(admin, upstream, change, code):
    upstream.cluster.set_container(313, **change)
    refused(convert(admin, upstream), 409, code)
    assert writes(upstream) == []


def test_snapshots_and_ha_are_in_the_way(admin, upstream):
    ct = upstream.cluster.containers[313]
    ct["snapshots"] = [{"name": "before", "snaptime": 1791000000}, {"name": "current"}]
    refused(convert(admin, upstream), 409, "has_snapshots")
    del ct["snapshots"]
    upstream.cluster.ha_resources.append({"sid": "ct:313", "state": "started", "type": "ct"})
    assert "HA" in refused(convert(admin, upstream), 409, "wrong_state")["detail"]
    assert writes(upstream) == []
    upstream.cluster.ha_resources[-1]["state"] = "stopped"
    assert convert(admin, upstream).status_code == 200


def test_the_name_and_the_digest(admin, upstream):
    now = upstream.cluster.containers[313]["config"]["digest"]
    refused(convert(admin, upstream, digest=None), 400, "digest_required")
    assert refused(convert(admin, upstream, digest="0" * 40), 409, "conflict")["digest"] == now
    refused(convert(admin, upstream, confirm="wiki"), 409, "confirm_mismatch")
    refused(convert(admin, upstream, confirm=None), 409, "confirm_mismatch")
    refused(convert(admin, upstream, digest="x"), 400, "bad_request")
    refused(convert(admin, upstream, force=True), 400, "bad_request")
    refused(admin.post(f"{CTS}/node2/313/template", json={"confirm": "wiki1", "digest": now}, headers=H), 409, "moved")
    refused(admin.post(f"{CTS}/node2/218/template", json={"confirm": "shop1", "digest": now}, headers=H), 404, "not_found")
    assert writes(upstream) == []


def test_proxmox_refuses_the_conversion(admin, upstream):
    """Somebody was quicker: the lock came after the check."""
    real = upstream.cluster.write
    for message, status, code in (("CT is locked (backup)\n", 409, "state_unknown"), ("odd words with c4nary\n", 502, "pve_refused")):
        upstream.cluster.write = lambda m, path, params: (500, {"data": None, "message": message}) if path.endswith("/template") else real(m, path, params)
        assert "c4nary" not in str(refused(convert(admin, upstream), status, code))


def test_the_conversion_says_which_task_to_look_for(admin, upstream):
    """Decision 4 of 7b: "since Proxmox returns no UPID, the answer says so"."""
    ct = upstream.cluster.containers[313]["config"]
    r = admin.post(CONVERT, json={"confirm": ct["hostname"], "digest": ct["digest"]}, headers=H)
    assert r.status_code == 200 and "vztemplate" in r.text, r.text


def test_the_order_of_the_refusals_of_a_conversion(admin, upstream):
    """All causes at once, taken away one by one."""
    ct = upstream.cluster.containers[313]
    good = {"confirm": ct["config"]["hostname"], "digest": ct["config"]["digest"]}
    ct["row"]["template"] = 1
    ct["config"]["lock"] = "backup"
    ct["snapshots"] = [{"name": "before", "snaptime": 1791000000}, {"name": "current"}]
    upstream.cluster.ha_resources.append({"sid": "ct:313", "type": "ct"})  # no state: Proxmox means `started`
    upstream.cluster.set_container(313, hookscript="local:snippets/x")
    sent = {"confirm": "wrong", "digest": "0" * 40}

    def answer(**more):
        return admin.post(CONVERT, json={**sent, **more}, headers=H)
    refused(admin.post(CONVERT, json={"confirm": "wrong"}, headers=H), 400, "digest_required")
    refused(answer(), 409, "not_managed")
    upstream.cluster.set_container(313, hookscript=None)
    refused(answer(), 409, "template")
    ct["row"]["template"] = 0
    refused(answer(), 409, "conflict")
    sent["digest"] = ct["config"]["digest"]
    refused(answer(), 409, "state_unknown")
    ct["config"].pop("lock")
    upstream.cluster.set_container(313, status="running")
    refused(answer(), 409, "wrong_state")
    upstream.cluster.set_container(313, status="stopped")
    refused(answer(), 409, "has_snapshots")
    ct["snapshots"] = []
    assert "HA" in refused(answer(), 409, "wrong_state")["detail"]
    upstream.cluster.ha_resources.pop()
    refused(answer(), 409, "confirm_mismatch")
    assert writes(upstream) == [] and answer(confirm=good["confirm"]).status_code == 200
