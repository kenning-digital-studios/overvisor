# SPDX-License-Identifier: AGPL-3.0-or-later
"""Files and ESXi VMs to import, as a kind of storage content: the list, upload, download from a URL and delete, with odd and hostile input. Proxmox is
tests/pvemock.py with two more storages: `drop` (a folder with content `import`) and `esx1` (an ESXi host)."""
import json
from urllib.parse import quote

import httpx
import pytest

from app.content import import_rows
from app.pve import UPID_RE
from app.pve_ops import VOLUME_PATH
from tests import apidoc, pvemock
from tests.conftest import WRITE_HEADERS
from tests.test_cluster_roles import LAB_ADMIN, UNKNOWN, two  # noqa: F401  the fixture
from tests.test_upload import Sink

DROP = "/api/v1/nodes/node2/storage/drop/content"
ESX = "/api/v1/nodes/node2/storage/esx1/content"
FILES = [
    {"volid": "drop:import/web-01.ova", "format": "ova", "size": 734003200, "ctime": 1791100000, "content": "import"},
    {"volid": "drop:import/disk_a+b=c.qcow2", "format": "qcow2", "size": "1048576", "ctime": "1791200000", "content": "import"},
    {"volid": "drop:import/web-02.ovf", "format": "ovf", "size": 9000, "ctime": 1791000000, "content": "import"},
    {"volid": "drop:import/old.vmdk", "format": "vmdk", "size": 5, "ctime": 1790000000, "content": "import"},
    {"volid": "drop:import/plain.raw", "format": "raw", "size": 6, "ctime": 1780000000, "content": "import"},
]
VMS = [
    {"volid": "esx1:ha-datacenter/data store 1/Web Server/Web Server.vmx", "format": "vmx", "name": "Web Server", "size": 0, "content": "import"},
    {"volid": "esx1:ha-datacenter/datastore2/db-01/db-01.vmx", "format": "vmx", "size": 0, "content": "import"},
]


@pytest.fixture
def lab(upstream):
    """The example cluster with the two storages; `lab.content` is what they list."""
    cluster = upstream.cluster
    config = pvemock.load("storage_cfg") + [
        {"storage": "drop", "type": "dir", "path": "/srv/drop", "content": "import,iso"},
        {"storage": "esx1", "type": "esxi", "server": "10.20.0.90", "username": "root", "content": "import"}]
    cluster.content["drop"], cluster.content["esx1"] = [dict(r) for r in FILES], [dict(r) for r in VMS]
    upstream.override = lambda path, _params: (200, {"data": config}) if path == "/storage" else None
    return cluster


# ---- the list ----

def test_the_files_of_a_storage(make, lab, upstream):
    r = make(role="viewer").get(f"{DROP}?content=import")
    assert r.status_code == 200, r.text
    rows = r.json()["data"]
    assert rows[0] == {"volid": "drop:import/disk_a+b=c.qcow2", "name": "disk_a+b=c.qcow2", "format": "qcow2", "size": 1048576, "ctime": 1791200000}
    assert [x["format"] for x in rows] == ["qcow2", "ova", "ovf", "vmdk", "raw"]
    assert upstream.ops_calls() == []  # the read token is enough


def test_the_vms_of_an_esxi_host(make, lab):
    rows = make(role="viewer").get(f"{ESX}?content=import").json()["data"]
    assert rows == [
        {"volid": VMS[0]["volid"], "name": "Web Server", "format": "vmx", "size": 0, "ctime": None},
        {"volid": VMS[1]["volid"], "name": "db-01", "format": "vmx", "size": 0, "ctime": None}]


def test_the_same_under_the_clusters_own_address(make, lab):
    c = make(role="viewer")
    assert c.get(f"/api/v1/clusters/acme-lab{DROP[7:]}?content=import").json()["data"] == c.get(f"{DROP}?content=import").json()["data"]


def test_where_nothing_can_be_imported_and_the_other_kinds(make, lab):
    c = make(role="viewer")
    r = c.get("/api/v1/nodes/node2/storage/san-vm/content?content=import")
    assert r.status_code == 400 and "does not hold import" in r.json()["detail"]
    assert c.get(f"{DROP}?content=images").status_code == 400
    assert c.get(f"{DROP}?content=iso").json()["data"] == []


# ---- rows that are not what they should be ----

@pytest.mark.parametrize("volid", [
    None, 7, "", "drop", "drop:", "drop:import/", "drop:import/.ova", "drop:import/a.exe", "drop:import/a.vmx", "drop:import/a b.ova",
    "drop:import/../a.ova", "drop:import/x/a.ova", "drop:iso/a.ova", "drop:import/a.ova\n", "drop:import/a.ova/disk.vmdk",
    "drop:import/" + "a" * 251 + ".ova", "drop:import/ä.ova", "drop:import/a\u202eavo.ova", "other:import/a.ova", "drop2:import/a.ova",
    "drop:dc/../ds/a.vmx", "drop:dc/./a.vmx", "drop:dc//a.vmx", "drop:/ds/vm/a.vmx", "drop:dc/a.vmx", "drop:dc/ds/a\x00.vmx",
    "drop:dc/ds/a\u2028b.vmx", "drop:dc/ds/a.vmx\n", "drop:dc/ds/.vmx", "drop:dc/ds/" + "a" * 1024 + ".vmx"])
def test_a_volume_id_of_another_form_is_not_listed(volid):
    assert import_rows([{"volid": volid, "size": 1}], "drop") == []


def test_a_name_from_the_host_is_checked_and_cut():
    def name(given):
        return import_rows([{"volid": "e1:dc/ds/vm/file.vmx", "name": given}], "e1")[0]["name"]
    assert name("Büro 1") == "Büro 1" and name("<img src=x>") == "<img src=x>"  # text, shown as text
    assert name("x" * 5000) == "x" * 128
    for bad in ("a\nb", "a\x1b[31m", "a\u202eb", "\u200b", "", "   ", None, 7, ["a"], {"a": 1}):
        assert name(bad) == "file", bad


@pytest.mark.parametrize("value", [None, True, -1, 1.5, "1e9", "x", "", [], {}, "9" * 5000, 2**53, "٣"])
def test_numbers_that_are_none(value):
    row = import_rows([{"volid": "drop:import/a.raw", "size": value, "ctime": value}], "drop")[0]
    assert (row["size"], row["ctime"]) == (0, None)


@pytest.mark.parametrize("rows", [None, {}, "x", 7, [None, 1, "x", []]])
def test_an_answer_that_is_no_list(rows):
    assert import_rows(rows, "drop") == []


def test_only_the_five_known_keys_are_passed_on():
    row = import_rows([{**FILES[0], "notes": "x", "path": "/srv/drop/import/web-01.ova", "vmid": 0}], "drop")[0]
    assert set(row) == {"volid", "name", "format", "size", "ctime"}


# ---- changes: upload, download from a URL, delete ----

H = WRITE_HEADERS
UP = "/api/v1/nodes/node2/storage/drop/upload"
URL_ROUTE = "/api/v1/nodes/node2/storage/drop/download-url"
SUM = {"checksum": "A" * 64, "checksum_algorithm": "sha256"}
FETCH = {"url": "https://images.example.org/web-09.ova", "filename": "web-09.ova", "content": "import", **SUM}
GOOD_NAMES = ["a.ova", "Web_1+2=3-x.y.qcow2", "a.raw", "a.vmdk", "9.ova", "a" * 246 + ".ova", "a" * 244 + ".qcow2"]
BAD_NAMES = ["a.ovf", "a.vmx", "a.iso", "a.ova.gz", "a", ".ova", "a.OVA", "a b.ova", "../a.ova", "x/a.ova", "x\\a.ova", "a..b.ova", "-a.ova", "a.ova\n",
             "a\n.ova", "a\x00.ova", 'a".ova', "a%2Fb.ova", "a%.ova", "ä.ova", "a,b.ova", "a:b.ova", "a;b.ova", "a" * 247 + ".ova", "a" * 5000 + ".ova"]


@pytest.fixture
def admin(make, lab):
    return make(role="admin")


def sent(upstream):
    return [c for c in upstream.ops_calls() if c[0] != "GET"]


def delete(c, volume, confirm=None, storage="drop"):
    return c.request("DELETE", f"/api/v1/nodes/node2/storage/{storage}/content", json={"volume": volume, **({"confirm": confirm} if confirm else {})}, headers=H)


@pytest.mark.parametrize("name", GOOD_NAMES, ids=lambda n: n[-12:])
def test_an_upload_is_streamed_as_import(admin, name):
    sink = Sink()
    admin.app.state.ops._http = httpx.AsyncClient(transport=sink)
    r = admin.post(UP, params={"content": "import", "filename": name}, content=b"x" * 1000, headers=H)  # no checksum: optional here
    assert r.status_code == 202, r.text
    req = sink.requests[0]
    assert req["url"].endswith("/nodes/node2/storage/drop/upload")
    assert b'name="content"\r\n\r\nimport\r\n' in req["head"] and f'name="filename"; filename="{name}"\r\n'.encode() in req["head"]
    assert b"checksum" not in req["head"]


@pytest.mark.parametrize("name", ["a.ova", "Web_1-x.y.qcow2", "a.raw", "a.vmdk", "a" * 60 + ".ova"], ids=lambda n: n[-12:])
def test_a_download_sends_exactly_this(admin, upstream, name):
    r = admin.post(URL_ROUTE, json={**FETCH, "filename": name}, headers=H)
    assert r.status_code == 202, r.text
    method, path, params = sent(upstream)[0]
    assert (method, path) == ("POST", "/nodes/node2/storage/drop/download-url") and len(sent(upstream)) == 1
    assert params == {"url": FETCH["url"], "filename": name, "content": "import", "checksum": "a" * 64, "checksum-algorithm": "sha256"}
    assert apidoc.check_call(method, path, params) == []


@pytest.mark.parametrize("name", ["a+b.ova", "a=b.ova", "a" * 61 + ".ova"])
def test_a_download_that_could_not_be_followed_is_not_started(admin, upstream, name):
    """Proxmox puts the file name into the task's ID; one that Overvisor does not read would be a running download without a task."""
    r = admin.post(URL_ROUTE, json={**FETCH, "filename": name}, headers=H)
    assert r.status_code == 400 and "choose another name" in r.text
    assert UPID_RE.fullmatch(f"UPID:node2:00001234:00005678:6763F1A0:download:{name}:overvisor-ops@pve!console:") is None
    assert sent(upstream) == []


@pytest.mark.parametrize("name", BAD_NAMES, ids=lambda n: repr(n)[-16:])
def test_a_file_name_that_is_refused(admin, upstream, name):
    r = admin.post(UP, params={"content": "import", "filename": name}, content=b"x", headers=H)
    assert r.status_code == 400 and r.json()["error"] == "bad_request", r.text
    assert admin.post(URL_ROUTE, json={**FETCH, "filename": name}, headers=H).status_code == 400
    assert sent(upstream) == []


def test_a_name_of_another_kind_stays_with_that_kind(admin, upstream):
    for content, name in (("iso", "a.ova"), ("import", "a.iso"), ("vztmpl", "a.ova"), ("iso", "a=b.iso"), ("vztmpl", "a=b.tgz"), ("images", "a.raw")):
        assert admin.post(UP, params={"content": content, "filename": name}, content=b"x", headers=H).status_code == 400, name
        assert admin.post(URL_ROUTE, json={**FETCH, "content": content, "filename": name}, headers=H).status_code == 400, name
    assert sent(upstream) == []


def test_a_download_needs_its_checksum_and_a_public_address(admin, upstream):
    for change in ({"checksum": None, "checksum_algorithm": None}, {"checksum": "a" * 63}, {"checksum_algorithm": "md5"}, {"url": "http://images.example.org/a.ova"},
                   {"url": "https://10.20.0.22/a.ova"}, {"url": "https://127.1/a.ova"}, {"url": "https://nas.lan/a.ova"}, {"path": "/etc"}, {"verify_certificates": False}):
        body = {k: v for k, v in {**FETCH, **change}.items() if v is not None}
        assert admin.post(URL_ROUTE, json=body, headers=H).status_code == 400, change
    assert sent(upstream) == []


def test_the_limit_stays_16_gib(admin, upstream):
    r = admin.post(f"{UP}?content=import&filename=a.ova", headers={**H, "Content-Length": str(16 * 2**30 + 1)}, content=b"")
    assert r.status_code == 413 and r.json()["detail"] == "16 GiB at most"
    assert sent(upstream) == []


def test_a_file_that_is_there_is_not_replaced(admin, upstream):
    assert admin.post(f"{UP}?content=import&filename=web-01.ova", content=b"x", headers=H).json()["error"] == "exists"
    assert admin.post(URL_ROUTE, json={**FETCH, "filename": "web-01.ova"}, headers=H).json()["error"] == "exists"
    assert sent(upstream) == []


@pytest.mark.parametrize("name", ["web-01.ova", "disk_a+b=c.qcow2", "old.vmdk", "plain.raw", "_-+=.raw"])
def test_a_file_is_deleted_by_its_typed_name_and_leaves_the_list(admin, lab, upstream, name):
    lab.content["drop"].append({"volid": "drop:import/_-+=.raw", "size": 1, "content": "import"})
    volume = f"drop:import/{name}"
    assert volume in [r["volid"] for r in admin.get(f"{DROP}?content=import").json()["data"]]
    for typed in (None, name[:-1], name.upper(), volume):
        assert delete(admin, volume, typed).json()["error"] == "confirm_mismatch", typed
    assert sent(upstream) == []
    assert delete(admin, volume, name).status_code == 202
    assert len(sent(upstream)) == 1
    raw = next(w for w in upstream.writes if w.method == "DELETE").url.raw_path.decode()
    assert raw == "/api2/json/nodes/node2/storage/drop/content/" + quote(volume, safe="")
    # the clock of the tests stands still: only the dropped cache makes the next list new
    assert volume not in [r["volid"] for r in admin.get(f"{DROP}?content=import").json()["data"]]


def test_the_list_is_read_again_after_an_upload_and_a_download(admin, lab):
    def seen(name):
        return any(r["name"] == name for r in admin.get(f"{DROP}?content=import").json()["data"])
    for name, write in (("up.ova", lambda: admin.post(f"{UP}?content=import&filename=up.ova", content=b"x", headers=H)),
                        ("web-09.ova", lambda: admin.post(URL_ROUTE, json=FETCH, headers=H))):
        if name == "up.ova":
            real, admin.app.state.ops._http = admin.app.state.ops._http, httpx.AsyncClient(transport=Sink())
        assert not seen(name)
        assert write().status_code == 202
        if name == "up.ova":
            admin.app.state.ops._http = real
        lab.content["drop"].append({"volid": f"drop:import/{name}", "size": 1, "content": "import"})
        assert seen(name)


@pytest.mark.parametrize("volume", [
    "drop:import/web-02.ovf", "drop:import/none.exe", "drop:import/../iso/x.ova", "drop:import/a..b.ova", "drop:import/x/a.ova", "drop:import/a b.ova",
    "drop:import/a.ova\n", "drop:import/a%2Fb.ova", "drop:import/web-01.ova/disk.vmdk", "drop:import/", "drop:import/.ova", "other:import/web-01.ova",
    "drop:images/100/vm-100-disk-0.raw", "drop:100/vm-100-disk-0.qcow2", "/srv/drop/import/web-01.ova", "drop:backup/a.raw",
    "drop:import/" + "a" * 251 + ".ova", "drop:import/" + "a" * 5000 + ".ova"])
def test_a_volume_that_can_not_be_deleted(admin, upstream, volume):
    r = delete(admin, volume, volume.rsplit("/", 1)[-1][:255] or "x")
    assert r.status_code == 400, r.text
    assert sent(upstream) == []


def test_a_file_that_is_not_in_the_list_is_not_deleted(admin, upstream):
    assert delete(admin, "drop:import/none.ova", "none.ova").status_code == 404
    assert sent(upstream) == []


def test_nothing_is_changed_on_an_esxi_host(admin, lab, upstream):
    for v in [r["volid"] for r in VMS] + ["esx1:ha-datacenter/datastore2/db-01/db-01.vmdk", "esx1:import/ds/a.vmdk"]:
        for typed in (v, v.rsplit("/", 1)[-1], "db-01"):
            assert delete(admin, v, typed, "esx1").status_code == 400, v
    # a volume that has the form of a file, although the host lists it
    lab.content["esx1"].append({"volid": "esx1:import/a.ova", "size": 1, "content": "import"})
    answers = [delete(admin, "esx1:import/a.ova", "a.ova", "esx1"),
               admin.post("/api/v1/nodes/node2/storage/esx1/upload?content=import&filename=b.ova", content=b"x", headers=H),
               admin.post("/api/v1/nodes/node2/storage/esx1/download-url", json=FETCH, headers=H)]
    assert all(r.status_code == 400 and "is an ESXi host" in r.json()["detail"] for r in answers)
    assert sent(upstream) == []


def test_storages_that_do_not_take_import_files(admin, upstream):
    for storage in ("san-vm", "nope", "drop%0A", "..", "a"):
        base = f"/api/v1/nodes/node2/storage/{storage}"
        assert admin.post(f"{base}/upload?content=import&filename=b.ova", content=b"x", headers=H).status_code in (400, 404), storage
        assert admin.post(f"{base}/download-url", json=FETCH, headers=H).status_code in (400, 404), storage
    assert sent(upstream) == []


# ---- who ----

WRITES = [("POST", "upload?content=import&filename=b.ova", None), ("POST", "download-url", FETCH), ("DELETE", "content", {"volume": "drop:import/web-01.ova", "confirm": "web-01.ova"})]


@pytest.mark.parametrize("method,path,body", WRITES, ids=["upload", "url", "delete"])
def test_a_viewer_reads_the_list_and_changes_nothing(make, lab, upstream, audit_dir, method, path, body):
    viewer, admin = make(role="viewer"), make(role="admin")
    assert viewer.get(f"{DROP}?content=import").status_code == 200
    for base in ("/api/v1", "/api/v1/clusters/acme-lab"):
        r = viewer.request(method, f"{base}/nodes/node2/storage/drop/{path}", json=body, headers=H)
        assert (r.status_code, r.json()["error"]) == (403, "forbidden")
        r = admin.request(method, f"{base}/nodes/node2/storage/drop/{path}", json=body, headers={"Origin": H["Origin"]})
        assert (r.status_code, r.json()["error"]) == (403, "csrf")
    assert sent(upstream) == [] and list(audit_dir.iterdir()) == []


@pytest.mark.parametrize("method,path,body", [("GET", "content?content=import", None), *WRITES], ids=["list", "upload", "url", "delete"])
def test_a_cluster_the_person_has_no_role_on(two, method, path, body):  # noqa: F811
    """Admin on lab2 only: acme-lab answers as a cluster that does not exist, and is asked nothing."""
    tc = two.open(LAB_ADMIN)
    ways = [tc.request(method, f"/api/v1/clusters/{cid}/nodes/node2/storage/local/{path}", json=body) for cid in ("acme-lab", "no-such")]
    assert [(r.status_code, r.json()) for r in ways] == [(404, UNKNOWN)] * 2
    assert two.upstream.calls == [] and two.lab.calls == []


def test_every_change_is_audited(admin, audit_dir):
    assert delete(admin, "drop:import/web-01.ova", "web-01.ova").status_code == 202
    assert admin.post(URL_ROUTE, json=FETCH, headers=H).status_code == 202
    lines = [json.loads(x) for p in audit_dir.iterdir() for x in p.read_text().splitlines()]
    assert [x["phase"] for x in lines] == ["attempt", "result"] * 2
    assert lines[0]["target"]["volume"] == "drop:import/web-01.ova" and lines[2]["params"]["filename"] == "web-09.ova"


# ---- the last check before a request is sent ----

@pytest.mark.parametrize("volume,ok", [
    ("import%2Fa.ova", True), ("import%2Fa%2Bb%3Dc.qcow2", True), ("import%2Fa.ovf", False), ("import%2Fa%2Fb.ova", False), ("import%2Fa%20b.ova", False),
    ("import%2F..%2Fa.ova", False), ("import%2Fa%0A.ova", False), ("ha-datacenter%2Fds%2Fa.vmx", False), ("images%2Fa.raw", False), ("iso%2Fa%3D.iso", False)])
def test_the_paths_the_write_client_accepts(volume, ok):
    path = f"/nodes/node2/storage/drop/content/drop%3A{volume}"
    assert (VOLUME_PATH.fullmatch(path) is not None and ".." not in path) is ok
