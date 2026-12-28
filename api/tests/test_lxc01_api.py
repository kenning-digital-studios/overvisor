# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 1: the container's page data through the API, on synthetic containers in the mocked cluster."""
import csv
import hashlib
import io
import json
import time

import httpx
import pytest

from app import lxcview
from tests import apidoc, pvemock
from tests.conftest import ENDPOINTS, SECRET, TOKEN_ID, WRITE_HEADERS

CANARY = "c4nary-7f3a-value"
CONFIG = {"arch": "amd64", "cores": 2, "description": "Static files.\n", "digest": "d" * 40, "features": "nesting=1", "hostname": "assets1",
          "memory": 1024, "meta": "ctime=1791000000,rtime=1791000000,uid=abcdefghijkmnopqrstu", "nameserver": "10.20.0.60", "onboot": 1, "ostype": "debian",
          "net0": "name=eth0,bridge=vmbr0,gw=10.20.0.1,hwaddr=BC:24:11:00:03:00,ip=10.20.0.90/24,type=veth",
          "rootfs": "san-vm:vm-300-disk-0,size=8G", "searchdomain": "acme.example", "swap": 512, "tags": "lab", "tty": 2, "unprivileged": 1}
SECRETS = {**CONFIG, "env": f"API_KEY={CANARY}\0MODE=x{CANARY}", "lxc": [["lxc.environment", f"TOKEN={CANARY}"], ["lxc.cap.drop", CANARY]]}
INTERFACES = [
    {"name": "lo", "hwaddr": "00:00:00:00:00:00", "hardware-address": "00:00:00:00:00:00", "inet": "127.0.0.1/8", "inet6": "::1/128",
     "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "inet", "prefix": "8"},
                      {"ip-address": "::1", "ip-address-type": "inet6", "prefix": "128"}]},
    {"name": "eth0", "hwaddr": "bc:24:11:00:03:00", "hardware-address": "bc:24:11:00:03:00", "inet": "10.20.0.90/24", "inet6": "fe80::be24:11ff:fe00:300/64",
     "ip-addresses": [{"ip-address": "10.20.0.90", "ip-address-type": "inet", "prefix": "24"},
                      {"ip-address": "fe80::be24:11ff:fe00:300", "ip-address-type": "inet6", "prefix": "64"}]}]
URL = "/api/v1/vms/node2/300"


def data(r):
    assert r.status_code == 200, r.text
    return r.json()["data"]


def lxc_calls(upstream):
    calls = [(r.url.path.removeprefix("/api2/json/nodes/node2/lxc/300/"), dict(r.url.params)) for r in upstream.calls if "/lxc/300/" in r.url.path]
    return sorted(calls, key=str)


def test_the_page_reads_the_running_config_and_the_pending_one(make, upstream):
    upstream.cluster.add_container(300, CONFIG, pending={"set": {"features": "nesting=0,fuse=1", "memory": 2048}, "delete": ["searchdomain"]})
    d = data(make().get(URL))
    assert set(d) == {"config", "status", "snapshots", "ct"}
    assert d["config"] == CONFIG  # what runs now, as Proxmox answers it: nothing pending in it
    assert d["status"]["status"] == "running" and d["snapshots"][0]["name"] == "current"
    assert set(d["ct"]) == {"managed", "blocks", "unprivileged", "nesting", "features", "volumes", "unused", "nets", "env_names", "lxc_keys"}
    assert d["ct"]["nesting"] is True and d["ct"]["features"] == [] and d["ct"]["managed"] is False
    assert [(b["code"], b["key"], b["pending"]) for b in d["ct"]["blocks"]] == [("feature", "features", True)]
    assert lxc_calls(upstream) == [("config", {"current": "1"}), ("config", {}), ("snapshot", {}), ("status/current", {})]
    assert all(c.method == "GET" and c.headers["authorization"] == f"PVEAPIToken={TOKEN_ID}={SECRET}" for c in upstream.calls)


def test_a_managed_container_has_no_blocks(make, upstream):
    upstream.cluster.add_container(300, CONFIG)
    ct = data(make().get(URL))["ct"]
    assert ct["managed"] is True and ct["blocks"] == [] and ct["unprivileged"] is True


def test_values_of_env_and_raw_lxc_entries_leave_neither_the_api_nor_reach_the_cache(make, upstream, access_lines):
    upstream.cluster.add_container(300, SECRETS, pending={"set": {"env": f"API_KEY=new{CANARY}"}}, interfaces=INTERFACES)
    c = make(role="admin")
    d = data(c.get(URL))
    assert d["ct"]["env_names"] == ["API_KEY", "MODE"] and d["ct"]["lxc_keys"] == ["lxc.environment", "lxc.cap.drop"]
    assert "env" not in d["config"] and "lxc" not in d["config"]
    rows = {r["key"]: r for r in data(c.get(f"{URL}/pending"))}
    assert rows["env"] == {"key": "env", "set": True, "pending_set": True}
    answers = [c.get(p).text for p in (URL, f"{URL}/pending", f"{URL}/ips", f"{URL}/rrd", f"{URL}/backups", "/api/v1/ips", "/api/v1/live",
                                       "/api/v1/cluster/resources", "/api/v1/cluster/overview")]
    # the mocked Proxmox did send it
    assert CANARY in json.dumps(upstream.cluster.read("/nodes/node2/lxc/300/config", {}))
    assert not [a for a in answers if CANARY in a]
    cache = c.app.state.clusters[c.app.state.default_cluster].app.state.cache
    assert "vm:node2:300" in cache._entries and "vm:pending:ct:node2:300" in cache._entries
    assert CANARY not in repr(cache._entries) and CANARY not in "".join(access_lines)


def test_a_credential_like_key_is_redacted_as_for_vms(make, upstream):
    upstream.cluster.add_container(300, {**CONFIG, "password": CANARY})
    c = make()
    assert "password" not in data(c.get(URL))["config"]
    assert CANARY not in c.get(f"{URL}/pending").text


def test_pending_rows(make, upstream):
    upstream.cluster.add_container(300, CONFIG, pending={"set": {"searchdomain": "lab.acme.example", "timezone": "host"}, "delete": ["nameserver"]})
    rows = {r["key"]: r for r in data(make().get(f"{URL}/pending"))}
    assert rows["searchdomain"] == {"key": "searchdomain", "value": "acme.example", "pending": "lab.acme.example"}
    assert rows["timezone"] == {"key": "timezone", "pending": "host"}
    assert rows["nameserver"] == {"key": "nameserver", "value": "10.20.0.60", "delete": 1}
    assert rows["memory"] == {"key": "memory", "value": 1024}


def test_the_pending_list_comes_with_its_digest(make, upstream):
    """The digest of the config that the list was made from stands beside the rows; it is still no row. The answer from the cache has it too."""
    upstream.cluster.add_container(300, CONFIG, pending={"set": {"timezone": "host"}, "delete": []})
    c = make()
    first, second = (c.get(f"{URL}/pending").json() for _ in range(2))
    assert set(first) == {"data", "digest", "fetched_at", "stale"} and first == second
    assert first["digest"] == CONFIG["digest"] == data(c.get(URL))["config"]["digest"]
    assert isinstance(first["data"], list) and "digest" not in {r["key"] for r in first["data"]}
    assert len([x for x in upstream.calls if x.url.path.endswith("/pending")]) == 1


@pytest.mark.parametrize("digest", [None, "d" * 39, "not a digest"])
def test_a_pending_list_without_a_digest_says_null(make, upstream, digest):
    upstream.cluster.add_container(300, {k: v for k, v in {**CONFIG, "digest": digest}.items() if v is not None})
    r = make().get(f"{URL}/pending")
    assert r.status_code == 200 and r.json()["digest"] is None and data(r)


@pytest.mark.parametrize("first,then", [("lxc", "qemu"), ("qemu", "lxc")])
def test_the_pending_list_of_an_id_that_changes_its_kind(make, upstream, clock, first, then):
    """Deleted and made again as the other kind, outside Overvisor, while the pending list is still kept: each kind has a cache key of its own."""
    c, url, kind = make(role="admin"), "/api/v1/vms/node1/312/pending", first

    def proxmox(path, params):
        if path.endswith("/cluster/resources"):
            return 200, {"data": [{"id": f"{kind}/312", "type": kind, "vmid": 312, "node": "node1", "status": "running", "name": "x", "template": 0}]}
        return (200, {"data": [{"key": "cores", "value": 2}]}) if path.endswith("/qemu/312/pending") else None
    upstream.override = proxmox
    assert c.get(url).status_code == 200
    kind = then
    clock.t += 6  # the list of guests is read again, the pending list is not
    body = c.get(url).json()
    assert isinstance(body["data"], list) and ("digest" in body) == (then == "lxc")


def test_ips_in_the_shape_of_a_vm(make, upstream):
    upstream.cluster.add_container(300, CONFIG, interfaces=INTERFACES)
    c = make()
    want = [{"name": "eth0", "mac": "bc:24:11:00:03:00", "ipv4": [{"address": "10.20.0.90", "prefix": 24}],
             "ipv6": [{"address": "fe80::be24:11ff:fe00:300", "prefix": 64}]}]
    assert data(c.get(f"{URL}/ips")) == {"interfaces": want, "reason": None}
    rows = {r["vmid"]: r for r in data(c.get("/api/v1/ips"))}
    assert rows[300]["interfaces"] == want and set(rows[300]) == set(rows[210])
    assert lxc_calls(upstream) == [("interfaces", {})]  # the list reuses the cached answer


@pytest.mark.parametrize("more,reason", [({"status": "stopped"}, "container not running"), ({"status": "stopped", "template": 1}, "template")])
def test_a_stopped_container_and_a_template_are_not_asked(make, upstream, more, reason):
    upstream.cluster.add_container(300, CONFIG, **more)
    c = make()
    assert data(c.get(f"{URL}/ips")) == {"interfaces": [], "reason": reason}
    assert 300 not in {r["vmid"] for r in data(c.get("/api/v1/ips"))}
    assert lxc_calls(upstream) == []


@pytest.mark.parametrize("answer,reason", [
    ((200, {"data": None}), "container not running"),  # stopped since the resource list was read
    ((500, {"data": None, "message": "CT 300 not running\n"}), "container not running"),
    ((500, {"data": None, "message": "got timeout\n"}), "timeout"),
    ((403, {"data": None}), "not permitted")])
def test_a_container_that_cannot_answer_is_a_reason_and_never_skips_an_endpoint(make, upstream, answer, reason):
    upstream.cluster.add_container(300, CONFIG)
    upstream.override = lambda path, params: answer if path.endswith("/interfaces") else None
    c = make()
    assert data(c.get(f"{URL}/ips")) == {"interfaces": [], "reason": reason}
    assert len(lxc_calls(upstream)) == 1 and c.app.state.client.bad_endpoints() == {}


def interface_calls(upstream):
    return [str(r.url).split("/api2/")[0] for r in upstream.calls if r.url.path.endswith("/interfaces")]


@pytest.mark.parametrize("answer", [
    httpx.Response(500, json={"data": None, "message": "something else about a guest agent\n"}), httpx.Response(503, text="service unavailable"),
    httpx.Response(200, text="<html>not Proxmox</html>"), httpx.Response(400, json={"data": None, "message": "no such thing\n"}),
    httpx.Response(504, text="<html>504 Gateway Timeout</html>"), httpx.Response(500, json={"data": None, "message": "timeout\n"}),
    httpx.Response(500, json={"data": None, "message": "CT 3000 not running\n"}), httpx.Response(500, json={"data": None, "message": "pveproxy not running\n"})],
    ids=["500", "503", "not JSON", "400", "504", "another timeout", "another container", "something else not running"])
def test_when_every_endpoint_is_sick_it_is_a_read_error_and_none_is_marked(make, upstream, answer):
    upstream.cluster.add_container(300, CONFIG)
    upstream.hook = lambda req: answer if req.url.path.endswith("/interfaces") else None
    c = make()
    assert data(c.get(f"{URL}/ips")) == {"interfaces": [], "reason": "read error"}
    assert interface_calls(upstream) == list(ENDPOINTS) and c.app.state.client.bad_endpoints() == {}


@pytest.mark.parametrize("sick", [httpx.Response(500, json={"data": None, "message": "internal error\n"}), httpx.Response(595, text="no route"),
                                  httpx.Response(200, text="<html>not Proxmox</html>")], ids=["500", "595", "not JSON"])
def test_a_sick_endpoint_moves_on_and_is_not_marked(make, upstream, sick):
    upstream.cluster.add_container(300, CONFIG, interfaces=INTERFACES)
    upstream.hook = lambda req: sick if req.url.path.endswith("/interfaces") and str(req.url).startswith(ENDPOINTS[0]) else None
    c = make()
    got = data(c.get(f"{URL}/ips"))
    assert got["reason"] is None and [i["name"] for i in got["interfaces"]] == ["eth0"]
    assert interface_calls(upstream) == list(ENDPOINTS[:2]) and c.app.state.client.bad_endpoints() == {}


def test_a_sick_endpoint_is_not_an_answer_about_the_container(make, upstream):
    """The reviewer's case for finding 3."""
    upstream.cluster.add_container(300, CONFIG, interfaces=INTERFACES)
    sick = []

    def hook(req):  # one node's API daemon is overloaded; the other endpoints answer
        if req.url.path.endswith("/interfaces") and str(req.url).startswith(ENDPOINTS[0]):
            sick.append(req)
            return httpx.Response(503, text="service unavailable")
    upstream.hook = hook
    got = data(make().get("/api/v1/vms/node2/300/ips"))
    assert sick and got["reason"] is None and got["interfaces"]


def test_a_gateway_timeout_is_a_sick_endpoint(make, upstream):
    """The second reviewer's case for finding 3."""
    upstream.cluster.add_container(300, CONFIG, interfaces=INTERFACES)
    upstream.hook = lambda req: (httpx.Response(504, text="<html>504 Gateway Timeout</html>")
                                 if req.url.path.endswith("/interfaces") and str(req.url).startswith(ENDPOINTS[0]) else None)
    got = data(make().get("/api/v1/vms/node2/300/ips"))
    assert got["reason"] is None and got["interfaces"]


@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ConnectTimeout, httpx.RemoteProtocolError], ids=lambda e: e.__name__)
def test_a_connection_that_fails_moves_on_and_marks_the_endpoint(make, upstream, error):
    upstream.cluster.add_container(300, CONFIG, interfaces=INTERFACES)

    def hook(req):
        if req.url.path.endswith("/interfaces") and str(req.url).startswith(ENDPOINTS[0]):
            raise error("broken", request=req)
    upstream.hook = hook
    c = make()
    got = data(c.get(f"{URL}/ips"))
    assert got["reason"] is None and got["interfaces"][0]["ipv4"] == [{"address": "10.20.0.90", "prefix": 24}]
    assert interface_calls(upstream) == list(ENDPOINTS[:2]) and set(c.app.state.client.bad_endpoints()) == {ENDPOINTS[0]}


def test_when_no_endpoint_can_be_reached_it_says_so(make, upstream):
    upstream.cluster.add_container(300, CONFIG, interfaces=INTERFACES)

    def hook(req):
        if req.url.path.endswith("/interfaces"):
            raise httpx.ConnectError("refused", request=req)
    upstream.hook = hook
    c = make()
    assert data(c.get(f"{URL}/ips")) == {"interfaces": [], "reason": "unreachable"}
    assert interface_calls(upstream) == list(ENDPOINTS)
    upstream.hook = None
    assert data(c.get(f"{URL}/ips"))["reason"] is None  # not cached: the next read asks again


def test_a_slow_container_is_a_timeout(make, upstream):
    upstream.cluster.add_container(300, CONFIG)

    def hook(req):
        if req.url.path.endswith("/interfaces"):
            raise httpx.ReadTimeout("timed out", request=req)
    upstream.hook = hook
    assert data(make().get(f"{URL}/ips"))["reason"] == "timeout"


def test_the_interfaces_path_is_the_only_new_one():
    from app.pve import CT_INTERFACES_PATH
    assert CT_INTERFACES_PATH.fullmatch("/nodes/node2/lxc/300/interfaces")
    for path in ("/nodes/node2/lxc/300/exec", "/nodes/node2/qemu/300/interfaces", "/nodes/node2/lxc/300/interfaces/x", "/nodes/node2/lxc/300/interfaces\n",
                 "/nodes/node2/lxc/030/interfaces", "/nodes/../lxc/300/interfaces"):
        assert not CT_INTERFACES_PATH.fullmatch(path)


def test_a_cluster_blip_serves_the_last_page_and_an_unreadable_config_is_an_error(make, upstream, clock):
    upstream.cluster.add_container(300, SECRETS)
    c = make()
    first = data(c.get(URL))
    clock.t += 11
    for e in ENDPOINTS:
        upstream.broken[e] = "connect"
    r = c.get(URL).json()
    assert r["stale"] is True and r["data"] == first
    upstream.broken.clear()
    clock.t += 600
    upstream.override = lambda path, params: (400, {"data": None}) if path.endswith("/lxc/300/config") else None
    assert c.get(URL).status_code == 502


def test_every_container_call_is_in_the_api_reference(make, upstream):
    upstream.cluster.add_container(300, CONFIG, interfaces=INTERFACES)
    c = make()
    for tail in ("", "/pending", "/ips", "/rrd?timeframe=hour", "/rrd?timeframe=day", "/rrd?timeframe=week"):
        assert c.get(URL + tail).status_code == 200
    c.get("/api/v1/live")
    calls = {(r.url.path.removeprefix("/api2/json"), tuple(r.url.params.items())) for r in upstream.calls if "/lxc/300/" in r.url.path}
    assert {p.rsplit("/300/", 1)[1] for p, _ in calls} == {"config", "pending", "status/current", "snapshot", "rrddata", "interfaces"}
    assert [x for p, params in calls for x in apidoc.check_call("GET", p, dict(params))] == []


def test_vm_answers_are_what_they_were(make, monkeypatch):
    """Every VM's page, pending and ips answer, byte for byte as before containers were added (computed there with this same code). The example VMs had no NIC there:
    FW-01 gave them one, which this test leaves out."""
    monkeypatch.setitem(pvemock.FIREWALL, "nets", {})
    c = make()
    vms = [r for r in pvemock.RESOURCES if r["type"] == "qemu"]
    got = {f"{r['vmid']}{tail}": hashlib.sha256(c.get(f"/api/v1/vms/{r['node']}/{r['vmid']}{tail}").content).hexdigest()[:16]
           for r in vms for tail in ("", "/pending", "/ips")}
    assert len(got) == 75
    assert hashlib.sha256(json.dumps(got, sort_keys=True).encode()).hexdigest() == "cd9f82e0b0d900e2efd326648e088b7a953eb2c2c2417615ac2c93250373f81a"
    ids = {r["vmid"] for r in vms}
    rows = [r for r in data(c.get("/api/v1/ips")) if r["vmid"] in ids]
    assert len(rows) == 23
    assert hashlib.sha256(json.dumps(rows).encode()).hexdigest() == "4f4f862a014d8fed5fa7380a6648964c7ab36e25a3fcb549f36122def0f94084"


# ---- the containers of fixtures/acme-lab ----

CTS = {r["vmid"]: r for r in pvemock.RESOURCES if r["type"] == "lxc"}
# the keys that real containers answered
CONFIG_1B = {"arch", "cores", "description", "digest", "features", "hostname", "memory", "meta", "mp0", "nameserver", "net0", "onboot", "ostype", "parent",
             "rootfs", "searchdomain", "swap", "tags", "tty", "unprivileged"}
STATUS_1B = {"cpu", "cpus", "disk", "maxdisk", "diskread", "diskwrite", "ha", "maxmem", "mem", "maxswap", "swap", "name", "netin", "netout", "pid",
             "status", "tags", "type", "uid", "uptime", "vmid", "pressurecpufull", "pressurecpusome", "pressureiofull", "pressureiosome",
             "pressurememoryfull", "pressurememorysome"}
RRD_1B = {"cpu", "maxcpu", "mem", "maxmem", "disk", "maxdisk", "diskread", "diskwrite", "netin", "netout", "time",
          *(k for k in STATUS_1B if k.startswith("pressure"))}
NOT_RUNNING = {k for k in STATUS_1B if k == "pid" or k.startswith("pressure")}


def test_the_example_containers_have_the_shapes_of_a_real_one(upstream):
    apidoc_config = set(apidoc.index()["/nodes/{node}/lxc/{vmid}/config"]["info"]["GET"]["returns"]["properties"])
    vm_row = set(next(r for r in pvemock.RESOURCES if r["type"] == "qemu"))
    assert set(pvemock.example_containers()) == set(CTS) == {311, 312, 313, 314, 315}
    for vmid, row in CTS.items():
        config, status = pvemock.load(f"vm{vmid}_config"), pvemock.load(f"vm{vmid}_status")
        beyond = {k for k in config if k not in CONFIG_1B}  # from the API reference only
        assert beyond <= apidoc_config and beyond <= {"startup", "protection", "template"}
        assert {**row, "hastate": 0}.keys() == vm_row
        if row["status"] == "running":
            assert set(status) == STATUS_1B and all(status[k] == "0.00" for k in status if k.startswith("pressure"))
            points = pvemock.CAPTURE["guests"][str(vmid)]["rrd_hour"]
            assert len(points) == 60 and set(points[0]) == {"time"} and all(set(p) == RRD_1B for p in points[1:])
            assert all(isinstance(v, (int, float)) for v in points[1].values())
            for i in pvemock.load(f"vm{vmid}_interfaces"):
                assert set(i) == {"name", "hwaddr", "hardware-address", "inet", "inet6", "ip-addresses"}
                assert all(isinstance(a["prefix"], str) and a["ip-address-type"] in ("inet", "inet6") for a in i["ip-addresses"])
        else:
            assert set(status) == STATUS_1B - NOT_RUNNING | ({"template"} if row["template"] else set())
        assert config.get("template") == (1 if row["template"] else None) == status.get("template")
        assert (":base-" in config["rootfs"]) == bool(row["template"])
        assert ("unprivileged" in config) == (vmid != 315)  # a privileged config has no such key at all
        # what the mocked Proxmox answers for it
        read = lambda what: upstream.cluster.read(f"/nodes/{row['node']}/lxc/{vmid}/{what}", {})[1]["data"]  # noqa: E731
        assert (read("interfaces") is None) == (row["status"] != "running")
        assert {"digest", "meta"} | ({"parent"} if vmid == 312 else set()) <= {r["key"] for r in read("pending")}
    assert pvemock.load("vm315_config")["mp0"].startswith("/srv/media,mp=/media") and "size" not in pvemock.load("vm315_config")["mp0"]


@pytest.mark.parametrize("more", [{}, {"status": "stopped"}, {"status": "stopped", "template": 1}])
def test_a_made_up_container_of_the_mock_has_them_too(upstream, more):
    upstream.cluster.add_container(300, CONFIG, **more)
    status = upstream.cluster.read("/nodes/node2/lxc/300/status/current", {})[1]["data"]
    assert set(status) == STATUS_1B - (NOT_RUNNING if more else set()) | ({"template"} if "template" in more else set())


@pytest.mark.parametrize("vmid", CTS)
def test_what_is_no_setting_is_not_in_pending(make, vmid):
    rows = data(make().get(f"/api/v1/vms/{CTS[vmid]['node']}/{vmid}/pending"))
    assert {r["key"] for r in rows} == set(pvemock.load(f"vm{vmid}_config")) - {"digest", "meta", "parent"}


def test_only_a_running_example_container_has_pending_changes():
    """A shutdown applies them, and a change to a stopped container is applied at once."""
    waiting = {vmid for vmid, ct in pvemock.example_containers().items() if ct.get("pending")}
    assert waiting == {312} and all(CTS[v]["status"] == "running" for v in waiting)


EXPECTED = {  # vmid: (managed, block codes, unprivileged, nesting, volumes, addresses or why there are none)
    311: (True, [], True, False, [("rootfs", "volume", 8)], "10.20.0.81"),
    312: (True, [], True, True, [("rootfs", "volume", 12), ("mp0", "volume", 40)], "10.20.0.82"),
    313: (True, [], True, False, [("rootfs", "volume", 10)], "container not running"),
    314: (True, [], True, False, [("rootfs", "volume", 4)], "template"),
    315: (False, ["privileged", "bind_mount"], False, False, [("rootfs", "volume", 16), ("mp0", "bind", None)], "10.20.0.85"),
}


@pytest.mark.parametrize("vmid", CTS)
def test_the_page_of_each_example_container(make, vmid):
    managed, codes, unprivileged, nesting, volumes, address = EXPECTED[vmid]
    c = make()
    url = f"/api/v1/vms/{CTS[vmid]['node']}/{vmid}"
    d = data(c.get(url))
    assert d["config"] == pvemock.load(f"vm{vmid}_config")
    ct = d["ct"]
    assert (ct["managed"], [b["code"] for b in ct["blocks"]], ct["unprivileged"], ct["nesting"]) == (managed, codes, unprivileged, nesting)
    assert [(v["key"], v["kind"], v["size"] and v["size"] / 2**30) for v in ct["volumes"]] == volumes
    assert [(n["key"], n["name"], n["bridge"]) for n in ct["nets"]] == [("net0", "eth0", "vmbr0")]
    ips = data(c.get(f"{url}/ips"))
    assert (ips["interfaces"][0]["ipv4"][0]["address"] if ips["reason"] is None else ips["reason"]) == address
    rows = data(c.get(f"{url}/pending"))
    changed = {r["key"]: (r.get("pending"), r.get("delete")) for r in rows if "pending" in r or "delete" in r}
    assert changed == ({"features": ("nesting=0", None), "searchdomain": ("lab.acme.example", None), "nameserver": (None, 1)} if vmid == 312 else {})
    assert len(data(c.get(f"{url}/rrd"))) == (60 if CTS[vmid]["status"] == "running" else 0)


def test_the_example_container_with_snapshots(make):
    snapshots = data(make().get("/api/v1/vms/node1/312"))["snapshots"]
    assert [(s["name"], s.get("parent")) for s in snapshots] == [("before-upgrade", None), ("clean", "before-upgrade"), ("current", "clean")]


def test_the_backups_page_knows_the_backups_of_containers(make):
    guests = {g["vmid"]: g for g in data(make().get("/api/v1/cluster/backups"))["guests"]}
    assert all(guests[v]["type"] == "lxc" and guests[v]["count"] == 4 and guests[v]["covered"] and not guests[v]["late"] for v in CTS)


def test_the_backups_of_one_container(make):
    backups = data(make().get("/api/v1/vms/node1/312/backups"))["backups"]
    assert len(backups) == 4 and all("/ct/312/" in b["volid"] and b["subtype"] == "lxc" for b in backups)


def archive(kind, vmid):
    qemu = kind == "vm"
    return {"volid": f"backup-a:backup/{kind}/{vmid}/2026-09-01T20:01:00Z", "format": f"pbs-{kind}", "size": 10**9, "ctime": 1788292860,
            "content": "backup", "vmid": vmid, "subtype": "qemu" if qemu else "lxc", "protected": 0}


@pytest.mark.parametrize("url,vmid,other", [("/api/v1/vms/node5/210/backups", 210, "ct"), ("/api/v1/vms/node1/312/backups", 312, "vm")],
                         ids=["a VM lists a container's", "a container lists a VM's"])
def test_a_reused_id_does_not_mix_the_backups_of_both_kinds(make, upstream, url, vmid, other):
    """The reviewer's cases for finding 2."""
    upstream.cluster.content["backup-a"].append(archive(other, vmid))
    volids = [b["volid"] for b in data(make().get(url))["backups"]]
    assert volids and not [v for v in volids if f"/{other}/" in v]


@pytest.mark.parametrize("url,own,other", [("/api/v1/vms/node5/210/backups", "qemu", "lxc"), ("/api/v1/vms/node1/312/backups", "lxc", "qemu")])
def test_nor_do_archives_on_other_storages(make, upstream, url, own, other):
    """The same for vzdump's files, and the guest's own archive is still there."""
    vmid = int(url.split("/")[-2])
    name = {k: f"local:backup/vzdump-{k}-{vmid}-2026_09_01-20_01_00.{'vma' if k == 'qemu' else 'tar'}.zst" for k in ("qemu", "lxc")}
    upstream.cluster.content["local"] += [{"volid": v, "format": v.split(".", 1)[1], "size": 10**9, "ctime": 1788292860, "content": "backup", "vmid": vmid,
                                           "subtype": k} for k, v in name.items()]
    volids = [b["volid"] for b in data(make().get(url))["backups"]]
    assert name[own] in volids and name[other] not in volids and len(volids) > 1


def test_an_id_no_guest_has_lists_the_backups_of_both_kinds(make, upstream):
    rows = [archive("vm", 777), archive("ct", 777)]
    del rows[1]["subtype"]  # each row says its kind, also when Proxmox does not
    stray = {**archive("vm", 778), "vmid": 777}  # the volume ID says whose it is
    upstream.cluster.content["backup-a"] += [*rows, stray]
    body = data(make().get("/api/v1/vms/node1/777/backups"))
    assert {b["volid"].split("/")[1]: b["subtype"] for b in body["backups"]} == {"vm": "qemu", "ct": "lxc"} and len(body["backups"]) == 2
    assert body["errors"] == [{"storage": "guest list", "error": "GuestNotListed"}]


@pytest.mark.parametrize("status,own", [(400, 502), (500, 503)])
def test_a_vms_backups_do_not_need_the_resource_list(make, upstream, status, own):
    """The second reviewer's cases for finding 2."""
    upstream.override = lambda path, params: (status, {"data": None}) if path == "/cluster/resources" else None
    r = make().get("/api/v1/vms/node5/210/backups")
    assert r.status_code == 200, (r.status_code == own, r.text)


@pytest.mark.parametrize("status,error", [(400, "PveHttpError"), (500, "PveUnreachable"), (403, "PveUnauthorized")])
def test_without_the_resource_list_both_kinds_are_listed_and_it_says_so(make, upstream, status, error):
    url = "/api/v1/vms/node5/210/backups"
    own = data(make().get(url))
    assert own["errors"] == [] and len(own["backups"]) == 4
    upstream.cluster.content["backup-a"].append(archive("ct", 210))
    upstream.override = lambda path, params: (status, {"data": None}) if path == "/cluster/resources" else None
    body = data(make().get(url))
    assert [b for b in body["backups"] if b["subtype"] == "qemu"] == own["backups"]
    assert [b["volid"] for b in body["backups"] if b["subtype"] == "lxc"] == [archive("ct", 210)["volid"]]
    assert body["errors"] == [{"storage": "guest list", "error": error}]


def test_a_container_whose_kind_is_not_known_does_not_get_a_vms_backups_silently(make, upstream):
    """The second reviewer's case for finding 2."""
    upstream.cluster.content["backup-a"].append(archive("vm", 312))
    upstream.override = lambda path, params: (200, {"data": []}) if path == "/cluster/resources" else None
    body = data(make().get("/api/v1/vms/node1/312/backups"))
    assert body["errors"] or not [b for b in body["backups"] if b["subtype"] == "qemu"]


def task_log(make, upstream, upid, log, role="viewer"):
    upstream.override = lambda path, params: (200, {"data": log}) if path.endswith(f"/tasks/{upid}/log") else None
    r = make(role=role).get(f"/api/v1/tasks/node1/{upid}/log")
    assert r.status_code == 200 and CANARY not in r.text
    return r


def test_the_log_of_a_restore_made_in_proxmox_does_not_show_raw_lxc_values(make, upstream):
    """The second reviewer's case for finding 1."""
    upid = "UPID:node1:0000A1B2:00C3D4E5:68E1A2B3:vzrestore:300:root@pam:"
    log = [{"n": 1, "t": f"WARN: skipping raw option lxc.environment = TOKEN={CANARY}"}, {"n": 2, "t": "TASK OK"}]
    assert "TASK OK" in task_log(make, upstream, upid, log).text


@pytest.mark.parametrize("role", ["viewer", "admin"])
@pytest.mark.parametrize("kind", ["vzrestore", "vzcreate", "vzstart", "qmstart"])
def test_the_real_lines_of_a_restore_show_names_only_in_every_task(make, upstream, kind, role):
    """The lines that a real restore writes."""
    dashes = "-" * 60
    lines = ["WARN: skipping custom lxc options, restore manually as root:", dashes, f"lxc.environment: TOKEN={CANARY}",
             f"lxc.cap.drop: {CANARY}", dashes, "TASK WARNINGS: 1"]
    got = task_log(make, upstream, f"UPID:node1:0000A1B2:00C3D4E5:68E1A2B3:{kind}:300:root@pam:", [{"n": i, "t": t} for i, t in enumerate(lines)], role)
    want = [*lines[:2], "lxc.environment: (value hidden)", "lxc.cap.drop: (value hidden)", *lines[4:]]
    assert data(got) == [{"n": i, "t": t} for i, t in enumerate(want)]


def test_the_value_of_an_unknown_option_leaves_neither_the_api_nor_reaches_the_cache(make, upstream):
    upstream.cluster.add_container(300, {**CONFIG, "newthing": CANARY}, pending={"set": {"newer": CANARY}})
    c = make()
    d = data(c.get(URL))
    assert d["config"] == {**CONFIG, "newthing": None} and [(b["key"], b["pending"]) for b in d["ct"]["blocks"]] == [("newthing", False), ("newer", True)]
    rows = {r["key"]: r for r in data(c.get(f"{URL}/pending"))}
    assert rows["newthing"] == {"key": "newthing", "set": True} and rows["newer"] == {"key": "newer", "set": False, "pending_set": True}
    cache = c.app.state.clusters[c.app.state.default_cluster].app.state.cache
    assert "vm:node2:300" in cache._entries and CANARY not in repr(cache._entries) and CANARY not in repr((d, rows))


def test_the_example_ha_container(make):
    services = {s["sid"]: s for s in data(make().get("/api/v1/cluster/ha/status")) if s.get("type") == "service"}
    assert services["ct:311"]["node"] == "node4" and [s for s in services if s.startswith("ct:")] == ["ct:311"]


@pytest.mark.parametrize("volid", ["local:backup/vzdump-lxc-312-2026_10_04-20_00_00.tar.zst", "backup-a:backup/ct/312/2026-10-04T20:01:21Z"])
def test_a_container_backup_is_known_and_the_vm_route_does_not_restore_it(make, upstream, volid):
    from app.content import backup_vmid
    from tests.conftest import WRITE_HEADERS
    assert backup_vmid(volid) == 312
    r = make(role="admin").post("/api/v1/vms/node1/restore", json={"archive": volid, "vmid": 9000}, headers=WRITE_HEADERS)
    assert r.status_code == 409 and "/api/v1/cts/node1/restore" in r.text
    assert upstream.writes == []


# ---- every text of a task (the final review's finding 1) ----

FINAL_CANARY = "c4nary-f1na-value"
FAILED_UPID = "UPID:node1:0000A1B2:00C3D4E5:68E1A2B3:vzstart:300:root@pam:"


@pytest.mark.parametrize("line", [
    f"vm 300 - unable to parse config: lxc.environment TOKEN={FINAL_CANARY}",  # a raw line without ":" or "=" after its name
    f"vm 300 - unable to parse config: lxc.environment {FINAL_CANARY}",
    f"vm 300 - unable to parse config: ENV: TOKEN={FINAL_CANARY}",
    f"env: TOKEN={FINAL_CANARY}"])
def test_finding_1_a_config_line_that_proxmox_prints_shows_its_value(line):
    assert FINAL_CANARY not in lxcview.log_line(line)


def test_finding_1_the_status_of_a_failed_task_shows_what_its_log_hides(make, upstream):
    message = f"unable to parse config: lxc.environment = TOKEN={FINAL_CANARY}"
    task = {"upid": FAILED_UPID, "node": "node1", "type": "vzstart", "id": "300", "user": "root@pam", "starttime": 1759617715, "endtime": 1759617716}
    upstream.override = lambda path, params: (
        (200, {"data": [{"n": 1, "t": f"TASK ERROR: {message}"}]}) if path.endswith(f"/tasks/{FAILED_UPID}/log") else
        (200, {"data": {**task, "status": "stopped", "exitstatus": message}}) if path.endswith(f"/tasks/{FAILED_UPID}/status") else None)
    c = make(role="viewer")
    assert FINAL_CANARY not in c.get(f"/api/v1/tasks/node1/{FAILED_UPID}/log").text
    r = c.get(f"/api/v1/tasks/node1/{FAILED_UPID}")
    assert r.status_code == 200 and FINAL_CANARY not in r.text


UNREADABLE = [f"vm 300 - unable to parse config: lxc.environment TOKEN={CANARY}", f"vm 300 - unable to parse value of 'mp0' - bad value {CANARY}",
              f"startup failed, env = TOKEN={CANARY}"]


def ended(cluster, kind, vmid, status, node="node1", **more):
    upid = cluster.new_task(node, kind, vmid, **more)
    cluster.tasks[upid].update(status="stopped", exitstatus=status, endtime=cluster.tasks[upid]["starttime"] + 2)
    return upid


@pytest.mark.parametrize("message", UNREADABLE)
@pytest.mark.parametrize("kind,vmid", [("vzstart", 300), ("qmstart", 214)])
@pytest.mark.parametrize("role", ["viewer", "admin"])
def test_no_answer_has_the_value_in_a_failed_tasks_text(make, upstream, message, kind, vmid, role):
    """A container's task and a VM's: the task lists, the task, its log, the activity page and its CSV."""
    upid = ended(upstream.cluster, kind, vmid, message)
    shown = lxcview.log_line(message)
    assert shown.endswith(" (value hidden)")
    c = make(role=role)
    assert {t["upid"]: t for t in data(c.get("/api/v1/tasks"))}[upid]["status"] == shown
    assert data(c.get(f"/api/v1/tasks/node1/{upid}"))["exitstatus"] == shown
    assert data(c.get(f"/api/v1/tasks/node1/{upid}/log"))[-1]["t"] == f"TASK {shown}"
    row = {r["upid"]: r for r in data(c.get("/api/v1/activity"))}[upid]
    assert (row["status"], row["detail"]) == ("failed", shown)
    line = next(r for r in csv.DictReader(io.StringIO(c.get("/api/v1/activity.csv").text)) if r["upid"] == upid)
    assert (line["status"], line["detail"]) == ("failed", shown)
    for url in ("/tasks", f"/tasks/node1/{upid}", f"/tasks/node1/{upid}/log", "/activity", f"/activity?vmid={vmid}&failed=1", "/activity.csv",
                "/cluster/overview", "/cluster/backups", "/clusters"):
        r = c.get(f"/api/v1{url}")
        assert r.status_code == 200 and CANARY not in r.text, url
    cache = c.app.state.clusters[c.app.state.default_cluster].app.state.cache
    assert "tasks" in cache._entries and CANARY not in repr(cache._entries)


@pytest.mark.parametrize("status,shown", [("OK", "ok"), ("WARNINGS: 2", "warning"), ("clone failed: no space left on device", "failed")])
def test_an_ordinary_status_stays_as_proxmox_wrote_it(make, upstream, status, shown):
    upid = ended(upstream.cluster, "vzstart", 300, status)
    c = make()
    assert {t["upid"]: t for t in data(c.get("/api/v1/tasks"))}[upid]["status"] == status
    assert data(c.get(f"/api/v1/tasks/node1/{upid}"))["exitstatus"] == status
    row = {r["upid"]: r for r in data(c.get("/api/v1/activity"))}[upid]
    assert (row["status"], row["detail"]) == (shown, None if status == "OK" else status)


def test_a_running_task_still_has_no_status_in_the_list(make, upstream):
    upid = upstream.cluster.new_task("node1", "vzstart", 300)
    assert "status" not in {t["upid"]: t for t in data(make().get("/api/v1/tasks"))}[upid]


def test_why_a_scheduled_backup_failed_has_no_value(make, upstream):
    """The Backups page gives the status of a job's failed task as the reason."""
    task = next(t for t in upstream.cluster.backup_tasks if t["node"] == "node1" and t["id"] == "290")
    task["status"] = UNREADABLE[0]
    r = make().get("/api/v1/cluster/backups")
    assert CANARY not in r.text
    assert "node1: vm 300 - unable to parse config: (value hidden)" in [j["last"]["why"] for j in data(r)["jobs"]]


def wait_job(c, job):
    for _ in range(500):
        d = data(c.get(f"/api/v1/jobs/{job}"))
        if d["status"] != "running":
            return d
        time.sleep(0.01)
    raise AssertionError("the job still runs")


def test_a_failed_job_step_and_the_activity_row_have_no_value(make, upstream):
    """A job copies the exit status of its task into the step."""
    body = {"count": 1, "names": ["lab-db1"], "target_node": "node5", "full": True, "start_after": False}
    c = make(role="admin")
    upstream.cluster.exitstatus = UNREADABLE[0]
    job = wait_job(c, c.post("/api/v1/templates/node4/901/deploy", json=body, headers=WRITE_HEADERS).json()["job"])
    step = job["chains"][0]["steps"][0]
    assert (step["status"], step["detail"]) == ("failed", lxcview.log_line(UNREADABLE[0]))
    assert CANARY not in c.get("/api/v1/jobs").text + c.get("/api/v1/activity").text + c.get("/api/v1/activity.csv").text


def test_a_refused_write_has_no_value_in_the_answer_the_audit_log_or_the_activity_page(make, upstream, audit_dir):
    upstream.cluster.write = lambda method, path, params: (400, {"data": None, "message": UNREADABLE[0], "errors": {"x": UNREADABLE[1]}})
    c = make(role="admin")
    r = c.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=WRITE_HEADERS)
    assert r.status_code == 502 and "unable to parse config: (value hidden)" in r.json()["detail"] and CANARY not in r.text
    # a line that an earlier version wrote
    old = {"id": "1-old", "user": "admin@acme.example", "oid": "o", "method": "POST", "route": "/api/v1/vms/{node}/{vmid}/power", "time": "2026-10-04T10:00:00+00:00",
           "target": {"node": "node4", "vmid": 214}, "params": {}, "phase": "result", "result": {"status": 502, "error": f"Proxmox 500: {UNREADABLE[0]}"}}
    files = list(audit_dir.glob("audit-*.jsonl"))
    assert files and all(CANARY not in f.read_text() for f in files)
    with files[0].open("a") as f:
        f.write(json.dumps(old) + "\n")
    details = [x["detail"] for x in data(c.get("/api/v1/activity")) if x["source"] == "overvisor"]
    assert len(details) == 2 and all(d.endswith("unable to parse config: (value hidden)") for d in details)
    assert CANARY not in c.get("/api/v1/activity").text + c.get("/api/v1/activity.csv").text


@pytest.mark.parametrize("message", [
    f"command failed\nlxc.environment: TOKEN={CANARY}",
    f"command failed\nenv: TOKEN={CANARY}",
    f"\x1b[33mlxc.environment: TOKEN={CANARY}\x1b[0m"])
@pytest.mark.parametrize("where", ["message", "errors"])
def test_a_refused_write_has_no_value_after_a_line_break_or_a_colour(make, upstream, audit_dir, message, where):
    body = {"data": None, "message": message} if where == "message" else {"data": None, "message": "no", "errors": {"x": message}}
    upstream.cluster.write = lambda method, path, params: (500, body)
    c = make(role="admin")
    r = c.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=WRITE_HEADERS)
    assert r.status_code == 502
    texts = [r.text, c.get("/api/v1/activity").text, c.get("/api/v1/audit").text, *(f.read_text() for f in audit_dir.glob("audit-*.jsonl"))]
    assert [CANARY in t for t in texts] == [False] * len(texts)


def test_the_audit_route_cleans_an_old_line_as_the_activity_page_does(make, upstream, audit_dir):
    c = make(role="admin")
    c.post("/api/v1/vms/node4/214/power", json={"action": "start"}, headers=WRITE_HEADERS)
    old = {"id": "1-old", "user": "admin@acme.example", "oid": "o", "method": "POST", "route": "/api/v1/vms/{node}/{vmid}/power",
           "time": "2026-10-04T10:00:00+00:00", "target": {"node": "node4", "vmid": 214}, "params": {}, "phase": "result",
           "result": {"status": 502, "error": f"Proxmox 500: vm 300 - unable to parse config: {CANARY}"}}
    with next(audit_dir.glob("audit-*.jsonl")).open("a") as f:
        f.write(json.dumps(old) + "\n")
    assert CANARY not in c.get("/api/v1/activity").text
    r = c.get("/api/v1/audit")
    assert "1-old" in r.text and CANARY not in r.text
