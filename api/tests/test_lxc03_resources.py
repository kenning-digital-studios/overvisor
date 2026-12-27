# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 3: a container's options, and `resources`: the plain keys, nesting and the networks. The fake Proxmox (tests/pvemock.py,
container_change) keeps the changes and lets those wait that section 1d of the order saw waiting."""
import hashlib
import json
import re

import pytest

from tests import apidoc, test_lxc03_same as same
from tests.conftest import WRITE_HEADERS as H
from tests.test_lxc02_actions import CTS, admin, audit_lines, refused, sent  # noqa: F401 (admin: a fixture)

CI1, WIKI1 = f"{CTS}/node1/312", f"{CTS}/node1/313"  # 312 runs; 313 is stopped
NOT_SET = object()


def config(upstream, vmid=312):
    return upstream.cluster.containers[vmid]["config"]


def quiet(upstream, vmid=312):
    """Without the pending changes that the example container has."""
    upstream.cluster.containers[vmid]["pending"] = {"set": {}, "delete": []}


def change(admin, upstream, vmid=312, digest=NOT_SET, **body):
    body = {**body, **({} if digest is None else {"digest": config(upstream, vmid)["digest"] if digest is NOT_SET else digest})}
    return admin.put(f"{CTS}/node1/{vmid}/resources", json=body, headers=H)


def options(admin, upstream, vmid=312, **body):
    return admin.put(f"{CTS}/node1/{vmid}/options", json={**body, "digest": config(upstream, vmid)["digest"]}, headers=H)


def in_reference(calls):
    """Every call with its parameters is in the API reference, where net0 is net[n]."""
    return [x for m, p, params in calls for x in apidoc.check_call(m, p, {re.sub(r"^(net|mp)\d+$", r"\1[n]", k): v for k, v in params.items()})] == []


def params(upstream):
    """The parameters of the one call that was sent, without the digest, which is always the one of the config that was read."""
    calls = sent(upstream)
    assert len(calls) == 1 and calls[0][:2] in (("PUT", "/nodes/node1/lxc/312/config"), ("PUT", "/nodes/node1/lxc/313/config")) and in_reference(calls)
    out = dict(calls[0][2])
    assert re.fullmatch(r"[0-9a-f]{40}", out.pop("digest"))
    return out


def waits(answer):
    return {r["key"]: r.get("pending", "deleted") for r in answer.json()["pending"] if "pending" in r or r.get("delete")}


# ---- options ----

@pytest.mark.parametrize("body,want", [
    ({"hostname": "ci2"}, {"hostname": "ci2"}), ({"tags": ["dev", "tier-1"]}, {"tags": "dev;tier-1"}), ({"tags": []}, {"delete": "tags"}),
    ({"description": "two\nlines"}, {"description": "two\nlines"}), ({"description": ""}, {"delete": "description"}), ({"description": None}, {"delete": "description"}),
    ({"onboot": False}, {"onboot": "0"}), ({"protection": True}, {"protection": "1"}), ({"startup": {"order": 3, "up": 30, "down": 60}}, {"startup": "order=3,up=30,down=60"}),
    ({"startup": None, "tags": None, "onboot": True}, {"delete": "tags,startup", "onboot": "1"})])
def test_options_send_exactly_their_keys(admin, upstream, body, want):
    r = options(admin, upstream, **body)
    assert (r.status_code, r.json()) == (200, {"ok": True}) and params(upstream) == want


@pytest.mark.parametrize("body", [
    {}, {"hostname": None}, {"hostname": ""}, {"hostname": "a.b"}, {"hostname": "-a"}, {"hostname": "a" * 64}, {"hostname": "a\n"}, {"hostname": "a,b"}, {"name": "ci2"},
    {"onboot": None}, {"onboot": 1}, {"protection": None}, {"protection": "1"}, {"tags": ["a b"]}, {"tags": ["a;b"]}, {"tags": ["a", "A"]}, {"tags": ["tier-9"]},
    {"startup": {"order": -1}}, {"startup": {"order": 1, "x": 1}}, {"startup": "order=1"}, {"description": "x" * 8193}, {"description": "\x07"}, {"description": "a\u2028b"},
    {"cores": 2}, {"lock": "backup"}, {"template": True}])
def test_other_options_are_400(admin, upstream, body):
    refused(options(admin, upstream, **body), 400, "bad_request")
    assert upstream.ops_calls() == []


def test_a_template_changes_its_name_notes_tags_and_protection_only(admin, upstream):
    assert options(admin, upstream, 314, hostname="debian-ct", tags=[], description="x", protection=True).status_code == 200
    for r in (options(admin, upstream, 314, onboot=True), options(admin, upstream, 314, hostname="b", startup=None), change(admin, upstream, 314, changes={"cores": 2})):
        refused(r, 409, "template")
    assert len(sent(upstream)) == 1


# ---- the plain keys: good and edge values ----

@pytest.mark.parametrize("key,value,want", [
    ("cores", 1, "1"), ("cores", 8192, "8192"), ("cpulimit", 0, "0"), ("cpulimit", 1.5, "1.5"), ("cpulimit", 0.001, "0.001"), ("cpulimit", 2.0, "2"), ("cpulimit", 8192, "8192"),
    ("cpuunits", 0, "0"), ("cpuunits", 500000, "500000"), ("memory", 16, "16"), ("memory", 4096, "4096"), ("swap", 0, "0"), ("swap", 512, "512"),
    ("nameserver", ["10.20.0.60"], "10.20.0.60"), ("nameserver", ["10.20.0.60", "fd00::1", "10.20.0.61"], "10.20.0.60 fd00::1 10.20.0.61"),
    ("searchdomain", ["lab.acme.example", "acme.example"], "lab.acme.example acme.example"),
    ("timezone", "host", "host"), ("timezone", "Europe/Zurich", "Europe/Zurich"), ("timezone", "America/Argentina/Buenos_Aires", "America/Argentina/Buenos_Aires"),
    ("tty", 0, "0"), ("tty", 6, "6"), ("console", True, "1"), ("console", False, "0")])
@pytest.mark.parametrize("vmid", [312, 313], ids=["running", "stopped"])
def test_each_plain_key(admin, upstream, vmid, key, value, want):
    quiet(upstream, vmid)
    r = change(admin, upstream, vmid, changes={key: value})
    assert r.status_code == 200, r.text
    assert params(upstream) == {key: want} and r.json()["ok"] is True and r.json()["added"] == {}
    late = vmid == 312 and key in ("nameserver", "searchdomain", "tty", "console")
    now = config(upstream, vmid).get(key)
    assert waits(r) == ({key: int(want) if want.isdigit() else want} if late and str(now) != want else {}), "as Proxmox's list says"


BAD = {
    "cores": [0, 8193, -1, 1.5, "2", True, [2], "2,lock=backup"], "cpulimit": [-1, 8192.5, "1", True, 0.0001, 1.00001, [1]], "cpuunits": [-1, 500001, 1.5, "1", True],
    "memory": [15, 0, -1, 2**40, 1.5, "512", True], "swap": [-1, 2**40, "0", 0.5],
    "nameserver": [[], "10.20.0.60", ["10.20.0.60"] * 4, ["dns1"], ["10.20.0.60,lock=backup"], ["10.20.0.60 10.20.0.61"], ["fe80::1%eth0"], ["10.20.0.60\n"], [1], ["10.20.0.0/24"]],
    "searchdomain": [[], "acme.example", ["a.example"] * 7, ["a b"], ["a,b"], ["a\nb"], ["-a"], ["a_b"]],
    "timezone": ["", "Zurich", "Europe/", "../etc/passwd", "Europe/../x", "/etc/localtime", "Europe/Zurich,lock=1", "Europe/Zurich\n", "a" * 40 + "/" + "b" * 40, 1],
    "tty": [-1, 7, "2", True], "console": [1, "1", "yes"], "nesting": [1, 0, "1", "1,keyctl=1", [True]]}


@pytest.mark.parametrize("key,value", [(k, v) for k, vs in BAD.items() for v in [*vs, None]])
def test_a_bad_value_is_400(admin, upstream, audit_dir, key, value):
    r = change(admin, upstream, changes={key: value})
    assert refused(r, 400, "bad_request") and upstream.ops_calls() == [] and audit_lines(audit_dir) == []


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "1e999", "1e-7"])
@pytest.mark.parametrize("key", ["cpulimit", "cores", "net0"])
def test_no_strange_number(admin, upstream, key, number):
    value = f'{{"name": "eth0", "bridge": "vmbr0", "rate": {number}}}' if key == "net0" else number
    text = f'{{"changes": {{"{key}": {value}}}, "digest": "{config(upstream)["digest"]}"}}'
    assert admin.put(f"{CI1}/resources", content=text, headers={**H, "Content-Type": "application/json"}).status_code == 400
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("ch", ["\n", "\r", "\t", "\0", "\x07", "\x7f", "\x85", "\u2028", "\u200b", "\u00a0", ","])
def test_no_text_carries_a_line_break_a_control_character_or_a_comma(admin, upstream, ch):
    net, mp = {"name": "eth0", "bridge": "vmbr0"}, {"mp": "/data"}
    for changes in ({"timezone": f"Europe/Zu{ch}rich"}, {"timezone": f"Europe/Zurich{ch}"}, {"nameserver": [f"10.20.0.60{ch}"]},
                    {"searchdomain": [f"a{ch}b"]}, {"net0": {**net, "name": f"eth0{ch}"}}, {"net0": {**net, "bridge": f"vmbr0{ch}"}}, {"net0": {**net, "ip": f"dhcp{ch}"}},
                    {"net0": {**net, "ip": f"10.20.0.9/24{ch}"}}, {"net0": {**net, "ip": "10.20.0.9/24", "gw": f"10.20.0.1{ch}"}}, {"net0": {**net, "ip6": f"fd00::9/64{ch}"}},
                    {"net0": {**net, "ip6": "fd00::9/64", "gw6": f"fd00::1{ch}"}}, {"net0": {**net, "hwaddr": f"BC:24:11:00:00:01{ch}"}},
                    {"mp0": {"mp": f"/da{ch}ta"}}, {"mp0": {"mp": f"/data{ch}"}}, {"mp0": {"mountoptions": [f"noatime{ch}"]}}, {f"mp0{ch}": mp}, {f"cores{ch}": 2}):
        refused(change(admin, upstream, changes=changes), 400, "bad_request")
    for volume in ({"storage": f"scratch{ch}"}, {"mp": f"/data{ch}"}, {"key": f"mp1{ch}"}, {"mountoptions": [f"nodev{ch}"]}):
        refused(change(admin, upstream, add_volumes=[{"key": "mp1", "storage": "scratch", "size_gb": 1, "mp": "/data", **volume}]), 400, "bad_request")
    refused(change(admin, upstream, delete=[f"nameserver{ch}"]), 400, "bad_request")
    assert upstream.ops_calls() == []


# ---- what is never sent ----

NEVER = {"unprivileged": 0, "hookscript": "local:snippets/x.pl", "dev0": "/dev/kvm", "lxc.environment": "A=b", "lxc": [["lxc.apparmor.profile", "unconfined"]],
         "env": "A=b", "entrypoint": "/bin/sh", "cmode": "shell", "idmap": "u:0:100000:65536", "arch": "arm64", "ostype": "debian", "lock": "backup", "template": 1, "debug": 1,
         "features": "nesting=1,keyctl=1", "hostname": "x", "tags": "x", "parent": "clean", "meta": "ctime=1", "snaptime": 1, "digest": "ab", "description": "x",
         "unused0": "scratch:vm-312-disk-9", "net32": {"name": "eth9", "bridge": "vmbr0"}, "mp256": {"mp": "/x"}, "net": {"name": "eth0", "bridge": "vmbr0"}, "mp00": {"mp": "/x"},
         "skiplock": 1, "revert": "net0", "delete": "net0", "vmid": 313, "node": "node2", "NET0": {"name": "eth0", "bridge": "vmbr0"}, "": 1}


@pytest.mark.parametrize("key", NEVER)
def test_a_key_that_is_not_on_the_list_is_refused_with_no_call(admin, upstream, audit_dir, key):
    for body in ({"changes": {key: NEVER[key]}}, {"changes": {"cores": 2, key: NEVER[key]}}, {"changes": {key: None}}, {"delete": [key]},
                 {"changes": {"cores": 2}, key: NEVER[key]} if key not in ("digest", "delete") else {"changes": {key: 1}}):
        refused(admin.put(f"{CI1}/resources", json={"digest": config(upstream)["digest"], **body}, headers=H), 400, "bad_request")
    refused(admin.put(f"{CI1}/options", json={"onboot": True, key: NEVER[key]}, headers=H), 400, "bad_request") if key not in (
        "hostname", "tags", "description", "digest") else None
    refused(admin.post(f"{CI1}/pending/revert", json={"keys": [key]}, headers=H), 400, "bad_request") if key in (
        "unprivileged", "hookscript", "dev0", "lxc.environment", "lxc", "env", "entrypoint", "cmode", "idmap", "arch", "ostype", "lock", "template", "debug") else None
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("key", [k for k in NEVER if k])
def test_nor_inside_a_network_or_a_volume(admin, upstream, key):
    value = NEVER[key]
    net, volume = {"name": "eth0", "bridge": "vmbr0"}, {"key": "mp1", "storage": "scratch", "size_gb": 1, "mp": "/data"}
    text = f"{key}={value}"
    bodies = [{"changes": {"net0": {**net, key: value}}}, {"changes": {"mp0": {"ro": True, key: value}}}, {"changes": {"rootfs": {"ro": True, key: value}}},
              {"add_volumes": [{**volume, key: value}]},
              *({"changes": {"net0": {**net, f: f"{v},{text}"}}} for f, v in (("name", "eth0"), ("bridge", "vmbr0"), ("ip", "dhcp"), ("ip6", "auto"), ("hwaddr", "BC:24:11:00:00:01"))),
              {"changes": {"mp0": {"mp": f"/data,{text}"}}}, {"changes": {"mp0": {"mountoptions": [f"noatime,{text}"]}}}, {"changes": {"mp0": {"mountoptions": [f"noatime;{text}"]}}},
              {"add_volumes": [{**volume, "storage": f"scratch:1,{text}"}]}, {"add_volumes": [{**volume, "mp": f"/data,{text}"}]}, {"changes": {"timezone": f"host,{text}"}}]
    for body in bodies:
        refused(change(admin, upstream, **body), 400, "bad_request")
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("body", [
    {}, {"changes": {}}, {"delete": ["cores"]}, {"delete": ["rootfs"]}, {"delete": ["mp0"]}, {"delete": ["memory"]}, {"delete": ["features"]}, {"delete": ["nesting"]}, {"delete": ["net0", "net0"]},
    {"delete": ["net0,mp0"]}, {"changes": {"net0": {"name": "eth0", "bridge": "vmbr0"}}, "delete": ["net0"]}, {"changes": {"cores": 2}, "digest": "xyz"},
    {"changes": {"mp1": {"mp": "/a"}}, "add_volumes": [{"key": "mp1", "storage": "scratch", "size_gb": 1, "mp": "/b"}]}, {"changes": ["cores"]}, {"delete": "net0"}])
def test_a_body_that_does_not_fit(admin, upstream, body):
    refused(admin.put(f"{CI1}/resources", json={"digest": config(upstream)["digest"], **body}, headers=H), 400, "bad_request")
    assert upstream.ops_calls() == []


def test_an_error_names_the_field_and_never_the_value(admin, upstream):
    r = change(admin, upstream, changes={"net0": {"name": "eth0", "bridge": "vmbr0,evil"}, "cores": 0})
    assert "net0.bridge: not a bridge name" in r.text and "evil" not in r.text
    assert "cores: Input should be greater than or equal to 1" in change(admin, upstream, changes={"cores": 0}).text
    r = change(admin, upstream, changes={"env=TOKEN,evil": 1})
    assert "a key: not a key Overvisor changes" in r.text and "evil" not in r.text


# ---- the digest ----

def test_a_change_needs_the_digest_of_the_config_it_was_made_against(admin, upstream):
    refused(change(admin, upstream, digest=None, changes={"cores": 2}), 400, "digest_required")
    d = refused(change(admin, upstream, digest="ab12", changes={"cores": 2}), 409, "conflict")
    assert d["digest"] == config(upstream)["digest"] and d["detail"].startswith("The container's configuration changed")
    refused(admin.put(f"{CI1}/options", json={"onboot": True, "digest": "ab12"}, headers=H), 409, "conflict")
    assert upstream.ops_calls() == []


def test_somebody_was_quicker_than_the_check(admin, upstream):
    """The digest that is sent is the one of the config that was judged, also when the request gave none: Proxmox then refuses, not we."""
    was = config(upstream)["digest"]

    def meanwhile(request):
        if request.method == "PUT":
            config(upstream)["digest"] = "f" * 40
    upstream.hook = meanwhile
    r = admin.put(f"{CI1}/options", json={"onboot": True}, headers=H)
    assert "digest" not in refused(r, 409, "conflict") and [c[2]["digest"] for c in sent(upstream)] == [was]


def test_a_change_between_the_two_reads_of_the_config(admin, upstream):
    """What is built on comes from the pending config, the digest from the running one: they must be of the same file."""
    upstream.override = lambda path, p: (200, {"data": {**config(upstream), "digest": "e" * 40}}) if path.endswith("/312/config") and p == {} else None
    refused(change(admin, upstream, changes={"cores": 2}), 409, "conflict")
    assert upstream.ops_calls() == []


def test_a_config_without_a_digest_is_not_changed(admin, upstream):
    config(upstream).pop("digest")
    r = admin.put(f"{CI1}/options", json={"onboot": True}, headers=H)
    assert sent(upstream) == [] and r.status_code >= 400
    d = refused(r, 409, "conflict")
    assert d["detail"].startswith("Proxmox gave no digest for the container's configuration") and "digest" not in d


# ---- the answer: what waits is Proxmox's word ----

def test_what_waits_is_read_after_the_call(admin, upstream):
    r = change(admin, upstream, changes={"cores": 3, "tty": 4}, delete=["searchdomain"])
    calls = [(c.method, c.url.path.rsplit("/", 1)[1]) for c in upstream.calls]
    assert calls.index(("PUT", "config")) < calls.index(("GET", "pending"))
    assert waits(r) == {"features": "nesting=0", "nameserver": "deleted", "tty": 4, "searchdomain": "deleted"}  # the first two were there before
    assert r.json()["pending"] == admin.get("/api/v1/vms/node1/312/pending").json()["data"]
    assert waits(change(admin, upstream, 313, changes={"tty": 4}, delete=["searchdomain"])) == {}


@pytest.mark.parametrize("n", [n for n, x in enumerate(same.REQUESTS) if x[1].startswith("/api/v1/vms/node1/31") and x[1].endswith("/pending")])
def test_the_pending_answer_is_the_old_one_and_the_digest(make, upstream, n):
    """The two answers of test_lxc03_same.py that got the new field: without it, the hash is the one from before."""
    method, url, _, _ = same.REQUESTS[n]
    answer = make(role="admin").request(method, url, headers=H).json()
    assert answer.pop("digest") == config(upstream, int(url.split("/")[5]))["digest"]
    answer.pop("fetched_at")
    assert hashlib.sha256(json.dumps([200, answer, []], sort_keys=True).encode()).hexdigest()[:16] == same.AT_BASE[n][0]


def test_no_secret_in_the_pending_rows(admin, upstream):
    """`env` does not stop a container from being managed; its value stays in the API."""
    upstream.cluster.set_container(312, env="TOKEN=c4nary-9e2b-value")
    r = change(admin, upstream, changes={"cores": 3})
    assert r.status_code == 200 and "c4nary" not in r.text and {"key": "env", "set": True} in r.json()["pending"]


def test_a_change_is_made_also_when_the_pending_list_does_not_answer(admin, upstream):
    upstream.override = lambda path, p: (500, {"data": None}) if path.endswith("/pending") else None
    r = change(admin, upstream, changes={"cores": 3})
    assert (r.status_code, r.json()) == (200, {"ok": True, "added": {}, "pending": None}) and len(sent(upstream)) == 1


@pytest.mark.parametrize("key,value", [("cpulimit", 2), ("cpuunits", 200), ("nameserver", "10.20.0.60"), ("searchdomain", "a.example"), ("timezone", "host")])
def test_a_key_goes_back_to_the_default(admin, upstream, key, value):
    quiet(upstream)
    upstream.cluster.set_container(312, **{key: value})
    assert change(admin, upstream, delete=[key]).status_code == 200 and params(upstream) == {"delete": key}


def test_a_key_that_is_not_there_is_not_removed(admin, upstream):
    d = refused(change(admin, upstream, delete=["timezone"]), 409, "conflict")
    assert d["detail"] == "timezone is not in the config (any more): reload" and d["digest"] == config(upstream)["digest"]
    refused(change(admin, upstream, delete=["nameserver"]), 409, "conflict")  # it goes already, at the next start
    assert upstream.ops_calls() == []


# ---- nesting and the features line ----

@pytest.mark.parametrize("line,nesting,want", [
    (None, True, "nesting=1"), (None, False, None), ("nesting=1", False, "nesting=0"), ("nesting=0", True, "nesting=1"), ("nesting=1", True, None), ("nesting=0", False, None),
    ("nesting=1,keyctl=0", False, "nesting=0,keyctl=0"), ("keyctl=0,nesting=0", True, "keyctl=0,nesting=1"), ("keyctl=0", True, "keyctl=0,nesting=1"), ("keyctl=0", False, None),
    ("fuse=0,nesting=1,mknod=0", False, "fuse=0,nesting=0,mknod=0"), ("nesting=yes", False, "nesting=0"), ("nesting=on,keyctl=0", True, None)])
def test_only_the_value_of_nesting_changes_in_the_features_line(admin, upstream, line, nesting, want):
    quiet(upstream)
    upstream.cluster.set_container(312, features=line)
    r = change(admin, upstream, changes={"nesting": nesting})
    assert r.status_code == 200, r.text
    assert (params(upstream) == {"features": want}) if want else sent(upstream) == []
    assert waits(r) == ({"features": want} if want else {})


@pytest.mark.parametrize("line", ["nesting=0,keyctl=1", "nesting=1,mount=nfs", "nesting=0,fuse=1", "keyctl=0,nesting=1,newthing=0"])
def test_a_container_with_another_feature_is_not_touched(admin, upstream, line):
    quiet(upstream)
    upstream.cluster.set_container(312, features=line)
    refused(change(admin, upstream, changes={"nesting": True}), 409, "not_managed")
    assert upstream.ops_calls() == []


def test_nesting_is_judged_by_the_value_that_waits(admin, upstream):
    """312 runs with nesting and has nesting=0 pending: on again is a change, off is none."""
    assert waits(change(admin, upstream, changes={"nesting": False}))["features"] == "nesting=0" and sent(upstream) == []
    r = change(admin, upstream, changes={"nesting": True, "cores": 4})
    assert params(upstream) == {"features": "nesting=1", "cores": "4"} and "features" not in waits(r)


# ---- networks ----

ETH0 = {"name": "eth0", "bridge": "vmbr0"}
MAC = "BC:24:11:A7:82:94"


@pytest.mark.parametrize("value,want", [
    ({}, ""), ({"ip": "dhcp", "ip6": "auto"}, ",ip=dhcp,ip6=auto"), ({"ip": "manual", "ip6": "manual"}, ",ip=manual,ip6=manual"), ({"ip6": "dhcp"}, ",ip6=dhcp"),
    ({"ip": "10.20.0.82/24", "gw": "10.20.0.1", "ip6": "fd00::82/64", "gw6": "fd00::1"}, ",ip=10.20.0.82/24,gw=10.20.0.1,ip6=fd00::82/64,gw6=fd00::1"),
    ({"tag": 1}, ",tag=1"), ({"tag": 4094, "firewall": True, "link_down": False}, ",tag=4094,firewall=1,link_down=0"),
    ({"mtu": 64, "rate": 0}, ",mtu=64,rate=0"), ({"mtu": 65535, "rate": 12.5}, ",mtu=65535,rate=12.5"), ({"ip": None, "tag": None, "hwaddr": None}, "")])
def test_a_network_is_written_whole_and_keeps_its_mac(admin, upstream, value, want):
    r = change(admin, upstream, changes={"net0": {**ETH0, **value}})
    assert r.status_code == 200, r.text
    assert params(upstream) == {"net0": f"name=eth0,bridge=vmbr0,hwaddr={MAC}{want},type=veth"} and MAC in config(upstream)["net0"]


def test_another_mac_only_when_the_body_gives_one(admin, upstream):
    assert change(admin, upstream, changes={"net0": {**ETH0, "hwaddr": "bc:24:11:00:00:aa"}}).status_code == 200
    assert params(upstream) == {"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:AA,type=veth"}


def test_what_the_form_does_not_have_stays(admin, upstream):
    upstream.cluster.set_container(312, net0=f"name=eth0,bridge=vmbr0,trunks=10;20,host-managed=1,hwaddr={MAC},ip=dhcp,type=veth")
    assert change(admin, upstream, changes={"net0": {**ETH0, "tag": 5}}).status_code == 200
    assert params(upstream)["net0"] == f"name=eth0,bridge=vmbr0,hwaddr={MAC},tag=5,trunks=10;20,host-managed=1,type=veth"


def test_the_mac_of_a_network_whose_change_or_removal_waits(admin, upstream):
    ct = upstream.cluster.containers[312]
    ct["pending"] = {"set": {"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:0C,type=veth"}, "delete": []}
    assert change(admin, upstream, changes={"net0": ETH0}).status_code == 200 and "hwaddr=BC:24:11:00:00:0C" in sent(upstream)[0][2]["net0"]
    ct["pending"], ct["config"]["net0"] = {"set": {}, "delete": ["net0"]}, f"name=eth0,bridge=vmbr0,hwaddr={MAC},type=veth"
    assert change(admin, upstream, changes={"net0": ETH0}).status_code == 200 and f"hwaddr={MAC}" in sent(upstream)[1][2]["net0"]


@pytest.mark.parametrize("vmid", [312, 313], ids=["running", "stopped"])
def test_a_network_is_added_and_removed(admin, upstream, vmid):
    r = change(admin, upstream, vmid, changes={"net31": {"name": "eth1", "bridge": "vmbr0", "ip": "dhcp"}})
    assert r.status_code == 200 and params(upstream) == {"net31": "name=eth1,bridge=vmbr0,ip=dhcp,type=veth"} and "net31" not in waits(r)
    assert change(admin, upstream, vmid, delete=["net31"]).status_code == 200 and sent(upstream)[1][2]["delete"] == "net31"
    assert "net31" not in config(upstream, vmid)


@pytest.mark.parametrize("value", [
    {"name": None}, {"bridge": None}, {"name": ""}, {"name": "lo"}, {"name": ".."}, {"name": "a" * 16}, {"name": "-x"}, {"name": "eth 0"}, {"name": "eth0/1"}, {"name": "eth0=1"}, {"name": "ä0"},
    {"bridge": ""}, {"bridge": "0br"}, {"bridge": "vmbr0/1"}, {"bridge": "vmbr0=x"}, {"ip": ""}, {"ip": "auto"}, {"ip": "10.20.0.9"}, {"ip": "10.20.0.9/33"}, {"ip": "10.20.0.256/24"}, {"ip": "fd00::1/64"},
    {"ip": "DHCP"}, {"ip6": "10.20.0.9/24"}, {"ip6": "fd00::1"}, {"ip6": "fe80::1%eth0/64"}, {"ip6": "fd00::1/129"}, {"gw": "10.20.0.1"}, {"ip": "dhcp", "gw": "10.20.0.1"}, {"ip": "manual", "gw": "10.20.0.1"},
    {"ip": "10.20.0.9/24", "gw": "10.20.0.1/24"}, {"ip": "10.20.0.9/24", "gw": "fd00::1"}, {"ip": "10.20.0.9/24", "gw6": "fd00::1"}, {"ip6": "auto", "gw6": "fd00::1"}, {"ip6": "fd00::9/64", "gw6": "10.20.0.1"},
    {"tag": 0}, {"tag": 4095}, {"tag": "5"}, {"tag": True}, {"firewall": 1}, {"firewall": "1"}, {"link_down": 0}, {"mtu": 63}, {"mtu": 65536}, {"mtu": 1500.5}, {"rate": -1}, {"rate": 100001},
    {"rate": 0.00001}, {"rate": "1"}, {"hwaddr": ""}, {"hwaddr": "BC:24:11:00:00"}, {"hwaddr": "BD:24:11:00:00:01"}, {"hwaddr": "BC-24-11-00-00-01"},
    {"type": "veth"}, {"type": "phys"}, {"trunks": "10;20"}, {"host-managed": True}, {"script.up": "/x"}, {"net1": {}}])
def test_a_bad_network_is_400(admin, upstream, value):
    body = {k: v for k, v in {**ETH0, **value}.items() if v is not None}
    refused(change(admin, upstream, changes={"net0": body}), 400, "bad_request")
    assert upstream.ops_calls() == []


def test_the_bridge_must_be_on_the_node_and_a_name_is_used_once(admin, upstream):
    d = refused(change(admin, upstream, changes={"net0": {**ETH0, "bridge": "vmbr9"}}), 400, "bad_request")
    assert d["detail"] == "net0: there is no bridge vmbr9 on node1"
    assert refused(change(admin, upstream, changes={"net1": ETH0}), 400, "bad_request")["detail"] == "Two networks are called eth0"
    assert upstream.ops_calls() == []
    # the names after the change count: net0 gives eth0 up in the same call
    assert change(admin, upstream, changes={"net0": {**ETH0, "name": "eth9"}, "net1": ETH0}).status_code == 200


def test_the_last_network_goes_only_with_the_typed_name(admin, upstream):
    for confirm in ({}, {"confirm": "ci"}, {"confirm": "CI1"}):
        refused(change(admin, upstream, delete=["net0"], **confirm), 409, "confirm_mismatch")
    assert upstream.ops_calls() == []
    assert change(admin, upstream, delete=["net0"], changes={"net1": ETH0}).status_code == 200  # one is left
    r = change(admin, upstream, delete=["net1"], confirm="ci1")
    assert r.status_code == 200 and not any(k.startswith("net") for k in config(upstream))


# ---- the audit log ----

def test_the_audit_line_has_the_change_as_it_was_asked_for(admin, upstream, audit_dir):
    net = {**ETH0, "ip": "dhcp"}
    volume = {"key": "mp1", "storage": "scratch", "size_gb": 2, "mp": "/data"}
    assert change(admin, upstream, changes={"cores": 2, "net0": net}, delete=["searchdomain"], add_volumes=[volume]).status_code == 200
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] and lines[0]["route"] == "/api/v1/cts/{node}/{vmid}/resources"
    assert lines[0]["params"]["changes"] == {"cores": 2, "net0": net} and lines[0]["params"]["add_volumes"] == {
        "mp1": {k: v for k, v in volume.items() if k != "key"}} and lines[1]["result"]["status"] == 200
    assert lines[0]["params"]["delete"] == ["searchdomain"]
