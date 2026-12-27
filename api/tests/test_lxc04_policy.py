# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 4: the last check before a create, a download and a conversion (lxcpolicy.check_call), and the mocked Proxmox behind it, which takes
what the real one takes (section 7a): so what stops a privileged container in these tests is Overvisor."""
import json
import random
import re
from urllib.parse import parse_qsl

import pytest
from pydantic import ValidationError

from app import lxcpolicy
from app.inputs import parse_ssh_key
from app.lxccreate import CtCreateBody, create_params
from app.shacrypt import sha512_crypt
from tests import pvemock
from tests.conftest import WRITE_HEADERS as H
from tests.lxc04 import CTS, DEBIAN, KEY, body, writes

HASH = "$6$abcdefghijklmnop$" + "a" * 86
OK = {"vmid": "990", "hostname": "board1", "ostemplate": DEBIAN, "rootfs": "san-vm:8", "cores": "2", "memory": "1024", "swap": "512", "net0": "name=eth0,bridge=vmbr0,type=veth",
      "nameserver": "10.20.0.60", "searchdomain": "acme.example", "ssh-public-keys": KEY, "password": HASH, "features": "nesting=1", "onboot": "1", "tags": "prod",
      "pool": "web", "unprivileged": "1", "start": "0"}
CONTRACT = set(OK)  # decision 3
NEVER = {"restore": "1", "force": "1", "unique": "1", "template": "1", "entrypoint": "/bin/sh", "env": "A=b", "ostype": "unmanaged", "arch": "amd64", "cmode": "shell",
         "lock": "backup", "debug": "1", "bwlimit": "0", "hookscript": "local:snippets/x.sh", "dev0": "/dev/kvm", "mp0": "san-vm:8,mp=/srv", "unused0": "san-vm:x",
         "storage": "san-vm", "ha-managed": "1", "ignore-unpack-errors": "1", "allow-identity-mismatch": "1", "console": "1", "tty": "2", "timezone": "host",
         "cpulimit": "1", "cpuunits": "100", "protection": "1", "startup": "order=1", "description": "x", "net1": "name=eth1,bridge=vmbr0", "lxc": "x", "node": "node1"}


def allowed(params, path="/nodes/node1/lxc", method="POST") -> bool:
    try:
        lxcpolicy.check_call(method, path, params)
        return True
    except ValueError as e:
        assert not any(len(v) > 6 and v in str(e) for v in params.values()), str(e)  # no value, the hash among them
        return False


def test_the_list_is_the_contracts():
    assert lxcpolicy.CREATABLE == CONTRACT and allowed(OK)
    assert allowed({k: OK[k] for k in ("vmid", "ostemplate", "rootfs", "unprivileged", "start")})


@pytest.mark.parametrize("name", sorted(NEVER))
def test_a_name_that_is_never_sent(name):
    assert not allowed({**OK, name: NEVER[name]}) and not allowed({**OK, name: "0"})


@pytest.mark.parametrize("change", [
    {"unprivileged": "0"}, {"unprivileged": ""}, {"unprivileged": "yes"}, {"unprivileged": None}, {"start": "1"}, {"start": None}, {"vmid": None}, {"ostemplate": None}, {"rootfs": None},
    {"features": "nesting=0"}, {"features": "nesting=1,keyctl=1"}, {"features": "keyctl=1"}, {"features": ""}, {"password": "secret-1"}, {"password": ""},
    {"password": "$6$rounds=5000$abcdefghijklmnop$" + "a" * 86}, {"password": "$1$abcdefgh$" + "a" * 22}, {"password": HASH + "\n"},
    {"rootfs": "san-vm:8,quota=1"}, {"rootfs": "san-vm:vm-1-disk-0"}, {"rootfs": "/srv"}, {"rootfs": "san-vm:0"}, {"rootfs": "san-vm:8,mp=/x"},
    {"ostemplate": "backup-a:backup/ct/312/x"}, {"ostemplate": "local:iso/x.iso"}, {"ostemplate": "-"}, {"ostemplate": "/x.tar.zst"},
    {"net0": "name=eth0,bridge=vmbr0,type=phys"}, {"net0": "bridge=vmbr0"}, {"ssh-public-keys": f"{KEY}\nnot a key"}, {"ssh-public-keys": ""}, {"ssh-public-keys": f"command=\"x\" {KEY}"}])
def test_a_value_that_is_never_sent(change):
    assert not allowed({k: v for k, v in {**OK, **change}.items() if v is not None})


@pytest.mark.parametrize("method,path,params,ok", [
    ("POST", "/nodes/node1/lxc/312/template", {}, True), ("POST", "/nodes/node1/lxc/312/template", {"digest": "a"}, False), ("PUT", "/nodes/node1/lxc/312/template", {}, False),
    ("POST", "/nodes/node1/aplinfo", {"storage": "local", "template": "a.tar.zst"}, True), ("POST", "/nodes/node1/aplinfo", {"storage": "local"}, False),
    ("POST", "/nodes/node1/aplinfo", {"storage": "local", "template": "https://images.acme.example/a.tar.zst"}, False),
    ("POST", "/nodes/node1/aplinfo", {"storage": "local", "template": "../a.tar.zst"}, False), ("POST", "/nodes/node1/aplinfo/x", {"storage": "local", "template": "a.tar.zst"}, False),
    ("POST", "/nodes/node1/aplinfo", {"storage": "local", "template": "a.tar.zst", "x": "1"}, False), ("DELETE", "/nodes/node1/aplinfo", {}, False),
    ("GET", "/nodes/node1/lxc", {}, False), ("POST", "/nodes/node1/oci-registry-pull", {"storage": "local"}, True)])  # the last: not its business, and no route has it
def test_the_other_two_calls(method, path, params, ok):
    assert allowed(params, path, method) is ok


# ---- 10,000 random bodies ----

VALUES = [None, True, False, 0, 1, -1, 2, 8, 512, 1024, 10**9, 1.5, "", "0", "1", "nesting=1", "keyctl=1", "/etc", "/dev/kvm", "a,b", "a\nb", "x=1,unprivileged=0", KEY, DEBIAN,
          "san-vm", "san-vm:8", "local:snippets/x.sh", [], ["a"], [KEY], ["prod", "web"], {}, {"unprivileged": False}, {"storage": "san-vm", "size_gb": 8, "quota": True}]
GOOD = {"node": ["node2", "auto"], "vmid": [None, 330], "hostname": ["board1", "a-1"], "ostemplate": [DEBIAN], "rootfs": [{"storage": "san-vm", "size_gb": 8}, {"storage": "a.b", "size_gb": 65536}],
        "cores": [1, 8192], "memory": [16, 1024], "swap": [0, 512], "sshkeys": [[], [KEY]], "password": [None, "c4nary-Pa55", "$6$x$y" + "z" * 40],
        "net0": [None, {"name": "eth0", "bridge": "vmbr0"}, {"name": "eth0", "bridge": "vmbr0", "ip": "dhcp", "tag": 5}], "nameserver": [None, ["10.20.0.60"]],
        "searchdomain": [None, ["acme.example"]], "nesting": [True, False], "onboot": [True, False], "tags": [None, [], ["prod"]], "pool": [None, "web"], "ha": [True, False],
        "start": [True, False]}


def random_body(rng: random.Random) -> dict:
    """Mostly good, so that many get through; then up to three fields that are wrong, or that nobody asked for."""
    out = {k: rng.choice(v) for k, v in GOOD.items() if rng.random() < 0.9 or k in ("node", "hostname", "ostemplate", "rootfs", "cores", "memory", "swap")}
    for _ in range(rng.choice((0, 0, 1, 1, 2, 3))):
        out[rng.choice([*NEVER, *CONTRACT, *GOOD, "Unprivileged", "features", "privileged"])] = rng.choice(VALUES)
    return out


def test_ten_thousand_random_bodies_make_only_unprivileged_containers():
    rng, taken = random.Random("LXC-01 phase 4"), 0
    for _ in range(10_000):
        try:
            b = CtCreateBody.model_validate(random_body(rng))
        except ValidationError:
            continue
        taken += 1
        params = {k: str(int(v)) if isinstance(v, bool) else str(v) for k, v in create_params(b, 330).items()}
        if b.password:
            params["password"] = HASH
        assert params["unprivileged"] == "1" and params["start"] == "0" and set(params) <= CONTRACT, params
        assert params.get("features", "nesting=1") == "nesting=1" and params["rootfs"].count(",") == 0
        lxcpolicy.check_call("POST", "/nodes/node2/lxc", params)  # and the last check lets every one of them through
    assert 3000 < taken < 9000  # neither all refused nor all taken


def test_ten_thousand_random_calls_get_past_the_last_check_only_with_the_contracts_names():
    """The same for the finished call, whoever would build it."""
    rng, passed = random.Random("LXC-01 check_call"), 0
    for _ in range(10_000):
        params = {k: v for k, v in OK.items() if rng.random() < 0.95}
        for _ in range(rng.choice((0, 1, 2))):
            params[rng.choice([*NEVER, *CONTRACT])] = str(rng.choice(VALUES))
        if allowed(params):
            passed += 1
            assert params["unprivileged"] == "1" and params["start"] == "0" and set(params) <= CONTRACT
    assert 1000 < passed < 9000


def test_random_bodies_through_the_route(make, upstream, monkeypatch):
    admin, rng = make(role="admin"), random.Random("LXC-01 route")
    ctx = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.kit.ctx
    made = 0
    for n in range(200):
        if n % 20 == 0:
            ctx.clock.t += 61  # the budget is 30 writes a minute
        made += admin.post(CTS, json=random_body(rng), headers=H).status_code == 202
    calls = [p for _, path, p in writes(upstream) if path.endswith("/lxc")]
    assert made and all(p["unprivileged"] == "1" and p["start"] == "0" and set(p) <= CONTRACT for p in calls)


# ---- section 7a: the mocked Proxmox ----

def proxmox(cluster, **params):
    p = {"vmid": "990", "ostemplate": DEBIAN, "rootfs": "san-vm:8", "hostname": "x1", **params}
    status, answer = cluster.write("POST", "/nodes/node1/lxc", p)
    return status, answer, cluster.containers.get(990)


def test_proxmox_makes_a_privileged_container_when_it_is_told_to():
    status, answer, ct = proxmox(pvemock.Ops01Cluster(), unprivileged="0")
    assert status == 200 and ":vzcreate:990:" in answer["data"] and "unprivileged" not in ct["config"]
    assert [b["code"] for b in lxcpolicy.blocks(ct["config"])] == ["privileged"]
    assert proxmox(pvemock.Ops01Cluster())[2]["config"]["unprivileged"] == 1  # and without the parameter an unprivileged one


@pytest.mark.parametrize("name,value", [("features", "nesting=1"), ("entrypoint", "/bin/sh"), ("env", "A=b"), ("ostype", "unmanaged"), ("cmode", "shell"), ("lock", "backup"),
                                        ("debug", "1"), ("arch", "arm64"), ("template", "1"), ("start", "1"), ("force", "1"), ("bwlimit", "0"), ("password", HASH), ("ssh-public-keys", KEY)])
def test_proxmox_takes_it_and_overvisor_is_the_gate(name, value):
    status, answer, ct = proxmox(pvemock.Ops01Cluster(), **{name: value})
    assert status == 200 and answer["data"].startswith("UPID:")
    assert "password" not in ct["config"] and "ssh-public-keys" not in ct["config"]


@pytest.mark.parametrize("params,status,word", [
    ({"hookscript": "local:snippets/x"}, 403, "changing the hookscript is only allowed for root@pam"), ({"dev0": "/dev/kvm"}, 403, "configuring device passthrough is only allowed for root@pam"),
    ({"mp0": "/etc,mp=/etc"}, 403, "mount point type bind is only allowed for root@pam"),
    *[({"features": f}, 403, "changing feature flags (except nesting) is only allowed for root@pam") for f in ("keyctl=1", "fuse=1", "mknod=1", "force_rw_sys=1", "mount=nfs")],
    ({"restore": "1"}, 500, ""), ({"unique": "1"}, 400, ""), ({"allow-identity-mismatch": "1"}, 400, ""), ({"pool": "nope"}, 403, "")])
def test_what_proxmox_refuses(params, status, word):
    got, answer, ct = proxmox(pvemock.Ops01Cluster(), **params)
    assert got == status and word in answer["message"] and ct is None


def test_the_hash_of_the_module_is_the_one_that_the_last_check_knows():
    assert all(lxcpolicy.PASSWORD_HASH.fullmatch(sha512_crypt(p)) for p in ("a", "password", "ä" * 128))
    assert allowed({**OK, "password": sha512_crypt("c4nary-Pa55")})


def test_the_body_of_the_helper_is_good():
    CtCreateBody.model_validate(body())


# ---- hostile values through the route (from the review) ----

POISON = [",unprivileged=0", "\nunprivileged=0", "&unprivileged=0", "%0aunprivileged=0", "%26start=1", "+", "%", "%2c", ";", " ", "\r", "\0", "\u2028", "\u0085", "\u00a0",
          ",mp=/x", ",quota=1", "=1", "/../", "..", "\ud800", '"', "\\", "#", ":", "\t", "é", "１", ",type=phys", "%eth0,type=phys", "\n"]
SENT_AS = {
    "vmid": r"[1-9]\d{2,8}", "hostname": r"[A-Za-z0-9-]{1,63}", "ostemplate": re.escape(DEBIAN), "rootfs": r"san-vm:[1-9]\d*", "cores": r"\d+", "memory": r"\d+", "swap": r"\d+",
    "nameserver": r"[0-9a-fA-F.:]+", "searchdomain": r"[A-Za-z0-9.-]+", "features": "nesting=1", "onboot": "1", "tags": r"[A-Za-z0-9_][\w+.-]*(;[A-Za-z0-9_][\w+.-]*)*",
    "pool": "web", "unprivileged": "1", "start": "0", "password": r"\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}",
    "net0": r"name=[\w.-]+,bridge=[\w.-]+(,ip=(dhcp|10\.20\.0\.9/\d+))?(,tag=\d+)?,type=veth"}


@pytest.fixture
def admin(make):
    return make(role="admin")


def poisoned(rng, v):
    p = rng.choice(POISON)
    if isinstance(v, str):
        return rng.choice([v + p, p + v, v[:3] + p + v[3:]])
    if isinstance(v, list) and v:
        return [poisoned(rng, v[0]), *v[1:]]
    if isinstance(v, dict):
        key = rng.choice(list(v))
        return {**v, key: poisoned(rng, v[key])}
    return rng.choice([f"{v}{p}", v, not v, 1.0, -1, 10**30])


def test_hostile_values_bring_nothing_along(admin, upstream):
    rng, made = random.Random("LXC-01 phase 4 review"), 0
    ctx = admin.app.state.clusters[admin.app.state.default_cluster].app.state.ops01.kit.ctx
    upstream.cluster.pools = [{"poolid": "web"}]
    for n in range(600):
        if n % 25 == 0 and ctx.clock.t < 4000:
            ctx.clock.t += 61  # the budget of writes
        b = body(hostname=f"b{n}", password=rng.choice([None, "a,start=1&unprivileged=0", "%0a%26+ x=1é"]), nameserver=["10.20.0.60"], searchdomain=["acme.example"],
                 tags=["prod", "a+b"], pool="web", nesting=True, onboot=True, net0={"name": "eth0", "bridge": "vmbr0", "ip": "10.20.0.9/24", "tag": 5},
                 sshkeys=[f"{KEY}{rng.choice(['', ' x,y=1 %0a+&start=1'])}"])
        for _ in range(rng.choice((0, 1, 1, 2))):
            key = rng.choice(list(b))
            b[key] = poisoned(rng, b[key])
        made += admin.post(CTS, content=json.dumps(b), headers={**H, "content-type": "application/json"}).status_code == 202
    calls = [c for c in upstream.calls if c.method == "POST" and c.url.path.endswith("/lxc")]
    assert len(calls) == made > 100
    for c in calls:
        pairs = parse_qsl(c.content.decode(), keep_blank_values=True, strict_parsing=True)
        sent = dict(pairs)
        assert len(sent) == len(pairs) and set(sent) <= CONTRACT and (sent["unprivileged"], sent["start"]) == ("1", "0")
        for line in sent.pop("ssh-public-keys").split("\n"):
            parse_ssh_key(line)
        assert [(k, v) for k, v in sent.items() if not re.fullmatch(SENT_AS[k], v, re.ASCII)] == []
