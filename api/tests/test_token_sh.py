# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01 §3: scripts/overvisor-token.sh, the bash equivalent of the two PowerShell token scripts.

`ssh` and `op` on PATH are fakes. The Proxmox host is a small state machine in a JSON file; the docker host's commands
run for real under /bin/sh in a temp directory given as --base-dir ("root" is this uid, and uids 10098 and 0 are mapped
to it on the way in and back on the way out). No real host, no real sudo.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "overvisor-token.sh"
SECRET = "00000000-fa4e-4000-8000-000000000000"
UUID = "abcdef0123456789abcd"

FAKE = r'''#!@PY@
import base64, json, os, re, shlex, subprocess, sys
W = os.environ["PM_FAKE"]
S = json.load(open(W + "/state.json"))
me, args = os.path.basename(sys.argv[0]), sys.argv[1:]
def save(): json.dump(S, open(W + "/state.json", "w"))
def out(x): print(x if isinstance(x, str) else json.dumps(x)); save(); sys.exit(0)
def opt(w, n): return w[w.index(n) + 1] if n in w else None
with open(W + "/calls.jsonl", "a") as f: f.write(json.dumps([me] + args) + "\n")
if me == "op":
    if args[:2] == ["vault", "get"]: out({"id": "v"})
    item = lambda v: {"id": "i", "fields": [{"id": "username", "value": "u"}, {"id": "credential", "label": "credential", "value": v}]}
    if S["fail"] == "op prompt": sys.exit("[ERROR] authorization prompt dismissed, please try again")
    if args[:2] == ["item", "get"]:
        if args[2] not in S["op"]: sys.exit('[ERROR] "%s" isn\'t an item in the "Infra" vault. Specify the item with its UUID, name, or domain.' % args[2])
        assert args[3:5] == ["--vault", "Infra"] and args[5:] in [["--format", "json", "--reveal"]], args
        v = S["op"][args[2]]
        out(v if "--fields" in args else item(v if "--reveal" in args else "[use 'op item get i --reveal' to reveal]"))
    if args[:2] == ["item", "create"]:
        if S["fail"] == "op create": sys.exit("not signed in")
        assert args[-1] == "-"
        i = json.load(sys.stdin)
        S["op"][i["title"]] = next(f["value"] for f in i["fields"] if f["id"] == "credential")
        out(item(S["op"][i["title"]]))
    if args[:2] == ["item", "delete"]: S["op"].pop(args[2]); out("")
    sys.exit("fake op: " + " ".join(args))
assert args[:4] == ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"] and len(args) == 6, args
target, cmd = args[4], args[5]
if target == "admin@10.20.0.68":
    save()
    assert cmd.startswith("sudo -n ")
    if S["fail"] == "write" and "import base64" in cmd: sys.exit("disk full")
    uid, gid = str(os.getuid()), str(os.getgid())
    c = re.sub(r"\bsudo -n ", "", cmd)
    asked = re.search(r"' (?:install|install-new|chown) \S+ (\d+) (\d+) 0[0-7]+$", c)
    if asked:   # root may write a 0400 file, this uid may not
        f = c[asked.start():].split()[2]
        if os.path.isfile(f) and not os.path.islink(f): os.chmod(f, 0o600)
    if asked: c = c[:asked.start(1)] + uid + " " + gid + c[asked.end(2):]
    c = re.sub(r"^install -d -o \d+ -g \d+ ", "install -d ", c).replace("chown 10098:10098 ", "chown %s:%s " % (uid, gid))
    r = subprocess.run(["timeout", "20", "/bin/sh", "-c", c], stdin=sys.stdin, capture_output=True, text=True)
    o = r.stdout
    if asked: o = re.sub("^%s:%s:" % (uid, gid), "%s:%s:" % asked.groups(), o)
    elif "for d in" in c: o = o.replace(" %s:" % uid, " 0:")
    elif "cat cluster-id" in c: o = re.sub("^%s:%s:" % (uid, gid), "0:0:", o)
    elif "stat -c %u:%g:%a" in c: o = re.sub("^%s:%s:" % (uid, gid), "10098:10098:", o)
    elif "h.hexdigest())" in c:
        o = re.sub("^%s:%s:" % (uid, gid), "0:0:" if c.endswith(".pem") else "10098:10098:", o)
    sys.stdout.write(o); sys.stderr.write(r.stderr); sys.exit(r.returncode)
h = S["hosts"].get(target) or sys.exit("no such host")
w = shlex.split(cmd)
k = " ".join(w)
tok = lambda: S["tokens"].setdefault(w[4], {})
if k == "pveversion": out("pve-manager/9.3.1/abc (running kernel: 6.14)")
if k == "cat /etc/pve/pve-root-ca.pem": out(h["ca"])
if k.startswith("pvesh get /cluster/status"): out(h["status"])
if k.startswith("pvesh get /storage"):
    out([{"storage": "local", "content": "iso,vztmpl,backup"}, {"storage": "lvm", "content": "rootdir,images"}, {"storage": "san", "content": "none"}] + S.get("more", []))
if k.startswith("pvesh get /cluster/sdn/zones"): out([{"zone": "zonea"}, {"zone": "zoneb"}])
if k.startswith("pveum role list"): out([{"roleid": r, "privs": p} for r, p in S["roles"].items()])
if w[:2] == ["pveum", "role"]: S["roles"][w[3]] = opt(w, "--privs"); out("")
if k.startswith("pveum user list"): out([{"userid": u} for u in S["users"]])
if w[:3] == ["pveum", "user", "add"]: S["users"].append(w[3]); out("")
if k.startswith("pveum acl list"): out(S["acls"])
if w[:2] == ["pveum", "acl"]:
    t = "user" if "--users" in w else "token"
    a = {"path": w[3], "roleid": opt(w, "--roles"), "type": t, "ugid": opt(w, "--%ss" % t)}
    S["acls"] = [x for x in S["acls"] if {i: x[i] for i in a} != a]
    if w[2] == "modify": S["acls"].append(dict(a, propagate=int(opt(w, "--propagate"))))
    out("")
if w[:4] == ["pveum", "user", "token", "list"]: out([{"tokenid": n, "privsep": p} for n, p in tok().items()])
if w[:4] == ["pveum", "user", "token", "remove"]:
    if w[5] not in tok(): sys.exit("no such token")
    del tok()[w[5]]
    S["acls"] = [x for x in S["acls"] if x["ugid"] != w[4] + "!" + w[5]]
    out("removed")
if w[:4] == ["pveum", "user", "token", "add"]:
    if S["fail"] == "token add": sys.exit("boom")
    tok()[w[5]] = int(opt(w, "--privsep"))
    out({"full-tokenid": w[4] + "!" + w[5], "value": "@SECRET@"})
if w[:4] == ["pveum", "user", "token", "permissions"]:
    p = {}
    for x in S["acls"]:
        if x["ugid"] == w[4] + "!" + w[5]:
            for r in S["roles"][x["roleid"]].split(","): p.setdefault(x["path"], {})[r] = x["propagate"]
    if S["extra"]: p.setdefault("/", {})[S["extra"]] = 1
    out(p)
sys.exit("fake pve: " + k)
'''


def ca(seed: str) -> str:
    return ("-----BEGIN CERTIFICATE-----\n" + base64.b64encode(seed.encode()).decode() + "\n-----END CERTIFICATE-----")


def status(name, uuid, node="node1", ip="10.20.0.21"):
    n = {"type": "node", "name": node, "nodeid": 1, "ip": ip, "online": 1, "local": 1}
    return [n] + ([{"type": "cluster", "name": name, "cluster-id": uuid, "quorate": 1}] if uuid else [])


class World:
    def __init__(self, tmp: Path):
        self.tmp, self.base = tmp, tmp / "etc" / "pm"
        (self.base / "pve").mkdir(parents=True)
        for d in (self.base, self.base / "pve"):
            d.chmod(0o755)
        (tmp / "bin").mkdir()
        for c in ("ssh", "op"):
            p = tmp / "bin" / c
            p.write_text(FAKE.replace("@PY@", sys.executable).replace("@SECRET@", SECRET))
            p.chmod(0o755)
        for c in ("sudo", "scp"):   # must never run
            (tmp / "bin" / c).write_text(f"#!/bin/sh\necho {c} >> {tmp}/real\nexit 97\n")
            (tmp / "bin" / c).chmod(0o755)
        self.set(roles={"PVEAuditor": "Datastore.Audit,Mapping.Audit,Sys.Audit,VM.Audit,VM.GuestAgent.Audit"},
                 users=["root@pam"], acls=[], tokens={}, op={}, fail="", extra="",
                 hosts={"root@10.20.0.21": {"status": status("lab2", UUID), "ca": ca("one")},
                        "root@10.20.0.81": {"status": status("", "", "edge1", "10.20.0.81"), "ca": ca("two")},
                        "root@10.20.0.82": {"status": status("", "", "edge1", "10.20.0.82"), "ca": ca("three")}})

    @property
    def state(self):
        return json.loads((self.tmp / "state.json").read_text())

    def set(self, **kw):
        p = self.tmp / "state.json"
        d = json.loads(p.read_text()) if p.exists() else {}
        p.write_text(json.dumps(d | kw))

    def calls(self):
        p = self.tmp / "calls.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []

    def run(self, kind, *opts, cid="lab2", host="root@10.20.0.21", ok=True):
        (self.tmp / "calls.jsonl").unlink(missing_ok=True)
        r = subprocess.run([str(SCRIPT), kind, "--cluster-id", cid, "--pve-host", host, "--app-host", "admin@10.20.0.68",
                            "--base-dir", str(self.base), *opts], capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, PM_FAKE=str(self.tmp), PATH=f"{self.tmp}/bin:{os.environ['PATH']}",
                                    OP_SERVICE_ACCOUNT_TOKEN="ops_fake"))
        assert not (self.tmp / "real").exists(), "a real sudo or scp was called"
        out = r.stdout + r.stderr
        assert SECRET not in out
        assert not any(SECRET in a for c in self.calls() for a in c), "the secret was on a command line"
        assert (r.returncode == 0) is ok, out
        return out

    def changed(self):
        rx = re.compile(r"\b(role|user|acl|token) (add|modify|delete|remove)\b|sudo -n (install|chown|rm|chmod)\b|mktemp|"
                        r"' (install|install-new|chown) /|item (create|delete)")
        return [c for c in self.calls() if rx.search(" ".join(c))]


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


@pytest.mark.parametrize("kind, file", [("read", "token"), ("ops", "ops-token")])
@pytest.mark.parametrize("store", ["file", "onepassword"])
def test_full_run_then_nothing_to_change(world, kind, file, store):
    opts = [] if store == "file" else ["--secret-store", "onepassword", "--vault", "Infra"]
    out = world.run(kind, "--dry-run", *opts)
    assert "would: mint token" in out and world.changed() == [] and not (world.base / "pve/lab2").exists()
    out = world.run(kind, *opts)
    f = world.base / "pve/lab2" / file
    assert f.read_text() == SECRET and oct(f.stat().st_mode)[-3:] == "400"
    assert (world.base / "pve/.records/lab2/cluster-id").read_text() == UUID + "\n"
    assert "PASS" in out
    item = f"overvisor-pve-{'read-token' if kind == 'read' else 'ops-token'}-lab2"
    assert world.state["op"] == ({} if store == "file" else {item: SECRET})
    assert store != "file" or not any(c[0] == "op" for c in world.calls())
    out = world.run(kind, *opts)
    assert "Nothing to change." in out and world.changed() == []


def test_read_prints_the_registry_entry_and_copies_the_ca(world):
    out = world.run("read")
    e = json.loads(out[out.index("{\n"):out.index("\n}") + 2])
    assert e == {"id": "lab2", "name": "lab2", "site": "<fill in>", "endpoints": ["https://10.20.0.21:8006"],
                 "ca": "/run/secrets/pve/lab2/pve-root-ca.pem", "read_token_id": "overvisor@pve!console",
                 "read_token_file": "/run/secrets/pve/lab2/token"}
    assert (world.base / "pve/lab2/pve-root-ca.pem").read_text() == ca("one") + "\n"


def test_ops_roles_and_acls_are_exact_and_drift_is_removed(world):
    world.run("ops")
    s = world.state
    want = {("/vms", "OvervisorOps", 1), ("/storage/local", "OvervisorOps", 1), ("/storage/lvm", "OvervisorOps", 1),
            ("/storage/local", "OvervisorIsoAdmin", 1), ("/sdn/zones/localnetwork", "OvervisorOps", 1),
            ("/mapping", "OvervisorOps", 1), ("/nodes", "OvervisorOps", 1), ("/", "OvervisorCluster", 0)}
    for kind in ("user", "token"):
        assert {(a["path"], a["roleid"], a["propagate"]) for a in s["acls"] if a["type"] == kind} == want
    s["roles"]["OvervisorCluster"] += ",Permissions.Modify"
    s["acls"].append({"path": "/access", "roleid": "PVEAdmin", "type": "user", "ugid": "overvisor-ops@pve", "propagate": 1})
    world.set(**s)
    out = world.run("ops")
    assert "set role OvervisorCluster exactly" in out and "remove ACL /access PVEAdmin" in out
    assert "Permissions.Modify" not in world.state["roles"]["OvervisorCluster"]
    assert not any(a["path"] == "/access" for a in world.state["acls"])


def test_failure_after_minting_removes_the_token(world):
    world.set(fail="write")
    out = world.run("ops", ok=False)
    assert "was removed again" in out and world.state["tokens"]["overvisor-ops@pve"] == {}
    world.set(fail="op create")
    out = world.run("ops", "--secret-store", "onepassword", "--vault", "Infra", ok=False)
    assert "was removed again" in out and world.state["tokens"]["overvisor-ops@pve"] == {}
    world.set(fail="")
    world.run("ops")
    assert (world.base / "pve/lab2/ops-token").read_text() == SECRET


def test_an_unreadable_1password_item_never_remints(world):
    o = ("--secret-store", "onepassword", "--vault", "Infra")
    world.run("ops", *o)
    world.set(op={"overvisor-pve-ops-token-lab2": "[use 'op item get x --reveal' to reveal]"})
    out = world.run("ops", *o, ok=False)
    assert "does not show a token secret" in out and world.changed() == []
    assert world.state["tokens"]["overvisor-ops@pve"] == {"console": 1}


def test_wrong_cluster_is_refused_before_any_change(world):
    world.run("read")
    out = world.run("read", cid="lab3", ok=False)
    assert "is a node of lab2" in out and world.changed() == []
    world.set(hosts={"root@10.20.0.21": {"status": status("other", "ffff"), "ca": ca("x")}})
    out = world.run("read", ok=False)
    assert "is not a node of lab2" in out and world.changed() == []


def test_standalone_nodes_are_told_apart_by_their_ca(world):
    assert "--standalone" in world.run("read", cid="edge", host="root@10.20.0.81", ok=False)
    world.run("read", "--standalone", cid="edge", host="root@10.20.0.81")
    assert re.fullmatch(r"standalone:edge1\nca-sha256:[0-9a-f]{64}\n", (world.base / "pve/.records/edge/cluster-id").read_text())
    assert "Nothing to change." in world.run("read", "--standalone", cid="edge", host="root@10.20.0.81")
    assert "is not a node of edge" in world.run("read", "--standalone", cid="edge", host="root@10.20.0.82", ok=False)
    assert "recorded as edge" in world.run("read", "--standalone", cid="edge2", host="root@10.20.0.81", ok=False)


def test_directories_others_can_write_are_refused(world):
    (world.base / "pve").chmod(0o775)
    out = world.run("read", ok=False)
    assert "only root can write" in out and world.changed() == []


@pytest.mark.parametrize("plant", ["symlink", "fifo", "hardlink"])
def test_a_planted_token_file_is_never_written_through(world, plant):
    world.run("read")
    f, victim = world.base / "pve/lab2/token", world.tmp / "victim"
    victim.write_text("victim")
    f.unlink()
    {"symlink": lambda: f.symlink_to(victim), "fifo": lambda: os.mkfifo(f), "hardlink": lambda: os.link(victim, f)}[plant]()
    out = world.run("read", ok=False)
    assert "is not a regular file with one link" in out and victim.read_text() == "victim" and world.changed() == []


def test_default_cluster_uses_the_single_file_mounts(world):
    d = ("--default-cluster", "lab2", "--default-cluster-uuid", UUID)
    assert "already exists" in world.run("read", *d, ok=False) and world.calls() == []
    out = world.run("ops", *d)
    assert (world.base / "pve/ops-token").read_text() == SECRET and not (world.base / "pve/lab2").exists()
    assert '"ops_token_file": "/run/secrets/pve_ops_token"' in out
    out = world.run("ops", ok=False)   # forgetting --default-cluster must not remint
    assert "--default-cluster lab2" in out
    assert world.state["tokens"]["overvisor-ops@pve"] == {"console": 1}
    assert not any("token" in c[-1] and re.search("token (add|remove)", c[-1]) for c in world.calls())


def test_the_role_for_nodes_only_when_asked_for(world):
    """NET-01 phase 2: Sys.Modify on /nodes, off by default, and gone again after a run without the option."""
    out = world.run("ops")
    assert "OvervisorNode" not in out and "OvervisorNode" not in world.state["roles"] and "node_config" not in out
    assert "would: ACL /nodes OvervisorNode" in world.run("ops", "--node-config", "--dry-run") and "OvervisorNode" not in world.state["roles"]
    out = world.run("ops", "--node-config")
    s = world.state
    assert s["roles"]["OvervisorNode"] == "Sys.Modify" and "PASS" in out and '"node_config": true' in out
    assert "mint token" not in out  # the token stays, and so does the running API
    mine = [a for a in s["acls"] if a["roleid"] == "OvervisorNode"]
    assert {(a["path"], a["type"], a["propagate"]) for a in mine} == {("/nodes", "user", 1), ("/nodes", "token", 1)} and len(mine) == 2
    assert {(a["path"], a["roleid"]) for a in s["acls"]} >= {("/nodes", "OvervisorOps"), ("/", "OvervisorCluster")}
    out = world.run("ops", "--node-config")
    assert "Nothing to change." in out and world.changed() == []
    out = world.run("ops")
    assert "without --node-config this run takes the role OvervisorNode away" in out
    assert "remove ACL /nodes OvervisorNode" in out and not [a for a in world.state["acls"] if a["roleid"] == "OvervisorNode"]


def test_the_role_for_sdn_only_when_asked_for(world):
    """SDN-01 phase 2: SDN.Allocate on /sdn and nothing else, off by default, independent of --node-config, and gone again after a run without the option."""
    out = world.run("ops")
    assert "OvervisorSdn" not in out and "OvervisorSdn" not in world.state["roles"] and "sdn_config" not in out
    assert "would: ACL /sdn OvervisorSdn" in world.run("ops", "--sdn-config", "--dry-run") and "OvervisorSdn" not in world.state["roles"]
    out = world.run("ops", "--sdn-config")
    s = world.state
    assert s["roles"]["OvervisorSdn"] == "SDN.Allocate" and "OvervisorNode" not in s["roles"] and "PASS" in out and '"sdn_config": true' in out and "node_config" not in out and "mint token" not in out
    mine = [a for a in s["acls"] if a["roleid"] == "OvervisorSdn"]
    assert {(a["path"], a["type"], a["propagate"]) for a in mine} == {("/sdn", "user", 1), ("/sdn", "token", 1)} and len(mine) == 2
    out = world.run("ops", "--sdn-config")
    assert "Nothing to change." in out and world.changed() == []
    dry = world.run("ops", "--dry-run")
    assert "does not have any more: SDN.Allocate" in dry and "PASS" in dry and world.changed() == []
    out = world.run("ops", "--node-config")
    assert "without --sdn-config this run takes the role OvervisorSdn away" in out and '"node_config": true' in out
    assert "remove ACL /sdn OvervisorSdn" in out and not [a for a in world.state["acls"] if a["roleid"] == "OvervisorSdn"]


def test_the_options_for_nodes_and_sdn_are_for_ops_only(world):
    assert "is for ops" in world.run("read", "--node-config", ok=False) and "is for ops" in world.run("read", "--sdn-config", ok=False)
    assert world.calls() == []


def test_too_much_privilege_fails(world):
    world.set(extra="VM.Allocate")
    out = world.run("read", ok=False)
    assert "write privileges" in out and not (world.base / "pve/.records/lab2").exists()


@pytest.mark.parametrize("args", [
    ["--cluster-id", "Lab"], ["--cluster-id", "token"], ["--pve-host", "-oProxyCommand=x"], ["--app-host", "x"],
    ["--base-dir", "/etc/x'; id"], ["--base-dir", "/etc/../root"], ["--secret-store", "onepassword"], ["--secret-store", "paper"],
    ["--default-cluster-uuid", "abc"], ["--bogus"]])
def test_bad_arguments_never_reach_a_host(world, args):
    world.run("ops", *args, ok=False)
    assert world.calls() == []


def test_shared_programs_and_roles_equal_the_powershell_scripts():
    sh, ps = SCRIPT.read_text(), (ROOT / "scripts/Set-OvervisorOpsToken.ps1").read_text()
    for a, b in (("RECORD_READ_PY", "RecordReadPy"), ("FILE_INSPECT_PY", "FileInspectPy"), ("FILE_WRITE_PY", "FileWritePy")):
        assert re.search(rf"^{a}='(.*?)'$", sh, re.S | re.M)[1] == re.search(rf"\$script:{b} = @'\n(.*?)\n'@", ps, re.S)[1]
    assert re.search(r"^TRUST_SH='(.*?)'$", sh, re.M)[1] in ps
    for role in ("OvervisorOps", "OvervisorCluster", "OvervisorIsoAdmin"):
        want = re.findall(r"'([\w.]+)'", re.search(rf"^    {role}\s*= @\((.*?)\)$", ps, re.S | re.M)[1])
        assert re.search(rf'\[{role}\]="([^"]*)"', sh)[1].split() == want


# ---- the token that VMs are moved into a cluster with ----

GUESTS = ["VM.Allocate", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk", "VM.Config.HWType",
          "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options"]


def incoming_acls(world, kind="token"):
    return {(a["path"], a["roleid"], a["propagate"]) for a in world.state["acls"]
            if a["type"] == kind and a["ugid"].startswith("overvisor-incoming@pve")}


def plan_of(storages, zones=()):
    return ({("/", "OvervisorIncoming", 0), ("/vms", "OvervisorIncomingGuests", 1)}
            | {(f"/storage/{s}", "OvervisorIncomingStorage", 1) for s in storages}
            | {(f"/sdn/zones/{z}", "OvervisorIncomingNet", 1) for z in ("localnetwork", *zones)})


@pytest.mark.parametrize("store", ["file", "onepassword"])
def test_incoming_dry_run_then_full_run_then_nothing_to_change(world, store):
    opts = ["--storage", "lvm"] + ([] if store == "file" else ["--secret-store", "onepassword", "--vault", "Infra"])
    out = world.run("incoming", "--dry-run", *opts)
    assert "would: mint token overvisor-incoming@pve!move" in out and world.changed() == [] and not (world.base / "pve/lab2").exists()
    out = world.run("incoming", *opts)
    s = world.state
    assert {r: sorted(p.split(",")) for r, p in s["roles"].items() if r != "PVEAuditor"} == {
        "OvervisorIncoming": ["Sys.Audit", "Sys.Incoming"], "OvervisorIncomingGuests": GUESTS,
        "OvervisorIncomingStorage": ["Datastore.AllocateSpace"], "OvervisorIncomingNet": ["SDN.Use"]}
    assert "overvisor-incoming@pve" in s["users"] and s["tokens"]["overvisor-incoming@pve"] == {"move": 1}
    assert incoming_acls(world) == incoming_acls(world, "user") == plan_of(["lvm"])
    f = world.base / "pve/lab2/incoming-token"
    assert f.read_text() == SECRET and oct(f.stat().st_mode)[-3:] == "400"
    assert any(c[-1].endswith(f"install-new {f} 10098 10098 0400'") or f"{f} 10098 10098 0400" in c[-1] for c in world.calls())
    assert not (world.base / "pve/lab2/pve-root-ca.pem").exists()
    assert "PASS: 13 privileges" in out
    assert '"incoming_token_id": "overvisor-incoming@pve!move",\n  "incoming_token_file": "/run/secrets/pve/lab2/incoming-token"' in out
    assert world.state["op"] == ({} if store == "file" else {"overvisor-pve-incoming-token-lab2": SECRET})
    out = world.run("incoming", *opts)
    assert "Nothing to change." in out and world.changed() == []


def test_incoming_prints_what_the_registry_accepts(world):
    from app.clusters import parse_registry
    out = world.run("incoming", "--storage", "lvm")
    lines = out[out.index('  "incoming_token_id"'):].split("\n")[:2]
    e = {"id": "lab2", "endpoints": ["https://10.20.0.21:8006"], "ca": "/a", "read_token_id": "overvisor@pve!console", "read_token_file": "/b",
         **json.loads("{" + "".join(lines) + "}")}
    assert parse_registry(json.dumps([e]))[0].incoming_token_id == "overvisor-incoming@pve!move"


def test_incoming_takes_away_what_the_run_does_not_name(world):
    world.set(more=[{"storage": "vmdata", "content": "images"}])
    world.run("incoming", "--storage", "lvm", "--storage", "vmdata", "--zone", "zonea", "--zone", "zoneb")
    assert incoming_acls(world) == plan_of(["lvm", "vmdata"], ["zonea", "zoneb"])
    s = world.state
    s["roles"]["OvervisorIncomingGuests"] += ",VM.PowerMgmt"
    for kind, who in (("user", "overvisor-incoming@pve"), ("token", "overvisor-incoming@pve!move")):
        s["acls"].append({"path": "/", "roleid": "PVEAuditor", "type": kind, "ugid": who, "propagate": 1})
    world.set(**s)
    less = ("--storage", "lvm", "--zone", "zonea", "--zone", "localnetwork")
    dry = world.run("incoming", "--dry-run", *less)
    assert "after a real run the token does not have any more: Datastore.AllocateSpace on /storage/vmdata" in dry and world.changed() == []
    out = world.run("incoming", *less)
    assert "set role OvervisorIncomingGuests exactly" in out and "remove ACL / PVEAuditor" in out
    assert "remove ACL /storage/vmdata OvervisorIncomingStorage" in out and "no disk can be moved there any more" in out
    assert "remove ACL /sdn/zones/zoneb OvervisorIncomingNet" in out and "no network card can be moved there any more" in out
    assert "PASS" in out and "mint token" not in out
    assert incoming_acls(world) == incoming_acls(world, "user") == plan_of(["lvm"], ["zonea"])
    assert "VM.PowerMgmt" not in world.state["roles"]["OvervisorIncomingGuests"]


def test_incoming_leaves_the_other_identities_alone(world):
    world.run("read")
    world.run("ops")
    others = [a for a in world.state["acls"]]
    world.run("incoming", "--storage", "lvm")
    assert [a for a in world.state["acls"] if not a["ugid"].startswith("overvisor-incoming@")] == others
    assert "Nothing to change." in world.run("ops") and "Nothing to change." in world.run("read")


def test_incoming_fails_on_any_other_right(world):
    world.set(extra="VM.PowerMgmt")
    out = world.run("incoming", "--storage", "lvm", ok=False)
    assert "not expected: VM.PowerMgmt on /" in out and not (world.base / "pve/.records/lab2").exists()
    # a right that another path may have is not allowed on this one
    world.set(extra="VM.Allocate")
    assert "not expected: VM.Allocate on /" in world.run("incoming", "--storage", "lvm", ok=False)


def test_incoming_failure_after_minting_removes_the_token(world):
    world.set(fail="write")
    out = world.run("incoming", "--storage", "lvm", ok=False)
    assert "was removed again" in out and world.state["tokens"]["overvisor-incoming@pve"] == {}


@pytest.mark.parametrize("opts, why", [
    (("--storage", "nope"), "has no storage nope"), (("--storage", "local"), "does not take disks"),
    (("--storage", "lvm", "--zone", "nope"), "has no SDN zone nope")])
def test_incoming_refuses_what_the_cluster_does_not_have(world, opts, why):
    out = world.run("incoming", *opts, ok=False)
    assert why in out and world.changed() == []


@pytest.mark.parametrize("kind, opts, why", [
    ("incoming", (), "--storage is required"), ("incoming", ("--storage", "a b"), "is not a storage name"),
    ("incoming", ("--storage", "lvm,san"), "is not a storage name"), ("incoming", ("--storage", "lvm", "--zone", "../x"), "is not a zone name"),
    ("incoming", ("--storage", "lvm", "--node-config"), "is for ops"), ("incoming", ("--storage", "lvm", "--force"), "--force is for read"),
    ("incoming", ("--storage", "lvm", "--rotate"), "is for pbs"), ("read", ("--storage", "lvm"), "is for incoming"),
    ("ops", ("--zone", "zonea"), "is for incoming")])
def test_incoming_options_are_checked_before_any_host(world, kind, opts, why):
    assert why in world.run(kind, *opts, ok=False) and world.calls() == []


def test_incoming_on_the_default_cluster_makes_no_directory(world):
    d = ("--default-cluster", "lab2", "--default-cluster-uuid", UUID)
    world.run("ops", *d)
    out = world.run("incoming", *d, "--storage", "lvm")
    assert (world.base / "pve/incoming-token").read_text() == SECRET and not (world.base / "pve/lab2").exists()
    assert '"incoming_token_file": "/run/secrets/pve/incoming-token"' in out
    assert "--default-cluster lab2" in world.run("ops", ok=False)   # still refused, not reminted


def test_a_run_asks_1password_once(world):
    o = ("--secret-store", "onepassword", "--vault", "Infra")
    ops = lambda: [c[1:3] for c in world.calls() if c[0] == "op"]  # noqa: E731
    world.run("ops", "--dry-run", *o)
    assert ops() == []
    world.run("ops", *o)
    assert ops() == [["item", "create"]]
    assert "Nothing to change." in world.run("ops", *o) and ops() == [["item", "get"]]
    world.set(op={})
    world.run("ops", *o)
    assert ops() == [["item", "get"], ["item", "create"]] and list(world.state["op"].values()) == [SECRET]


def test_a_dismissed_1password_prompt_never_remints(world):
    o = ("--secret-store", "onepassword", "--vault", "Infra")
    world.run("ops", *o)
    world.set(fail="op prompt")
    out = world.run("ops", *o, ok=False)
    assert "prompt dismissed" in out and "the token was not touched" in out and world.changed() == []
    assert world.state["tokens"]["overvisor-ops@pve"] == {"console": 1}


def _fake_op(world, old, new):
    op = world.tmp / "bin/op"
    text = op.read_text()
    assert text.count(old) == 1
    op.write_text(text.replace(old, new))


OP_STORE = ("--secret-store", "onepassword", "--vault", "Infra")
OP_ITEM = "overvisor-pve-ops-token-lab2"


def test_a_first_run_says_that_an_older_1password_item_has_to_be_archived_first(world):
    """It asks 1Password once, so it cannot know of one; 1Password takes a second item with the same title. Said before the token is made."""
    world.set(op={OP_ITEM: "00000000-0000-0000-0000-000000000000"})
    said = f"whether Infra has an item {OP_ITEM} already. If one is left from an earlier installation, archive it first"
    assert said in world.run("ops", "--dry-run", *OP_STORE) and world.changed() == []
    out = world.run("ops", *OP_STORE)
    assert out.index(said) < out.index("storing item") and [c[1:3] for c in world.calls() if c[0] == "op"] == [["item", "create"]]
    assert said not in world.run("ops", *OP_STORE)
    assert "archive one with the same title first" in (ROOT / "docs/DEPLOY.md").read_text()


def test_the_new_1password_item_is_checked_also_when_create_conceals_without_reveal(world):
    _fake_op(world, 'out(item(S["op"][i["title"]]))', 'out(item(S["op"][i["title"]] if "--reveal" in args else "[concealed]"))')
    assert "holds the token (sha256 matches)" in world.run("ops", *OP_STORE).partition("storing item")[2]
    assert world.state["op"] == {OP_ITEM: SECRET} and world.state["tokens"]["overvisor-ops@pve"] == {"console": 1}


def test_a_1password_answer_without_the_secret_keeps_the_token_and_another_secret_does_not(world):
    shown = 'out(item(S["op"][i["title"]]))'
    _fake_op(world, shown, 'out(item("[concealed]"))')
    out = world.run("ops", *OP_STORE)
    assert "could not be compared" in out and hashlib.sha256(SECRET.encode()).hexdigest() in out and f"op item get '{OP_ITEM}' --vault 'Infra'" in out
    assert "sha256 matches" not in out.partition("storing item")[2] and SECRET not in out
    assert world.state["tokens"]["overvisor-ops@pve"] == {"console": 1}
    _fake_op(world, 'out(item("[concealed]"))', 'out(item("11111111-1111-1111-1111-111111111111"))')
    world.set(op={})  # so the next run makes a new token
    out = world.run("ops", *OP_STORE, ok=False)
    assert "sha256 differs" in out and world.state["tokens"]["overvisor-ops@pve"] == {}
