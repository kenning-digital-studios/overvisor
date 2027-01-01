# SPDX-License-Identifier: AGPL-3.0-or-later
"""The identity on a backup server: scripts/overvisor-token.sh pbs and scripts/New-OvervisorPbsToken.ps1.

Every test runs both scripts with the same options against the same fakes: the same steps, names, files and refusals.

`ssh` and `op` on PATH are fakes, as in test_token_sh.py. The backup server is a small state machine in a JSON file that
prints what proxmox-backup-manager prints; the docker host's commands run for real under /bin/sh in a temp directory
given as --base-dir ("root" and uid 10098 are both this uid, mapped on the way in and back on the way out). No real
host, no real sudo.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "overvisor-token.sh"
PS1 = ROOT / "scripts" / "New-OvervisorPbsToken.ps1"
DOC = ROOT / "docs" / "PBS-PRIVILEGES.md"
SECRETS = ["00000000-fa4e-4000-8000-00000000000%d" % i for i in range(1, 6)]
USER, TOKEN = "overvisor@pbs", "overvisor@pbs!console"
OP = ("--secret-store", "onepassword", "--vault", "Infra")

FAKE = r'''#!@PY@
import json, os, re, shlex, subprocess, sys
W = os.environ["PM_FAKE"]
S = json.load(open(W + "/state.json"))
me, args = os.path.basename(sys.argv[0]), sys.argv[1:]
def save(): json.dump(S, open(W + "/state.json", "w"))
def out(x): print(x if isinstance(x, str) else json.dumps(x)); save(); sys.exit(0)
with open(W + "/calls.jsonl", "a") as f: f.write(json.dumps([me] + args) + "\n")
if me == "op":
    if args[:2] == ["vault", "get"]: out({"id": "v"})
    item = lambda v: {"id": "i", "fields": [{"id": "username", "value": "u"}, {"id": "credential", "label": "credential", "value": v}]}
    if S["fail"] == "op prompt": sys.exit("[ERROR] authorization prompt dismissed, please try again")
    if args[:2] == ["item", "get"]:
        if args[2] not in S["op"]: sys.exit('[ERROR] "%s" isn\'t an item in the "Infra" vault. Specify the item with its UUID, name, or domain.' % args[2])
        assert args[3:5] == ["--vault", "Infra"] and args[5:] in [["--format", "json", "--reveal"], ["--format", "json"], ["--fields", "label=credential", "--reveal"]], args
        v = S["op"][args[2]]
        out(v if "--fields" in args else item(v if "--reveal" in args else "[use 'op item get i --reveal' to reveal]"))
    if args[:2] == ["item", "create"]:
        if S["fail"] == "op create": sys.exit("not signed in")
        i = json.load(sys.stdin)
        S["op"][i["title"]] = next(f["value"] for f in i["fields"] if f["id"] == "credential")
        S["op_notes"] = json.dumps([f for f in i["fields"] if f["id"] != "credential"])
        out(item(S["op"][i["title"]]))
    if args[:2] == ["item", "delete"]: S["op"].pop(args[2]); out("")
    sys.exit("fake op: " + " ".join(args))
assert args[:4] == ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15"] and len(args) == 6, args
target, cmd = args[4], args[5]
if target == "admin@10.20.0.68":
    assert cmd.startswith("sudo -n ")
    if S["fail"] == "write" and "import base64" in cmd and cmd.endswith("/token 10098 10098 0400"): sys.exit("disk full")
    uid, gid = str(os.getuid()), str(os.getgid())
    c = re.sub(r"\bsudo -n ", "", cmd)
    asked = re.search(r"' (?:install|install-new|chown) (\S+) (\d+) (\d+) 0[0-7]+$", c)
    if asked:
        f = asked[1]
        if os.path.isfile(f) and not os.path.islink(f): os.chmod(f, 0o600)   # root may write a 0400 file
        c = c[:asked.start(2)] + uid + " " + gid + c[asked.end(3):]
    c = re.sub(r"^install -d -o 0 -g 0 ", "install -d ", c)
    r = subprocess.run(["timeout", "20", "/bin/sh", "-c", c], stdin=sys.stdin, capture_output=True, text=True)
    o = r.stdout
    if asked: o = re.sub("^%s:%s:" % (uid, gid), "%s:%s:" % asked.groups()[1:], o)
    elif "for d in" in c: o = o.replace(" %s:" % uid, " 0:")
    elif "h.hexdigest())" in c: o = re.sub("^%s:%s:" % (uid, gid), "0:0:" if c.endswith(".pem") else "10098:10098:", o)
    sys.stdout.write(o); sys.stderr.write(r.stderr); sys.exit(r.returncode)
h = S["hosts"].get(target) or sys.exit("no such host")
w = shlex.split(cmd)
if w == ["cat", "/etc/proxmox-backup/proxy.pem"]: out(h["cert"].rstrip("\n"))
assert w.pop(0) == "proxmox-backup-manager", cmd
js = w[-2:] == ["--output-format", "json"]
if js: w = w[:-2]
k = " ".join(w)
def opt(n): return w[w.index(n) + 1] if n in w else None
if k == "versions": out("Package               Version  Extra Info\nproxmox-backup-server %s running version: 4.2.16" % h["version"])
if js and k == "datastore list": out([{"name": n, "path": "/x/" + n} for n in h["stores"]])
if js and w[:2] == ["sync-job", "list"]:
    every = opt("--sync-direction") == "all"
    out([j for j in h["jobs"] if every or j.get("sync-direction", "pull") == "pull"])
if js and k == "user list": out([{"userid": "root@pam"}] + [dict(userid=u, **x) for u, x in h["users"].items()])
if js and k == "acl list": out(h["acls"])
if js and w[:2] == ["user", "list-tokens"]:
    if w[2] not in h["users"]: sys.exit("no such user")
    if S["minted"] > 1 and S.get("undo") == "none": sys.exit("connection lost")
    if S["minted"] > 1 and S.get("undo") == "empty": out("")
    out([{"token-name": t, "tokenid": w[2] + "!" + t} for t in h["tokens"]])
if js and w[:2] == ["user", "permissions"]:
    p, user = {}, w[2].split("!")[0]
    privs = {"DatastoreAudit": "Datastore.Audit", "RemoteAudit": "Remote.Audit", "Admin": "Datastore.Modify"}
    has = lambda who, a: any(x["ugid"] == who and x["path"] == a["path"] and x["roleid"] == a["roleid"] for x in h["acls"])
    for a in h["acls"]:
        if has(user, a) and has(w[2], a): p.setdefault(a["path"], {})[privs[a["roleid"]]] = a["propagate"]
    if S["extra"]: p.setdefault("/system", {})[S["extra"]] = True
    out(p)
assert not js, "no --output-format for " + k
if w[:2] == ["user", "create"]: h["users"][w[2]] = {}; out("")
if w[:2] == ["user", "generate-token"]:
    if S["fail"] == "token add": sys.exit("boom")
    if w[2] not in h["users"] or w[3] in h["tokens"]: sys.exit("token '%s' for user '%s' already exists." % (w[3], w[2]))
    h["tokens"].append(w[3]); S["minted"] += 1
    v = "garbage" if S["fail"] == "token answer" else "00000000-fa4e-4000-8000-00000000000%d" % S["minted"]
    out("Result: " + json.dumps({"tokenid": w[2] + "!" + w[3], "value": v}, indent=2))
if w[:2] == ["user", "delete-token"]:
    if w[3] not in h["tokens"]: sys.exit("token does not exist")
    if S["minted"] > 1 and S.get("undo"): sys.exit("connection lost")
    h["tokens"].remove(w[3])
    if not h.get("old"): h["acls"] = [a for a in h["acls"] if a["ugid"] != w[2] + "!" + w[3]]
    out("")
if w[:2] == ["user", "remove"]:   # as PBS: the user's own ACL lines stay
    del h["users"][w[2]]; h["tokens"] = []; out("")
if w[:2] == ["acl", "update"]:
    who = opt("--auth-id")
    a = {"path": w[2], "roleid": w[3], "ugid": who, "ugid_type": "user"}
    rest = [x for x in h["acls"] if {i: x[i] for i in a} != a]
    if opt("--delete") == "true": h["acls"] = rest; out("")
    if who.split("!")[0] not in h["users"] or ("!" in who and who.split("!")[1] not in h["tokens"]): sys.exit("no such user or API token")
    h["acls"] = rest + [dict(a, propagate=opt("--propagate") == "true")]; out("")
sys.exit("fake pbs: " + k)
'''


def make_cert(cn="pbs-a.acme.example", dns=("localhost", "pbs-a", "pbs-a.acme.example"), days=(-10, 3650), issuer=None):
    """What the backup server makes for itself: names of the host, and loopback."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = lambda n: x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Proxmox Backup Server"),
                                x509.NameAttribute(NameOID.COMMON_NAME, n)])
    now = dt.datetime.now(dt.UTC)
    sans = [x509.IPAddress(ipaddress.ip_address(a)) for a in ("127.0.0.1", "::1")] + [x509.DNSName(d) for d in dns]
    return (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(issuer or cn)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now + dt.timedelta(days=days[0]))
            .not_valid_after(now + dt.timedelta(days=days[1])).add_extension(x509.SubjectAlternativeName(sans), False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


CERTS = {"a": make_cert(), "b": make_cert("pbs-b.acme.example", ("localhost", "pbs-b", "pbs-b.acme.example"))}
JOBS = [{"id": "vault-to-s3", "store": "copy-s3", "remote-store": "vault"},
        {"id": "pull-far", "store": "vault", "remote": "far-away", "remote-store": "attic"},
        {"id": "push-out", "store": "vault", "remote": "out-there", "remote-store": "attic", "sync-direction": "push"}]


PS_NAMES = {"--server-id": "-ServerId", "--pbs-host": "-PbsHost", "--app-host": "-AppHost", "--base-dir": "-BaseDir",
            "--datastore": "-Datastore", "--secret-store": "-SecretStore", "--vault": "-Vault", "--dry-run": "-DryRun",
            "--rotate": "-Rotate", "--remove": "-Remove", "--cluster-id": "-ClusterId", "--force": "-Force", "--bogus": "-Bogus"}


def command(kind: str, opts: list[str]) -> list[str]:
    """The command line of one of the two scripts, from bash options."""
    if kind == "sh":
        return [str(SCRIPT), "pbs", *opts]
    given = dict.fromkeys(o for o in opts if o in PS_NAMES)
    for name in given:   # PowerShell takes a parameter once: the last value, as in bash; datastores as one list
        at = [i for i, o in enumerate(opts) if o == name]
        values = [opts[i + 1] for i in at if i + 1 < len(opts) and opts[i + 1] not in PS_NAMES]
        values = ["OnePassword" if v == "onepassword" else v for v in values]
        given[name] = (",".join(values) if name == "--datastore" else values[-1]) if values else None
    words = [w for n, v in given.items() for w in ([PS_NAMES[n]] if v is None else [f"{PS_NAMES[n]}:{v}"])]
    return ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(PS1), *words]


def as_bash(out: str) -> str:
    """PowerShell's error frame ("  12 |  throw …", "     | the message, wrapped") as plain text, its options as bash's."""
    out = re.sub(r"\n\s+\|\s", " ", re.sub(r"\x1b\[[0-9;]*m", "", out))
    return re.sub(r"(?<![\w-])-(Rotate|Remove)\b", lambda m: "--" + m[1].lower(), out)


class World:
    def __init__(self, tmp: Path, kind: str):
        self.kind = kind
        self.tmp, self.base = tmp, tmp / "etc" / "pm"
        self.base.mkdir(parents=True)
        self.base.chmod(0o755)
        self.dir = self.base / "pbs" / "pbs-a"
        (tmp / "bin").mkdir()
        for c in ("ssh", "op"):
            (tmp / "bin" / c).write_text(FAKE.replace("@PY@", sys.executable))
        for c in ("sudo", "scp"):   # must never run
            (tmp / "bin" / c).write_text(f"#!/bin/sh\necho {c} >> {tmp}/real\nexit 97\n")
        for p in (tmp / "bin").iterdir():
            p.chmod(0o755)
        host = lambda c, stores, jobs: {"version": "4.2.16-3", "cert": CERTS[c], "stores": stores, "jobs": jobs,
                                        "users": {}, "tokens": [], "acls": []}
        self.save({"op": {}, "op_notes": "", "fail": "", "extra": "", "minted": 0,
                   "hosts": {"root@10.20.0.44": host("a", ["vault", "copy-s3"], JOBS),
                             "root@10.20.0.45": host("b", ["vault"], [])}})

    def save(self, d):
        (self.tmp / "state.json").write_text(json.dumps(d))

    @property
    def state(self):
        return json.loads((self.tmp / "state.json").read_text())

    @property
    def pbs(self):
        return self.state["hosts"]["root@10.20.0.44"]

    def set(self, **kw):
        self.save(self.state | kw)

    def set_pbs(self, **kw):
        s = self.state
        s["hosts"]["root@10.20.0.44"].update(kw)
        self.save(s)

    def calls(self):
        p = self.tmp / "calls.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []

    def run(self, *opts, sid="pbs-a", host="root@10.20.0.44", ok=True):
        (self.tmp / "calls.jsonl").unlink(missing_ok=True)
        r = subprocess.run(command(self.kind, ["--server-id", sid, "--pbs-host", host, "--app-host", "admin@10.20.0.68",
                                               "--base-dir", str(self.base), *opts]), capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, PM_FAKE=str(self.tmp), PATH=f"{self.tmp}/bin:{os.environ['PATH']}",
                                    OP_SERVICE_ACCOUNT_TOKEN="ops_fake", NO_COLOR="1", COLUMNS="4000"))
        assert not (self.tmp / "real").exists(), "a real sudo or scp was called"
        out = r.stdout + r.stderr if self.kind == "sh" else as_bash(r.stdout + r.stderr)
        for s in SECRETS:
            assert s not in out
            assert not any(s in a for c in self.calls() for a in c), "the secret was on a command line"
            assert s not in self.state["op_notes"]
        assert (r.returncode == 0) is ok, out
        return out

    def changed(self):
        rx = re.compile(r"proxmox-backup-manager (user (create|remove|generate-token|delete-token)|acl update)|"
                        r"sudo -n (install|chown|rm|chmod)\b|' (install|install-new|chown) /|item (create|delete)")
        return [c for c in self.calls() if rx.search(" ".join(c))]

    def acls(self, who):
        return {(a["path"], a["roleid"], a["propagate"]) for a in self.pbs["acls"] if a["ugid"] == who}


@pytest.fixture(params=["sh", "ps1"])
def world(tmp_path, request):
    if request.param == "ps1" and not shutil.which("pwsh"):
        if os.environ.get("PM_SKIP_PESTER") == "1":
            pytest.skip("PM_SKIP_PESTER=1: the PowerShell script is NOT tested (no pwsh)")
        pytest.fail("pwsh is not on PATH (docs in test_pester_scripts.py), or set PM_SKIP_PESTER=1")
    return World(tmp_path, request.param)


def api_accepts(entries):
    """The API starts with these entries (app/site.py). Without that parser there is nothing to ask."""
    from app import site
    if hasattr(site, "parse_backup_servers"):
        assert len(site.parse_backup_servers(entries)) == len(entries)


PLAN = {("/datastore/vault", "DatastoreAudit", True), ("/datastore/copy-s3", "DatastoreAudit", True),
        ("/remote/far-away", "RemoteAudit", True), ("/remote/out-there", "RemoteAudit", True)}


@pytest.mark.parametrize("opts", [(), OP])
def test_dry_run_full_run_then_nothing_to_change(world, opts):
    before = world.state
    out = world.run("--dry-run", *opts)
    assert "would: create token" in out and world.changed() == [] and world.state == before
    assert not (world.base / "pbs").exists()
    out = world.run(*opts)
    token, cert = world.dir / "token", world.dir / "cert.pem"
    assert token.read_text() == SECRETS[0] and cert.read_text() == CERTS["a"]
    assert [oct(p.stat().st_mode)[-3:] for p in (token, cert, world.dir, world.dir.parent)] == ["400", "444", "755", "755"]
    # the token has what both it and its user have, so both need every line
    assert world.acls(USER) == world.acls(TOKEN) == PLAN
    assert "PASS: 4 privileges" in out
    assert world.state["op"] == ({"overvisor-pbs-token-pbs-a": SECRETS[0]} if opts else {})
    assert opts or not any(c[0] == "op" for c in world.calls())
    out = world.run(*opts)
    assert "Nothing to change." in out and world.changed() == []


def test_owners_asked_for(world):
    world.run()
    asked = [c[-1].rsplit("' ", 1)[1] for c in world.calls() if "import base64" in c[-1]]
    assert asked == [f"install-new {world.dir}/cert.pem 0 0 0444", f"install-new {world.dir}/token 10098 10098 0400"]
    assert [c[-1] for c in world.calls() if "install -d" in c[-1]] == \
        [f"sudo -n install -d -o 0 -g 0 -m 0755 {d}" for d in (world.dir.parent, world.dir)]


def test_prints_the_site_json_entry(world):
    out = world.run()
    e = json.loads(out[out.index("{\n"):out.index("\n}") + 2])
    assert e == {"id": "pbs-a", "name": "pbs-a", "endpoint": "https://10.20.0.44:8007", "tls_name": "pbs-a.acme.example",
                 "cert": "/run/secrets/pbs/pbs-a/cert.pem", "token_id": TOKEN,
                 "token_file": "/run/secrets/pbs/pbs-a/token", "addresses": []}
    assert "endpoint: put" not in out
    api_accepts([e])
    assert "pvesm status" in out and f"OVERVISOR_PBS_SECRETS_DIR={world.base}/pbs" in out


def test_a_host_name_leaves_the_address_to_fill_in_and_says_so(world):
    s = world.state
    s["hosts"]["root@pbs-a.acme.example"] = s["hosts"]["root@10.20.0.44"]
    world.save(s)
    out = world.run("--dry-run", host="root@pbs-a.acme.example")
    assert '"https://<its IP address>:8007"' in out and "put the backup server's IP address in" in out


def test_only_the_datastores_named_and_drift_is_removed(world):
    world.run()
    h = world.pbs
    for who in (USER, TOKEN):
        h["acls"].append({"path": "/", "roleid": "Admin", "ugid": who, "ugid_type": "user", "propagate": True})
    h["acls"].append({"path": "/", "roleid": "Admin", "ugid": "other@pbs", "ugid_type": "user", "propagate": True})
    world.set_pbs(**h)
    out = world.run("--datastore", "vault")
    assert world.acls(USER) == world.acls(TOKEN) == {p for p in PLAN if p[0] != "/datastore/copy-s3"}
    assert len(world.acls("other@pbs")) == 1
    assert "sync job vault-to-s3 also uses datastore copy-s3" in out
    assert "no datastore attic" in world.run("--datastore", "attic", ok=False) and world.changed() == []


def test_a_role_whose_name_is_the_beginning_of_a_planned_one_is_removed(world):
    """The permissions are compared as a whole, not by how a line of the plan begins."""
    world.run()
    h = world.pbs
    for who in (USER, TOKEN):
        h["acls"].append({"path": "/datastore/vault", "roleid": "Datastore", "ugid": who, "ugid_type": "user", "propagate": True})
    world.set_pbs(**h)
    out = world.run()
    assert out.count("remove ACL /datastore/vault Datastore for") == 2
    assert world.acls(USER) == world.acls(TOKEN) == PLAN


def test_an_existing_token_is_touched_only_with_rotate(world):
    world.run()
    assert "Nothing to change" in world.run()
    (world.dir / "token").unlink()
    out = world.run(ok=False)
    assert "run again with --rotate" in out and world.changed() == []
    out = world.run("--rotate", "--dry-run")
    assert "would: replace token" in out and "would: ACL /datastore/vault DatastoreAudit for token" in out and world.changed() == []
    world.run("--rotate")
    assert (world.dir / "token").read_text() == SECRETS[1] and world.acls(TOKEN) == PLAN
    ino = (world.dir / "token").stat().st_ino
    world.run("--rotate")
    assert (world.dir / "token").read_text() == SECRETS[2] and (world.dir / "token").stat().st_ino == ino


def test_a_1password_item_that_differs_is_not_silently_replaced(world):
    world.run(*OP)
    world.set(op={"overvisor-pbs-token-pbs-a": SECRETS[4]})
    assert "holds another secret" in world.run(*OP, ok=False) and world.changed() == []
    world.run(*OP, "--rotate")
    assert world.state["op"] == {"overvisor-pbs-token-pbs-a": SECRETS[1]}


@pytest.mark.parametrize("fail", ["write", "op create", "token answer"])
def test_failure_after_minting_removes_the_token(world, fail):
    world.set(fail=fail)
    out = world.run(*OP, ok=False)
    assert "was removed again" in out and world.pbs["tokens"] == []
    world.set(fail="")
    (world.dir / "token").unlink(missing_ok=True)
    world.run(*OP)
    assert world.pbs["tokens"] == ["console"]


@pytest.mark.parametrize("fail, why", [("write", "was removed again"), ("token add", "before there was a new token")])
def test_a_failed_rotation_says_that_the_server_cannot_be_read(world, fail, why):
    world.run()
    world.set(fail=fail)
    out = world.run("--rotate", ok=False)
    assert why in out and "The old token was deleted: overvisor cannot read pbs-a until this script succeeds" in out
    assert "it may be gone" not in out  # that it is gone is known
    assert world.pbs["tokens"] == [] and "could NOT be removed" not in out


@pytest.mark.parametrize("gone, answers", [(True, True), (True, False), (False, True), (False, False)])
def test_a_rotation_whose_deletion_failed_says_what_is_known(world, gone, answers):
    """Deleted, and the answer was lost: that is said when the backup server confirms it, and otherwise that it may be so."""
    world.run()
    ssh = world.tmp / "bin/ssh"
    text, deletes = ssh.read_text(), '    h["tokens"].remove(w[3])\n'
    text = text.replace(deletes, (deletes if gone else "") + '    S["cut"] = True; save(); sys.exit("connection lost")\n')
    if not answers:
        text = text.replace('h = S["hosts"]', 'if S.get("cut"): sys.exit("connection refused")\nh = S["hosts"]')
    ssh.write_text(text)
    out = world.run("--rotate", ok=False)
    assert world.pbs["tokens"] == ([] if gone else ["console"]) and "could NOT be removed" not in out
    known = "The old token was deleted: overvisor cannot read pbs-a until this script succeeds"
    maybe = "it may be gone: then overvisor cannot read pbs-a until this script succeeds. Run it again with --rotate"
    assert ((known in out), (maybe in out)) == ((True, False) if gone and answers else (False, True)), out[-600:]
    assert (world.dir / "token").read_text() == SECRETS[0]


def test_a_rotation_interrupted_while_the_old_token_is_deleted(tmp_path):
    """Ctrl-C or a closed terminal at that moment (bash; PowerShell has one `finally` for both)."""
    world = World(tmp_path, "sh")
    world.run()
    ssh = world.tmp / "bin/ssh"
    text, deletes = ssh.read_text(), '    h["tokens"].remove(w[3])\n'
    ssh.write_text(text.replace(deletes, deletes + "    save(); os.kill(os.getppid(), 15); sys.exit(0)\n"))
    assert "The old token was deleted: overvisor cannot read pbs-a until" in world.run("--rotate", ok=False)


def test_a_first_token_that_was_never_made_lost_nothing(world):
    world.set(fail="token add")
    out = world.run(ok=False)
    assert "before there was a new token" in out and "cannot read pbs-a" not in out and "could NOT" not in out


@pytest.mark.parametrize("answer", ["there", "none", "empty"])
def test_a_token_that_may_still_exist_is_named(world, answer):
    """The new token is there, and deleting it fails; or the backup server does not answer any more."""
    world.run()
    world.set(fail="write", undo=answer)
    out = world.run("--rotate", ok=False)
    assert "could NOT be removed" in out and "user delete-token overvisor@pbs console" in out and "cannot read pbs-a until" in out


@pytest.mark.parametrize("old", [False, True])
def test_remove_leaves_nothing_behind(world, old):
    """The backup server keeps a removed user's own ACL lines (an older one also a removed token's)."""
    world.run()
    world.set_pbs(old=old)
    out = world.run("--remove", "--dry-run")
    assert "would: delete user" in out and world.changed() == []
    out = world.run("--remove")
    h = world.pbs
    assert (h["users"], h["tokens"], h["acls"]) == ({}, [], []) and "nothing of overvisor@pbs is left" in out
    assert "sudo rm -r" in out and (world.dir / "token").exists()   # the docker host's files are named, not deleted
    assert "Nothing to change." in world.run("--remove")


def test_remove_refuses_when_the_user_has_other_tokens(world):
    world.run()
    world.set_pbs(tokens=["console", "other"])
    assert "has other tokens too (other)" in world.run("--remove", ok=False) and world.changed() == []


def test_another_backup_server_is_refused(world):
    world.run()
    out = world.run(host="root@10.20.0.45", ok=False)   # the wrong host for this id
    assert "Is it another backup server?" in out and world.changed() == []
    out = world.run(sid="pbs-b", ok=False)               # the wrong id for this host
    assert "set up as pbs-a" in out and world.changed() == []
    for o in ("--rotate", "--remove"):
        assert "holds another certificate" in world.run(o, host="root@10.20.0.45", ok=False) and world.changed() == []
    world.run(sid="pbs-b", host="root@10.20.0.45")
    assert (world.base / "pbs/pbs-b/token").read_text() == SECRETS[1]


def test_a_renewed_certificate_is_replaced(world):
    world.run()
    new = make_cert()
    world.set_pbs(cert=new)
    out = world.run()
    assert "Go on only if it was renewed" in out and (world.dir / "cert.pem").read_text() == new
    assert (world.dir / "token").read_text() == SECRETS[0]


@pytest.mark.parametrize("cert, why", [
    (make_cert(days=(-20, -1)), "expired on"), (make_cert(days=(2, 20)), "valid only from"),
    (make_cert("localhost", ("localhost",)), "without a host name"), (make_cert("x", ("*.acme.example",)), "without a host name"),
    ("nothing", "no certificate"), ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "cannot be read")])
def test_a_certificate_that_cannot_be_pinned_stops_the_run(world, cert, why):
    world.set_pbs(cert=cert)
    assert why in world.run(ok=False) and world.changed() == []


@pytest.mark.parametrize("cert, why", [
    (make_cert(days=(-20, -1)), "expired on"), (make_cert(days=(2, 20)), "valid only from"),
    (make_cert("localhost", ("localhost",)), "without a host name")])
def test_remove_only_warns_about_a_certificate_that_cannot_be_used(world, cert, why):
    world.run()
    (world.dir / "cert.pem").unlink()
    world.set_pbs(cert=cert)
    out = world.run("--remove")
    assert why in out and "run this script again" not in out and world.pbs["users"] == {}


def test_remove_still_needs_to_know_the_server(world):
    """Another certificate, even an expired one, or none at all: it may be the wrong host."""
    world.run()
    world.set_pbs(cert=make_cert(days=(-20, -1)))
    assert "holds another certificate" in world.run("--remove", ok=False) and world.changed() == []
    world.set_pbs(cert="nothing")
    assert "holds no certificate" in world.run("--remove", ok=False) and world.changed() == []


def test_the_way_out_that_remove_names_works(world):
    """The certificate was renewed, and the new one has expired too: delete the saved one, then remove."""
    world.run()
    world.set_pbs(cert=make_cert(days=(-20, -1)))
    out = world.run("--remove", ok=False)
    assert "make sure that root@10.20.0.44 is the right server" in out and world.changed() == []
    (world.dir / "cert.pem").unlink()   # what it says
    assert "nothing of overvisor@pbs is left" in world.run("--remove")


def test_rotate_does_not_advise_to_delete_the_certificate(world):
    world.run()
    world.set_pbs(cert=make_cert())
    out = world.run("--rotate", ok=False)
    assert "run this script once without" in out and "sudo rm" not in out


def test_a_chain_and_a_short_life_are_named(world):
    leaf = make_cert(days=(-1, 20), issuer="Acme CA")
    world.set_pbs(cert=leaf + CERTS["b"])
    out = world.run()
    assert (world.dir / "cert.pem").read_text() == leaf
    assert "not self-signed" in out and "the certificate expires on" in out


def test_the_name_comes_from_the_certificate(world):
    world.set_pbs(cert=make_cert("pbs-a", ("localhost", "pbs-a", "backup.acme.example")))
    assert '"tls_name": "backup.acme.example"' in world.run("--dry-run")
    world.set_pbs(cert=make_cert("pbs-a", ("localhost", "pbs-a")))
    assert '"tls_name": "pbs-a"' in world.run("--dry-run")


def test_directories_others_can_write_are_refused(world):
    for d in (world.base, world.dir.parent, world.dir):
        d.mkdir(exist_ok=True)
        d.chmod(0o775)
        assert "only root can write" in world.run(ok=False) and world.changed() == []
        d.chmod(0o755)
    world.dir.rmdir()
    world.dir.symlink_to(world.tmp)
    assert "is symlink" in world.run(ok=False) and world.changed() == []


@pytest.mark.parametrize("mode", [0o700, 0o750, 0o711, 0o744, 0o555])
def test_directories_the_api_cannot_enter_are_opened(world, mode):
    world.run()
    dirs = (world.dir.parent, world.dir)
    for d in dirs:
        d.chmod(mode)
    out = world.run("--dry-run")
    assert "would: set directory" in out and "2 change(s)" in out and world.changed() == []
    out = world.run()
    assert [d.stat().st_mode & 0o7777 for d in dirs] == [0o755, 0o755] and "2 change(s) made" in out
    assert "Nothing to change." in world.run()


def test_the_base_directory_is_left_as_it_is(world):
    """The API never sees it: only <base-dir>/pbs is mounted."""
    world.base.chmod(0o700)
    world.run()
    assert world.base.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("name", ["token", "cert.pem"])
@pytest.mark.parametrize("plant", ["symlink", "fifo", "hardlink"])
def test_nothing_is_written_through_a_link(world, name, plant):
    world.run()
    f, victim = world.dir / name, world.tmp / "victim"
    victim.write_text("victim")
    f.unlink()
    {"symlink": lambda: f.symlink_to(victim), "fifo": lambda: os.mkfifo(f), "hardlink": lambda: os.link(victim, f)}[plant]()
    out = world.run("--rotate", ok=False)
    assert "is not a regular file with one link" in out and victim.read_text() == "victim" and world.changed() == []


def test_too_much_privilege_fails(world):
    world.set(extra="Sys.Modify")
    assert "not expected: Sys.Modify on /system" in world.run(ok=False)


def test_a_disabled_user_is_named(world):
    world.run()
    world.set_pbs(users={USER: {"enable": False}})
    assert "is disabled" in world.run()


def test_an_old_version_is_named(world):
    world.set_pbs(version="3.4.1-1")
    assert "written against Proxmox Backup Server 4.2" in world.run("--dry-run")


@pytest.mark.parametrize("args", [
    ["--server-id", "Pbs"], ["--server-id", "../x"], ["--pbs-host", "-oProxyCommand=x"], ["--app-host", "x"],
    ["--base-dir", "/etc/x'; id"], ["--datastore", "a;b"], ["--datastore", "x/y"], ["--rotate", "--remove"],
    ["--remove", "--datastore", "vault"], ["--secret-store", "onepassword"], ["--cluster-id", "lab2"], ["--force"], ["--bogus"]])
def test_bad_arguments_never_reach_a_host(world, args):
    world.run(*args, ok=False)
    assert world.calls() == []


def test_pbs_options_are_refused_by_the_other_kinds():
    for kind in ("read", "ops"):
        r = subprocess.run([str(SCRIPT), kind, "--rotate"], capture_output=True, text=True, timeout=20)
        assert r.returncode == 2 and "--rotate is for pbs" in r.stderr


def test_the_plan_is_the_documents(world):
    """The roles the script sets are those of docs/PBS-PRIVILEGES.md, and that page puts nothing on /."""
    rows = re.findall(r"^\| `(/[a-z]+/)<\w+>`.*?\| (\w+) \| yes \|", DOC.read_text(), re.M)
    assert dict(rows) == {"/datastore/": "DatastoreAudit", "/remote/": "RemoteAudit"}
    world.run()
    assert {(re.match(r"/[a-z]+/", p)[0], r) for p, r, _ in world.acls(TOKEN)} == set(rows)


STDIN_SPY = r"""#!@PY@ -I
import os, stat, sys
if stat.S_ISREG(os.fstat(0).st_mode):
    with open(os.environ["PM_FAKE"] + "/stdin-files", "ab") as f: f.write(os.pread(0, 1 << 20, 0) + b"\n--\n")
os.execv("@PY@", ["python3"] + sys.argv[1:])
"""


@pytest.mark.parametrize("kind", ["read", "ops", "pbs"])
def test_the_secret_is_in_no_temporary_file(tmp_path, kind):
    """bash before 5.1 keeps what follows <<< in a temporary file; a later one does so with BASH_COMPAT=50."""
    from tests import test_token_sh
    w = World(tmp_path, "sh") if kind == "pbs" else test_token_sh.World(tmp_path)
    (tmp_path / "bin/python3").write_text(STDIN_SPY.replace("@PY@", sys.executable))
    (tmp_path / "bin/python3").chmod(0o755)
    with pytest.MonkeyPatch.context() as m:
        m.setenv("BASH_COMPAT", "50")
        w.run(*(OP if kind == "pbs" else (kind, *OP)))
    seen = (tmp_path / "stdin-files").read_text()
    assert "--" in seen, "the spy saw no file at all: this test proves nothing here"
    assert not [x for x in (*SECRETS, test_token_sh.SECRET) if x in seen]
