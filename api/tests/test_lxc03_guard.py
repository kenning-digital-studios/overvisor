# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 3: what every route that changes a container shares: the policy before and after the change, the gate, the audit line, what is left
of Proxmox's refusals, a container that a task holds, and the last check before the call."""
import ast
import re
from pathlib import Path

import pytest

from app import lxcedit, lxcpolicy
from app.pve_ops import PveWriteRefused
from tests.conftest import WRITE_HEADERS as H
from tests.test_lxc02_actions import CANARY, CTS, FORBIDDEN, admin, audit_lines, audit_text, leaks, refused, sent  # noqa: F401 (admin: a fixture)
from tests.test_lxc02_locked import asked, hangs, pve  # noqa: F401 (fixtures)
from tests.test_lxc03_resources import CI1, change, config

APP = Path(__file__).resolve().parents[1] / "app"
UNUSED0 = "scratch:vm-312-disk-5"
# the eight routes, with bodies that a managed ct:312 with an unused volume accepts
WRITES = [
    ("PUT", "/node1/312/options", {"hostname": "ci2", "onboot": True}),
    ("PUT", "/node1/312/resources", {"changes": {"cores": 2, "nesting": True, "net0": {"name": "eth0", "bridge": "vmbr0"}, "mp0": {"ro": True}},
                                     "add_volumes": [{"key": "mp1", "storage": "scratch", "size_gb": 1, "mp": "/data"}]}),
    ("PUT", "/node1/312/volumes/mp0/resize", {"grow_gb": 1}), ("POST", "/node1/312/volumes/mp0/move", {"storage": "local-lvm", "delete_source": False}),
    ("POST", "/node1/312/volumes/mp0/detach", {"confirm": "ci1"}), ("POST", "/node1/312/volumes/unused0/attach", {"key": "mp2", "mp": "/more"}),
    ("DELETE", "/node1/312/volumes/unused0", {"confirm": "ci1"}), ("POST", "/node1/312/pending/revert", {"keys": ["features"]})]
IDS = ["options", "resources", "resize", "move", "detach", "attach", "delete", "revert"]


def ready(upstream, *, status="stopped", **options):
    """ct:312 as every one of WRITES can be made for it (`features` pending: made so by hand for a stopped one)."""
    ct = upstream.cluster.set_container(312, status=status, unused0=UNUSED0, **options)
    ct["pending"] = {"set": {"features": "nesting=0"}, "delete": []}
    return ct


def ask(admin, upstream, method, path, body):
    if path.endswith("/resources"):
        body = {**body, "digest": config(upstream)["digest"]}
    return admin.request(method, CTS + path, json=body, headers=H)


@pytest.mark.parametrize("method,path,body", WRITES, ids=IDS)
def test_each_route_makes_one_call_after_its_attempt_line(admin, upstream, audit_dir, method, path, body):
    ready(upstream)
    seen = []
    upstream.hook = lambda req: seen.append([x["phase"] for x in audit_lines(audit_dir)]) if req.method != "GET" else None
    r = ask(admin, upstream, method, path, body)
    assert r.status_code in (200, 202), r.text
    assert seen == [["attempt"]] and len(upstream.ops_calls()) == 1
    lines = audit_lines(audit_dir)
    assert [x["phase"] for x in lines] == ["attempt", "result"] and lines[1]["result"]["status"] == r.status_code
    assert lines[0]["target"]["vmid"] == 312 and lines[0]["route"].startswith("/api/v1/cts/{node}/{vmid}/")


def test_without_the_audit_log_nothing_is_sent(admin, upstream, audit_dir):
    ready(upstream)
    for p in audit_dir.iterdir():
        p.unlink()
    audit_dir.chmod(0o500)
    try:
        for w in WRITES:
            refused(ask(admin, upstream, *w), 500, "audit_failed")
    finally:
        audit_dir.chmod(0o700)
    assert upstream.ops_calls() == []


def test_every_route_has_the_gate(make, upstream):
    admin, viewer = make(role="admin"), make(role="viewer")
    ready(upstream)
    for m, p, b in WRITES:
        assert admin.request(m, CTS + p, json=b).status_code == 403
        assert admin.request(m, CTS + p, json=b, headers={**H, "Origin": "https://evil.example"}).status_code == 403
        refused(viewer.request(m, CTS + p, json={"nonsense": 1}, headers=H), 403, "forbidden")
        refused(make(role="admin", writes=False).request(m, CTS + p, json=b, headers=H), 503, "writes_not_configured")
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("m,p,b", WRITES, ids=IDS)
def test_another_node_no_container_a_vm_and_a_template(admin, upstream, m, p, b):
    ready(upstream)
    b = {**b, "digest": config(upstream)["digest"]} if p.endswith("/resources") else b
    assert refused(admin.request(m, CTS + p.replace("node1", "node2"), json=b, headers=H), 409, "moved")["node"] == "node1"
    for id_ in ("node1/4242", "node2/218"):
        refused(admin.request(m, CTS + p.replace("node1/312", id_), json=b, headers=H), 404, "not_found")
    refused(admin.request(m, CTS + p.replace("312", "314"), json=b, headers=H), 409, "template")
    assert admin.request(m, "/api/v1/vms" + p, json=b, headers=H).status_code in (400, 404, 405)  # no VM route takes a container
    assert upstream.ops_calls() == []


# ---- the policy ----

@pytest.mark.parametrize("pending", [False, True], ids=["running", "pending"])
@pytest.mark.parametrize("what", FORBIDDEN)
def test_no_route_changes_a_container_that_is_not_managed(admin, upstream, audit_dir, access_lines, caplog, what, pending):
    caplog.set_level("DEBUG")
    opts, code = FORBIDDEN[what]
    ct = ready(upstream, **({} if pending else opts))
    if pending:
        ct["pending"] = {"set": {k: v for k, v in opts.items() if v is not None}, "delete": [k for k, v in opts.items() if v is None]}
    elif "features" in opts:
        ct["pending"] = {"set": {}, "delete": []}
    answers = [ask(admin, upstream, *w) for w in WRITES]
    for r in answers:
        assert [(b["code"], b["pending"]) for b in refused(r, 409, "not_managed")["blocks"]] == [(code, pending)]
    assert upstream.ops_calls() == [] and leaks(admin, upstream, audit_dir, access_lines, caplog, *answers) == []


@pytest.mark.parametrize("params,code", [
    ({"unprivileged": "0"}, "privileged"), ({"features": "nesting=1,keyctl=1"}, "feature"), ({"hookscript": "local:snippets/x"}, "hookscript"), ({"dev0": "/dev/kvm"}, "device"),
    ({"mp1": "/srv,mp=/srv"}, "bind_mount"), ({"mp0": "/dev/sdb1,mp=/x"}, "device_mount"), ({"delete": "rootfs"}, "bind_mount"), ({"net0": "name=eth0,type=phys"}, "raw_lxc"),
    ({"delete": "unprivileged"}, "privileged")])
def test_a_change_after_which_it_is_not_managed_is_not_sent(admin, upstream, monkeypatch, params, code):
    """No body gets this far, so the parameters are put in behind the validation: the second look at the policy alone has to stop them."""
    ready(upstream)
    monkeypatch.setattr(lxcedit, "options_params", lambda body, name: params)
    monkeypatch.setattr(lxcpolicy, "check_call", lambda *a: None)
    d = refused(admin.put(f"{CI1}/options", json={"onboot": True}, headers=H), 409, "not_managed")
    assert [b["code"] for b in d["blocks"]] == [code] and d["detail"].startswith("With this change Overvisor would not manage the container any more. ")
    assert upstream.ops_calls() == []


CHANGES = [w for w, name in zip(WRITES, IDS) if name not in ("resize", "move")]  # the six that end in PUT …/config


@pytest.mark.parametrize("half", ["running", "pending"])
@pytest.mark.parametrize("w", CHANGES, ids=[i for i in IDS if i not in ("resize", "move")])
def test_every_route_asks_the_policy_about_the_config_after_its_change(admin, upstream, monkeypatch, w, half):
    """As above, for each route: the config after the change gets a hook script, in one of its two halves."""
    ready(upstream)
    after, asked_for = lxcpolicy.after, []

    def worse(running, pending, params):
        asked_for.append(params)
        out = after(running, pending, params)
        return tuple({**c, "hookscript": "local:snippets/x"} if name == half else c for name, c in zip(("running", "pending"), out))
    monkeypatch.setattr(lxcpolicy, "after", worse)
    d = refused(ask(admin, upstream, *w), 409, "not_managed")
    assert [(b["code"], b["pending"]) for b in d["blocks"]] == [("hookscript", half == "pending")] and upstream.ops_calls() == []
    assert d["detail"].startswith("With this change Overvisor would not manage the container any more. ")
    # and what the policy judged is what is sent
    monkeypatch.setattr(lxcpolicy, "after", lambda *a: asked_for.append(a[2]) or after(*a))
    r = ask(admin, upstream, *w)
    assert r.status_code == 200, r.text
    (_, path, params), judged = sent(upstream)[0], {k: str(int(v) if isinstance(v, bool) else v) for k, v in asked_for[-1].items()}
    assert path == "/nodes/node1/lxc/312/config" and {k: v for k, v in params.items() if k != "digest"} == judged


def test_the_config_after_a_change():
    running, pending = {"a": 1, "b": 2, "c": 3}, {"a": 9, "b": 2, "d": 4}
    assert lxcpolicy.after(running, pending, {"a": 5, "digest": "x"}) == ({**running, "a": 5}, {**pending, "a": 5})
    assert lxcpolicy.after(running, pending, {"delete": "a,b"}) == ({"c": 3}, {"d": 4})
    assert lxcpolicy.after(running, pending, {"revert": "a,c,d"}) == (running, {"a": 1, "b": 2, "c": 3})
    assert (running, pending) == ({"a": 1, "b": 2, "c": 3}, {"a": 9, "b": 2, "d": 4})


# ---- Proxmox's refusals ----

@pytest.mark.parametrize("said,status,code,detail", [
    ("detected modified configuration - file changed by other user? Try again.\n", 409, "conflict", "The container's configuration changed"),
    (f"can't update CT 312 drive '{CANARY}' - protection mode enabled\n", 409, "protected", "Protection is on: turn it off in Options first"),
    ("CT is locked (backup)\n", 409, "state_unknown", "ci1 is locked (backup): wait for its task to end"),
    ("CT is locked (snapshot-delete)\n", 409, "state_unknown", "ci1 is locked (snapshot-delete): wait for its task to end"),
    ("can't lock file '/run/lock/lxc/pve-config-312.lock' - got timeout\n", 502, "pve_refused", "Another task is changing the container: try again in a moment"),
    ("unable to shrink disk size\n", 502, "pve_refused", "Proxmox cannot shrink a volume"),
    ("cannot move volumes of a running container\n", 409, "wrong_state", "Stop the container to move a volume."),
    ("you can't move a volume with snapshots and delete the source\n", 409, "has_snapshots", "Delete the snapshots"),
    (f"invalid format - mp0.mp: value '{CANARY}' is wrong\n", 502, "pve_refused", "Proxmox refused the change"),
    (f"vm 312 - unable to parse config: lxc.environment: {CANARY}\n", 502, "pve_refused", "Proxmox refused the change")])
def test_proxmoxs_words_stay_in_the_api(admin, upstream, audit_dir, access_lines, caplog, said, status, code, detail):
    caplog.set_level("DEBUG")
    ready(upstream)
    answer = {"data": None, "message": said, "errors": {"mp0": f"invalid value {CANARY}"}}

    def no(request):
        import httpx
        return httpx.Response(500, json=answer) if request.method != "GET" else None
    upstream.hook = no
    answers = [ask(admin, upstream, *w) for w in WRITES]
    for r in answers:
        assert refused(r, status, code)["detail"].startswith(detail)
        assert r.json().get("errors") == ({"mp0": "Proxmox refused this value"} if code == "pve_refused" else None)
    assert len(upstream.ops_calls()) == len(WRITES)  # each once: never sent again
    assert leaks(admin, upstream, audit_dir, access_lines, caplog, *answers) == [] and "modified configuration" not in audit_text(audit_dir)


def test_every_refusal_of_the_real_cluster_has_a_sentence_of_ours(admin, upstream):
    """The fake Proxmox refuses in the words of section 1d. The checks are passed by changing the container behind them."""
    def meanwhile(**options):
        def hook(request):
            if request.method != "GET":
                upstream.cluster.set_container(312, **options)
        upstream.hook = hook
    for w, options, code in ((WRITES[1], {"protection": 1}, "protected"), (WRITES[2], {"lock": "backup"}, "state_unknown"), (WRITES[3], {"status": "running"}, "wrong_state"),
                             (WRITES[4], {"digest": "f" * 40}, "conflict")):
        ready(upstream)
        meanwhile(**options)
        refused(ask(admin, upstream, *w), 409, code)
        upstream.cluster.set_container(312, protection=None, lock=None)


def test_a_403_of_proxmox_says_nothing_of_it(admin, upstream):
    ready(upstream)
    upstream.override = lambda path, p: (403, {"data": None, "message": f"Permission check failed ({CANARY})"}) if path.endswith("/312/config") and "onboot" in p else None
    r = admin.put(f"{CI1}/options", json={"onboot": True}, headers=H)
    assert refused(r, 502, "pve_unauthorized") and CANARY not in r.text


# ---- a container that a task holds ----

@pytest.mark.parametrize("locked", [True, False], ids=["locked", "hanging"])
def test_only_a_move_needs_the_state_and_it_is_asked_once(admin, upstream, hangs, locked):  # noqa: F811
    ready(upstream, status="running")
    if locked:
        upstream.cluster.set_container(312, lock="backup")
    hangs(312)
    d = refused(ask(admin, upstream, *WRITES[3]), 409, "state_unknown")
    assert d["detail"] == ("ci1 is locked (backup): wait for its task to end" if locked else
                           "Proxmox did not answer in time for ci1. Nothing was sent: try again in a moment")
    assert upstream.ops_calls() == []
    # the others go on, and Proxmox itself says when a lock forbids them
    for w in (WRITES[0], WRITES[7], WRITES[1]):
        r = ask(admin, upstream, *w)
        assert (r.status_code, r.json().get("error")) == ((409, "state_unknown") if locked else (200, None)), r.text
    assert len(asked(upstream, 312)) == (0 if locked else 1)  # one for all of them, by the memory of app/ctstate.py


def test_a_running_rollback_is_named_and_no_state_is_read(admin, upstream, hangs):  # noqa: F811
    ready(upstream, status="running")
    upstream.cluster.new_task("node1", "vzrollback", 312)
    hangs(312)
    assert refused(ask(admin, upstream, *WRITES[3]), 409, "state_unknown")["detail"] == "ci1 is held by a running task (Rollback): wait for it to end"
    for w in WRITES:
        ask(admin, upstream, *w)
    assert asked(upstream, 312) == []


def test_the_snapshots_of_a_move_that_do_not_answer(admin, upstream, hangs):  # noqa: F811
    ready(upstream)
    hangs(312, "snapshot")
    refused(ask(admin, upstream, "POST", "/node1/312/volumes/mp0/move", {"storage": "local-lvm", "delete_source": True}), 409, "state_unknown")
    assert upstream.ops_calls() == []


def test_a_write_reads_the_state_once_at_most(admin, upstream):
    for w in WRITES:
        ready(upstream)
        before = len(asked(upstream, 312))
        ask(admin, upstream, *w)
        assert len(asked(upstream, 312)) - before <= 1


def test_the_module_reads_no_state_and_calls_proxmox_in_one_place():
    src = (APP / "lxcedit.py").read_text()
    calls = [ast.unparse(n) for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "call"]
    assert calls == ["cts.call(rec, method, f'{c.path}/{what}', {**params, 'digest': c.config.get('digest')})"]
    assert not re.search(r"status/current|/interfaces|ct_states|ha_moves", src)


# ---- the last check ----

C = "/nodes/node1/lxc/312"
GOOD = [
    ("PUT", "/config", {"cores": "2", "digest": "ab"}), ("PUT", "/config", {"features": "nesting=1,keyctl=0", "digest": "ab"}),
    ("PUT", "/config", {"mp255": "scratch:8,mp=/a", "net31": "name=eth0,type=veth", "digest": "ab"}), ("PUT", "/config", {"delete": "mp0,unused0,net0,tags", "digest": "ab"}),
    ("PUT", "/config", {"revert": "rootfs,unused0,features", "digest": "ab"}), ("PUT", "/config", {"rootfs": "scratch:vm-312-disk-0,size=1G", "digest": "ab"}),
    ("PUT", "/resize", {"disk": "rootfs", "size": "+10G", "digest": "ab"}), ("POST", "/move_volume", {"volume": "mp0", "storage": "san-vm", "delete": "1", "digest": "ab"})]
NEVER = [
    *[("PUT", "/config", {"cores": "2", k: "1"}) for k in ("unprivileged", "hookscript", "dev0", "lxc.environment", "lxc", "env", "entrypoint", "cmode", "idmap", "arch", "ostype", "lock", "template",
                                                          "debug", "unused0", "net32", "mp256", "mp", "net", "meta", "skiplock", "nesting", "force", "vmid")],
    *[("PUT", "/config", {"features": v}) for v in ("nesting=1,keyctl=1", "mount=nfs", "keyctl=0,fuse=yes", "nesting=yes", "nesting=1,nesting=0", "nesting", "", "new=0")],
    *[("PUT", "/config", {"mp0": v}) for v in ("/srv,mp=/a", "/dev/sdb,mp=/a", "volume=/srv,mp=/a", "scratch:1,mp=/a,idmap=passthrough", "scratch:1,volume=/srv", "x", "", "scratch:1,mp=/a,new=1")],
    ("PUT", "/config", {"rootfs": "/srv"}), ("PUT", "/config", {"net0": "name=eth0,type=phys"}), ("PUT", "/config", {"net0": "name=eth0,script.up=/x"}), ("PUT", "/config", {"net0": "eth0"}),
    *[("PUT", "/config", {"delete": v}) for v in ("rootfs", "features", "unprivileged", "mp0,unprivileged", "cores", "cmode", "protection", "", "mp0,", "hostname")],
    *[("PUT", "/config", {"revert": v}) for v in ("unprivileged", "features,env", "entrypoint", "cmode", "features,cmode", "")],
    ("PUT", "/config", {}), ("PUT", "/config", {"digest": "ab"}), ("POST", "/config", {"cores": "2"}), ("GET", "/config", {}), ("PUT", "/config/x", {"cores": "2"}),
    *[("PUT", "/resize", p) for p in ({"disk": "mp0", "size": "10G"}, {"disk": "mp0", "size": "-1G"}, {"disk": "mp0", "size": "+0G"}, {"disk": "mp0"}, {"size": "+1G"}, {"disk": "unused0", "size": "+1G"},
                                      {"disk": "mp0", "size": "+1G", "skiplock": "1"})],
    *[("POST", "/move_volume", {"volume": "mp0", "storage": "san-vm", "delete": "1", **p}) for p in ({"target-vmid": "313"}, {"target-volume": "mp1"}, {"target-digest": "ab"}, {"bwlimit": "1"},
                                                                                                 {"volume": "unused0"}, {"volume": "/srv"})],
    ("POST", "/move_volume", {"volume": "mp0", "storage": "san-vm"}), ("PUT", "/move_volume", {"volume": "mp0", "storage": "san-vm", "delete": "1"})]


@pytest.mark.parametrize("method,rest,params", GOOD)
def test_the_last_check_lets_the_changes_through(method, rest, params):
    lxcpolicy.check_call(method, C + rest, params)


@pytest.mark.parametrize("method,rest,params", NEVER)
def test_the_last_check_refuses_every_other(method, rest, params):
    """With a digest, so that each is refused for its own reason."""
    with pytest.raises(ValueError) as e:
        lxcpolicy.check_call(method, C + rest, {"digest": "ab", **params})
    assert "no digest" not in str(e.value)


@pytest.mark.parametrize("method,rest,params", GOOD)
@pytest.mark.parametrize("digest", [{}, {"digest": ""}], ids=["none", "empty"])
def test_the_last_check_wants_a_digest(method, rest, params, digest):
    with pytest.raises(ValueError, match="no digest"):
        lxcpolicy.check_call(method, C + rest, {**{k: v for k, v in params.items() if k != "digest"}, **digest})


def test_the_words_for_the_conflict_and_the_refusals():
    c = lxcpolicy and type("C", (), {"name": "ci1"})()
    assert lxcedit.CT_CONFLICT.startswith("The container's configuration changed") and "VM" not in lxcedit.CT_CONFLICT
    e = lxcedit.refusal(c, PveWriteRefused(500, "CT is locked (A=b)"))  # not one of Proxmox's words for a lock
    assert isinstance(e, PveWriteRefused) and e.message == "Proxmox refused the change"
