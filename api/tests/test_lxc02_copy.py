# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2: clone and restore. What a snapshot or a backup carries is judged before anything is made from it."""
import time

import pytest

from app import lxcpolicy
from tests import pvemock
from tests.conftest import WRITE_HEADERS as H
from tests.test_lxc02_actions import CANARY, CTS, FORBIDDEN, admin, audit_text, leaks, refused, sent, valid  # noqa: F401 (admin: a fixture)

B312, B313 = "backup-a:backup/ct/312/2026-10-04T20:01:21Z", "backup-a:backup/ct/313/2026-10-04T20:01:22Z"
RESTORE = f"{CTS}/node1/restore"


def config_text(config: dict) -> str:
    """A config as vzdump/extractconfig answers it: `key: value` lines, the description as comments, raw entries as `lxc.x = y`."""
    lines = [f"#{x}" for x in str(config.get("description", "")).splitlines()]
    lines += [f"{k}: {v}" for k, v in config.items() if k not in ("description", "digest", "lxc")]
    return "\n".join([*lines, *(f"{k}: {v}" for k, v in config.get("lxc", []))]) + "\n"


def backup(upstream, volid=B312, vmid=312, text=None, **options):
    cfg = {k: v for k, v in {**upstream.cluster.containers[vmid]["config"], **options}.items() if v is not None}
    upstream.cluster.backup_configs[volid] = config_text(cfg) if text is None else text


# ---- clone ----

@pytest.mark.parametrize("path,body,params", [
    ("/node1/314/clone", {"newid": 990, "hostname": "app1"}, {"newid": "990", "hostname": "app1"}),
    ("/node1/314/clone", {"newid": 990, "hostname": "app1", "full": True, "storage": "san-vm"}, {"newid": "990", "hostname": "app1", "full": "1", "storage": "san-vm"}),
    ("/node1/313/clone", {"newid": 990, "hostname": "wiki2", "full": True, "description": "a copy"},
     {"newid": "990", "hostname": "wiki2", "full": "1", "description": "a copy"}),
    ("/node1/312/clone", {"newid": 990, "hostname": "ci2", "full": True, "snapname": "clean"}, {"newid": "990", "hostname": "ci2", "full": "1", "snapname": "clean"})])
def test_each_kind_of_clone(admin, upstream, path, body, params):
    r = admin.post(CTS + path, json=body, headers=H)
    assert r.status_code == 202 and r.json()["upid"].split(":")[5] == "vzclone", r.text
    assert sent(upstream) == [("POST", f"/nodes/node1/lxc/{path.split('/')[2]}/clone", params)] and valid(upstream)


@pytest.mark.parametrize("path,body,code", [
    ("/node1/313/clone", {"newid": 990, "hostname": "x"}, "full_required"), ("/node1/313/clone", {"newid": 990, "hostname": "x", "full": False}, "full_required"),
    ("/node1/312/clone", {"newid": 990, "hostname": "x", "full": True}, "snapshot_required"),
    ("/node1/313/clone", {"newid": 312, "hostname": "x", "full": True}, "id_taken"), ("/node1/314/clone", {"newid": 224, "hostname": "x"}, "id_taken")])
def test_a_clone_that_proxmox_would_refuse_is_not_sent(admin, upstream, path, body, code):
    refused(admin.post(CTS + path, json=body, headers=H), 409, code)
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("more", [{"hostname": "a.b"}, {"hostname": "-a"}, {"hostname": "a" * 64}, {"hostname": "a b"}, {"hostname": "a\n"}, {"hostname": ""},
                                  {"newid": 99}, {"newid": 10**9}, {"storage": "san-vm", "full": False}, {"snapname": "current"}, {"storage": "../x"},
                                  {"storage": "backup-a"}, {"storage": "scratch", "bwlimit": 1}, {"pool": "x"}, {"target": "node2"}, {"unprivileged": False}])
def test_other_clone_values_are_400(admin, upstream, more):
    body = {"newid": 990, "hostname": "wiki2", "full": True, **more}
    assert admin.post(f"{CTS}/node1/313/clone", json=body, headers=H).status_code == 400 and upstream.ops_calls() == []


@pytest.mark.parametrize("what", FORBIDDEN)
def test_a_clone_from_a_snapshot_takes_nothing_forbidden_along(admin, upstream, audit_dir, access_lines, caplog, what):
    caplog.set_level("DEBUG")
    options, code = FORBIDDEN[what]
    ct = upstream.cluster.containers[312]
    ct["snapshot_configs"] = {"clean": {k: v for k, v in {**ct["config"], **options}.items() if v is not None}}
    body = {"newid": 990, "hostname": "ci2", "full": True, "snapname": "clean"}
    r = admin.post(f"{CTS}/node1/312/clone", json=body, headers=H)
    assert [b["code"] for b in refused(r, 409, "not_managed")["blocks"]] == [code]
    assert upstream.ops_calls() == [] and leaks(admin, upstream, audit_dir, access_lines, caplog, r) == []


# ---- restore ----

def test_restore_to_a_free_id(admin, upstream):
    backup(upstream)
    r = admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H)
    assert r.status_code == 202 and r.json()["upid"].split(":")[5] == "vzrestore", r.text
    assert sent(upstream) == [("POST", "/nodes/node1/lxc", {"restore": "1", "ostemplate": B312, "vmid": "990", "storage": "san-vm", "unprivileged": "1"})]
    assert ("GET", "/nodes/node1/vzdump/extractconfig", {"volume": B312}) in upstream.ops_calls() and valid(upstream)


def test_restore_over_the_same_container(admin, upstream):
    backup(upstream, B313, 313)
    r = admin.post(RESTORE, json={"volid": B313, "vmid": 313, "storage": "san-vm", "confirm": "wiki1"}, headers=H)
    assert r.status_code == 202, r.text
    assert sent(upstream)[0][2] == {"restore": "1", "ostemplate": B313, "vmid": "313", "storage": "san-vm", "unprivileged": "1", "force": "1"}


def test_restore_over_what_it_must_not(admin, upstream):
    backup(upstream, B313, 313)
    backup(upstream)
    def go(volid, vmid, confirm=None, node="node1"):
        return admin.post(f"{CTS}/{node}/restore", json={"volid": volid, "vmid": vmid, "storage": "san-vm", **({"confirm": confirm} if confirm else {})}, headers=H)
    refused(go(B313, 224, "files1"), 409, "id_is_vm")
    refused(go(B312, 312, "ci1"), 409, "wrong_state")  # it runs
    refused(go(B313, 313), 409, "confirm_mismatch")
    refused(go(B312, 313, "wiki1"), 409, "other_guest")
    refused(go(B313, 311, "assets1"), 409, "moved")  # it is on node4
    refused(go(B313, 315, "media1"), 409, "not_managed")  # the container there is privileged
    upstream.cluster.set_container(313, protection=1)
    refused(go(B313, 313, "wiki1"), 409, "protected")
    upstream.cluster.set_container(313, protection=None, meta="creation-pct=6.1.30,ctime=1")  # no identity: not known to be the same
    refused(go(B313, 313, "wiki1"), 409, "other_guest")
    backup(upstream, B313, 313)
    refused(go(B313, 313, "wiki1"), 409, "other_guest")  # neither has one
    assert sent(upstream) == []


@pytest.mark.parametrize("what", FORBIDDEN)
def test_a_backup_with_something_forbidden_is_not_restored(admin, upstream, audit_dir, access_lines, caplog, what):
    caplog.set_level("DEBUG")
    options, code = FORBIDDEN[what]
    backup(upstream, **options, env=f"TOKEN={CANARY}") if what != "unknown" else backup(upstream, **options)
    r = admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H)
    assert code in [b["code"] for b in refused(r, 409, "not_managed")["blocks"]]
    assert sent(upstream) == [] and leaks(admin, upstream, audit_dir, access_lines, caplog, r) == []


@pytest.mark.parametrize("line", [f"lxc.mount.entry: /srv/{CANARY} srv none bind", f"lxc.environment = A={CANARY}", f"  lxc.x: {CANARY}", f"what is this {CANARY}",
                                  f"[pve:pending {CANARY}]", f"memory: 512\nmemory: {CANARY}", f"{CANARY}: 1", f"dev0: /dev/{CANARY}",
                                  f"hookscript: local:snippets/{CANARY}", f"mp3: /srv/{CANARY},mp=/x", f"features: {CANARY}=1", f"nameserver: 10.20.0.1\u2028lxc.x: {CANARY}",
                                  f"lxc: {CANARY}", f"memory: 512\rlxc.x: {CANARY}"])
def test_the_text_of_a_backups_config_stays_in_the_api(admin, upstream, audit_dir, access_lines, caplog, line):
    caplog.set_level("DEBUG")
    text = config_text({k: v for k, v in upstream.cluster.containers[312]["config"].items() if k != "memory"})
    backup(upstream, text=text + line + "\n")
    r = admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H)
    refused(r, 409, "not_managed")
    assert sent(upstream) == [] and leaks(admin, upstream, audit_dir, access_lines, caplog, r) == []


def test_an_env_alone_restores_and_its_value_is_nowhere(admin, upstream, audit_dir, access_lines, caplog):
    """`env` does not make a container unmanaged (phase 1's policy)."""
    caplog.set_level("DEBUG")
    backup(upstream, env=f"TOKEN={CANARY}")
    r = admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H)
    assert r.status_code == 202 and leaks(admin, upstream, audit_dir, access_lines, caplog, r) == []
    assert CANARY not in str(sent(upstream))


def test_a_config_that_cannot_be_read_stops_the_restore(admin, upstream, audit_dir):
    body = {"volid": B312, "vmid": 990, "storage": "san-vm"}
    assert admin.post(RESTORE, json=body, headers=H).status_code == 502  # the mock has none
    upstream.override = lambda path, params: (500, {"data": None, "message": f"bad line: {CANARY}"}) if path.endswith("extractconfig") else None
    r = admin.post(RESTORE, json=body, headers=H)
    assert r.status_code == 502 and CANARY not in r.text + audit_text(audit_dir)
    upstream.override = lambda path, params: (200, {"data": ""}) if path.endswith("extractconfig") else None
    assert admin.post(RESTORE, json=body, headers=H).status_code == 502
    assert sent(upstream) == []


@pytest.mark.parametrize("more,status", [
    ({"volid": "backup-a:backup/vm/224/2026-10-04T20:01:20Z"}, 400), ({"volid": "backup-a:backup/ct/312/../../x"}, 400), ({"volid": "/etc/passwd-long"}, 400),
    ({"volid": "backup-a:backup/ct/312/2020-01-01T00:00:00Z"}, 404), ({"volid": "nowhere:backup/ct/312/2026-10-04T20:01:21Z"}, 404),
    ({"storage": "backup-a"}, 400), ({"storage": "nowhere"}, 404), ({"vmid": 99}, 400), ({"force": True}, 400), ({"unprivileged": False}, 400),
    ({"start": True}, 400), ({"allow-identity-mismatch": True}, 400), ({"ignore-unpack-errors": True}, 400), ({"password": "x"}, 400)])
def test_other_restore_values(admin, upstream, more, status):
    backup(upstream)
    r = admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm", **more}, headers=H)
    assert r.status_code == status and sent(upstream) == []


def test_restore_needs_the_gate(make, upstream):
    body = {"volid": B312, "vmid": 990, "storage": "san-vm"}
    assert make(role="admin").post(RESTORE, json=body).status_code == 403
    assert make(role="viewer").post(RESTORE, json=body, headers=H).status_code == 403
    assert make(role="admin").post(f"{CTS}/node9/restore", json=body, headers=H).status_code == 400
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("archive", [B312, "local:backup/vzdump-lxc-312-2026_10_04-20_01_21.tar.zst"])
def test_the_vm_restore_names_the_right_route(admin, upstream, archive):
    r = admin.post("/api/v1/vms/node1/restore", json={"archive": archive, "vmid": 990}, headers=H)
    assert "/api/v1/cts/node1/restore" in refused(r, 409, "container_backup")["detail"] and upstream.ops_calls() == []


def test_a_refused_restore_quotes_nothing_of_the_backups_config(admin, upstream, audit_dir):
    backup(upstream, env="TOKEN=c4nary-restore")
    answer = (500, {"data": None, "message": "bad value 'TOKEN=c4nary-restore' in the config\n"})
    upstream.override = lambda path, params: answer if path == "/nodes/node1/lxc" else None
    r = admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H)
    assert r.status_code == 502 and "c4nary" not in r.text + "".join(p.read_text() for p in audit_dir.iterdir())


@pytest.mark.parametrize("message,detail", [
    ("CT 990 already exists on node 'node3'", "990 already exists: choose a free ID"), ("VM 990 already exists on node 'node3'", "990 already exists: choose a free ID"),
    ("can't overwrite running container", "The container runs: shut it down before restoring over it"),
    ("CT is locked (backup)", "The container is locked by another task"),
    (f"unable to parse value of 'env' - {CANARY}", "Proxmox refused the restore"), (f"file {CANARY} already exists", "Proxmox refused the restore")])
def test_a_refused_restore_has_one_of_our_sentences(admin, upstream, audit_dir, message, detail):
    backup(upstream)
    answer = (500, {"data": None, "message": f"{message}\n", "errors": {"ostemplate": CANARY}})
    upstream.override = lambda path, params: answer if path == "/nodes/node1/lxc" else None
    r = admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H)
    assert (r.status_code, r.json()["detail"]) == (502, detail) and CANARY not in r.text + audit_text(audit_dir)


def test_the_checks_order_leaves_no_call_when_the_state_changes_to_running(admin, upstream):
    """The status is read after the backup's config, so a container that was started meanwhile is not overwritten."""
    backup(upstream, B313, 313)
    def start(path, params):
        if path.endswith("extractconfig"):
            upstream.cluster.set_container(313, status="running")
    upstream.override = start
    refused(admin.post(RESTORE, json={"volid": B313, "vmid": 313, "storage": "san-vm", "confirm": "wiki1"}, headers=H), 409, "wrong_state")
    assert sent(upstream) == []


def test_a_restore_whose_audit_line_cannot_be_written_does_not_even_read_the_backup(admin, upstream, audit_dir):
    backup(upstream)
    assert admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H).status_code == 202
    n = len(upstream.writes)
    for p in audit_dir.iterdir():
        p.unlink()
        p.mkdir()
    refused(admin.post(RESTORE, json={"volid": B312, "vmid": 991, "storage": "san-vm"}, headers=H), 500, "audit_failed")
    assert len(upstream.writes) == n


def ct_backup_row(upstream, volid=B312):
    return next(r for r in upstream.cluster.content["backup-a"] if r["volid"] == volid)


def test_an_encrypted_backup_is_restored_only_through_a_storage_with_the_key(admin, upstream):
    ct_backup_row(upstream)["encrypted"] = "11:22"
    backup(upstream)
    body = {"volid": B312, "vmid": 990, "storage": "san-vm"}
    d = refused(admin.post(RESTORE, json=body, headers=H), 409, "no_encryption_key")["detail"]
    assert "backup-a has no encryption key" in d and "Restore through backup-a-enc, backup-b-enc" in d and sent(upstream) == []
    assert not [c for c in upstream.ops_calls() if c[1].endswith("extractconfig")]
    enc = B312.replace("backup-a:", "backup-a-enc:")  # the same datastore, with the key
    upstream.cluster.content["backup-a-enc"] = [{**ct_backup_row(upstream), "volid": enc}]
    backup(upstream, enc)
    assert admin.post(RESTORE, json={**body, "volid": enc}, headers=H).status_code == 202


def test_a_row_that_proxmox_calls_a_vms_backup_is_not_restored_as_a_container(admin, upstream):
    ct_backup_row(upstream)["subtype"] = "qemu"
    backup(upstream)
    refused(admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H), 404, "not_found")
    assert sent(upstream) == []


@pytest.mark.parametrize("change,status", [({"nodes": "node2"}, 400), ({"disable": 1}, 409), ({"content": "images"}, 400)])
def test_the_backups_own_storage_is_checked_too(admin, upstream, change, status):
    backup(upstream)
    rows = [{**s, **(change if s["storage"] == "backup-a" else {})} for s in pvemock.load("storage_cfg")]
    upstream.override = lambda path, params: (200, {"data": rows}) if path == "/storage" else None
    r = admin.post(RESTORE, json={"volid": B312, "vmid": 990, "storage": "san-vm"}, headers=H)
    assert r.status_code == status and "backup-a" in r.json()["detail"] and upstream.ops_calls() == []


# ---- the parser ----

def test_the_parser_reads_what_proxmox_writes():
    text = "#notes: with a colon\n#lxc.x: in a note\narch: amd64\nunprivileged: 1\nrootfs: san-vm:vm-312-disk-0,size=8G\n\nmeta: creation-pct=6.1.30,uid=ab12\n"
    c = lxcpolicy.parse_config(text)
    assert lxcpolicy.blocks(c) == lxcpolicy.names_only(c) == [] and lxcpolicy.guest_uid(c) == "ab12"
    assert "lxc" in lxcpolicy.parse_config(text + "[snap]\n") and lxcpolicy.parse_config(f"env: {CANARY}")["env"] == ""
    assert lxcpolicy.blocks(lxcpolicy.parse_config("")) != []  # nothing says that it is unprivileged


@pytest.mark.parametrize("line", [
    "HookScript: local:snippets/x", "hookscript:local:snippets/x", "hookscript:\tlocal:snippets/x", " hookscript: x", "hookscript : x", "hookscript: x\r",
    "features: nesting=1,fuse=1", "features: nesting=1, fuse=1", "features: nesting=0,nesting=1", "features: mount=", "unprivileged: 0", "unprivileged:0",
    "dev0: path=/dev/kvm", "dev\u0660: /dev/kvm", "mp0: volume=/srv,mp=/a", "mp0: mp=/a,volume=/srv", "mp0: st:v,mp=/a,volume=/srv", "rootfs: /srv",
    "lxc.idmap = u 0 0 1", "LXC.idmap: u 0 0 1", "lxc.apparmor.profile=unconfined", "net0: name=a,type=phys,link=eth0", "mp0: st:v,mp=/a,mountoptions=suid",
    "[pve:pending]\nhookscript: x", "[PVE:PENDING]", "[snap]\nunprivileged: 0", "\u2028hookscript: x", "tags: a\u2028hookscript: x", "tags: a\x0bhookscript: x"])
def test_a_line_that_proxmox_could_read_otherwise_stops_the_restore(line):
    base = "unprivileged: 1\nrootfs: st:vm-1-disk-0,size=1G\n"
    assert lxcpolicy.names_only(lxcpolicy.parse_config(base)) == []
    assert lxcpolicy.names_only(lxcpolicy.parse_config(base + line + "\n")) and lxcpolicy.names_only(lxcpolicy.parse_config(line + "\n" + base))


@pytest.mark.parametrize("text", ["tags: a" + " " * 40000 + "b", "features: " + ",".join(f"a{i}=1" for i in range(40000))], ids=["spaces", "features"])
def test_a_long_line_is_read_in_a_moment(text):
    start = time.perf_counter()
    lxcpolicy.names_only(lxcpolicy.parse_config(text))
    assert time.perf_counter() - start < 1


def test_the_parser_drops_the_values_of_raw_entries():
    c = lxcpolicy.parse_config(f"lxc.environment: TOKEN={CANARY}\nlxc.x = {CANARY}\nenv: A={CANARY}\nwhat {CANARY}\n")
    assert c == {"env": "", "lxc": [["lxc.environment", ""], ["lxc.x", ""], ["", ""]]}


BASE = "unprivileged: 1\nrootfs: st:vm-1-disk-0,size=1G\n"


@pytest.mark.parametrize("line", ["features: " + ",".join(["a=1"] * 65000), "features: " + ",".join(f"a{i}=1" for i in range(2000)), "tags: " + " " * 262000,
                                  "lxc.a" + "a" * 262000, "lxc.a" + " " * 262000 + "x", "mp" + "1" * 9000 + ": st:v,mp=/a", "tags: " + "\u00e9" * 100000],
                         ids=["same", "many", "spaces", "raw", "raw-spaces", "digits", "umlauts"])
def test_no_text_within_the_limit_is_slow_or_an_error(line):
    start = time.perf_counter()
    blocks = lxcpolicy.names_only(lxcpolicy.parse_config(BASE + line))
    assert time.perf_counter() - start < 1 and len(blocks) == len({b["text"] for b in blocks})


def test_many_long_lines_together_are_read_in_a_moment():
    keys = ["arch", "cmode", "console", "cores", "hostname", "memory", "nameserver", "onboot", "ostype", "searchdomain", "startup", "swap", "tags", "timezone", "tty"]
    text = "\n".join(f"{k}: a{' ' * 16000}b" for k in keys)
    assert not lxcpolicy.too_large(text)
    start = time.perf_counter()
    assert set(lxcpolicy.parse_config(text)) == set(keys)
    assert time.perf_counter() - start < 0.5


def test_the_limits_of_a_backups_config(admin, upstream):
    over = "tags: " + "a" * lxcpolicy.MAX_LINE
    assert lxcpolicy.MAX_LINE == 16 * 1024 and lxcpolicy.names_only(lxcpolicy.parse_config(BASE + "tags: " + "a" * 17 * 1024)) != []
    assert lxcpolicy.names_only(lxcpolicy.parse_config(BASE + over[:lxcpolicy.MAX_LINE])) == []
    assert [b["text"] for b in lxcpolicy.names_only(lxcpolicy.parse_config(BASE + over))] == ["A line of its config cannot be read."]
    assert lxcpolicy.names_only(lxcpolicy.parse_config(BASE + "#" + "%C3%A9" * 8192)) == []  # the longest description Proxmox allows, on one line
    body = {"volid": B312, "vmid": 990, "storage": "san-vm"}
    text = config_text(upstream.cluster.containers[312]["config"])
    def filled(n):
        return text + ("#" + "x" * 999 + "\n") * ((n - len(text)) // 1001) + "#" * ((n - len(text)) % 1001)
    backup(upstream, text=filled(lxcpolicy.MAX_CONFIG + 1))
    blocks = refused(admin.post(RESTORE, json=body, headers=H), 409, "not_managed")["blocks"]
    assert blocks == [{"code": "raw_lxc", "key": None, "text": "Its config is larger than 256 KiB, so Overvisor does not read it.", "pending": False}]
    assert sent(upstream) == []
    backup(upstream, text=filled(lxcpolicy.MAX_CONFIG))
    assert admin.post(RESTORE, json=body, headers=H).status_code == 202


def test_the_largest_config_that_is_read_is_read_in_a_moment():
    options = "\n".join(f"mp{i}: " + "a=1," * 3 for i in range(12000))
    for text in (options, "features: " + ",".join(f"a{i}" for i in range(2600)), "lxc." + "a" * 16000, ("tags: a" + " " * 16000 + "b\n") * 15):
        assert not lxcpolicy.too_large(text)
        start = time.perf_counter()
        assert lxcpolicy.names_only(lxcpolicy.parse_config(text))
        assert time.perf_counter() - start < 2
