# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 3: a container's volumes (options, add, resize, move, detach, attach, delete) and the revert of a pending change."""
import re

import pytest

from tests.conftest import WRITE_HEADERS as H
from tests.test_lxc02_actions import CTS, admin, audit_lines, refused, sent  # noqa: F401 (admin: a fixture)
from tests.test_lxc03_resources import CI1, WIKI1, change, config, in_reference, params, quiet, waits

MP0 = "scratch:vm-312-disk-1,mp=/var/lib/ci,backup=1,size=40G"
DATA = "/var/lib/ci"  # where mp0 of ct:312 is mounted
NEW = {"key": "mp1", "storage": "scratch", "size_gb": 8, "mp": "/data"}


def post(admin, path, **body):
    return admin.post(f"{CTS}/node1/{path}", json=body, headers=H)


def stopped(upstream, **options):
    """ct:312 stopped, without snapshots, with these options."""
    ct = upstream.cluster.set_container(312, status="stopped", **options)
    ct["pending"], ct["snapshots"] = {"set": {}, "delete": []}, []
    return ct


def drop(admin, vmid, key, **body):
    return admin.request("DELETE", f"{CTS}/node1/{vmid}/volumes/{key}", json=body, headers=H)


# ---- options of a volume that is there ----

@pytest.mark.parametrize("key,value,want", [
    ("mp0", {"mp": "/srv/ci"}, "scratch:vm-312-disk-1,mp=/srv/ci,backup=1,size=40G"), ("mp0", {"backup": False}, "scratch:vm-312-disk-1,mp=/var/lib/ci,backup=0,size=40G"),
    ("mp0", {"backup": None}, "scratch:vm-312-disk-1,mp=/var/lib/ci,size=40G"),
    ("mp0", {"ro": True, "acl": False, "quota": False, "replicate": False}, f"{MP0},ro=1,acl=0,replicate=0"),
    ("mp0", {"mountoptions": ["noatime", "nodev"]}, f"{MP0},mountoptions=noatime;nodev"), ("mp0", {"mountoptions": []}, MP0), ("mp0", {"mountoptions": None}, MP0),
    ("rootfs", {"acl": True}, "scratch:vm-312-disk-0,size=12G,acl=1"),
    ("rootfs", {"mountoptions": ["discard", "lazytime", "noatime", "nodev", "noexec", "nosuid"]},
     "scratch:vm-312-disk-0,size=12G,mountoptions=discard;lazytime;noatime;nodev;noexec;nosuid")])
def test_the_options_change_and_the_volume_and_its_size_stay(admin, upstream, key, value, want):
    quiet(upstream)
    r = change(admin, upstream, changes={key: value})
    assert r.status_code == 200, r.text
    assert params(upstream) == {key: want}


def test_what_is_not_edited_here_stays_word_for_word(admin, upstream):
    quiet(upstream)
    upstream.cluster.set_container(312, mp0="scratch:vm-312-disk-1,mp=/var/lib/a=b c,keepattrs=1,shared=0,mountoptions=noatime,size=40G")
    assert change(admin, upstream, changes={"mp0": {"ro": True}}).status_code == 200
    assert params(upstream) == {"mp0": "scratch:vm-312-disk-1,mp=/var/lib/a=b c,keepattrs=1,shared=0,mountoptions=noatime,size=40G,ro=1"}


def test_a_second_change_does_not_undo_the_one_that_waits(admin, upstream):
    quiet(upstream)
    assert "ro=1" in waits(change(admin, upstream, changes={"mp0": {"ro": True}}))["mp0"]
    assert waits(change(admin, upstream, changes={"mp0": {"acl": True}}))["mp0"] == f"{MP0},ro=1,acl=1" and config(upstream)["mp0"] == MP0


@pytest.mark.parametrize("key,value", [
    ("mp0", {}), ("rootfs", {}), ("rootfs", {"mp": "/"}), ("rootfs", {"backup": True}), ("mp0", {"mp": None}), ("mp0", "scratch:vm-312-disk-1,mp=/x"), ("rootfs", "/srv"),
    ("mp0", {"ro": 1}), ("mp0", {"backup": "1"}), ("mp0", {"mountoptions": "noatime"}), ("mp0", {"mountoptions": ["exec"]}), ("mp0", {"mountoptions": ["noatime", "noatime"]}),
    ("mp0", {"volume": "scratch:vm-313-disk-0"}), ("mp0", {"size": "80G"}), ("mp0", {"size_gb": 80}), ("mp0", {"storage": "san-vm"}), ("mp0", {"shared": True}), ("mp0", {"keepattrs": True}),
    ("mp0", {"idmap": "passthrough"}), *[("mp0", {"mp": p}) for p in (
        "", "/", "data", "./data", "/data/", "//data", "/a//b", "/..", "/a/..", "/a/../b", "/../a", "/.", "/a/./b", "/a b", "/a=b", "/a;b", "/a\\b", "/ä", "/" + "a" * 255)]])
def test_a_bad_option_is_400(admin, upstream, key, value):
    refused(change(admin, upstream, changes={key: value}), 400, "bad_request")
    assert upstream.ops_calls() == []


def test_a_path_with_a_character_that_is_not_sent(admin, upstream):
    quiet(upstream)
    upstream.cluster.set_container(312, mp0="scratch:vm-312-disk-1,mp=/srv/a\u00a0b,size=40G")
    r = change(admin, upstream, changes={"mp0": {"ro": True}})
    assert r.status_code in (400, 409) and upstream.ops_calls() == []
    # with a sentence that names the character; a new path of ours takes its place
    assert refused(r, 400, "bad_request")["detail"].startswith("mp: U+00A0 (NO-BREAK SPACE) is not allowed")
    assert change(admin, upstream, changes={"mp0": {"mp": "/srv/ab"}}).status_code == 200


@pytest.mark.parametrize("path", ["/data", "/srv/www-data/.cache", "/a..b", "/...", "/mnt/x@y+z~1:2", "/" + "a" * 254])
def test_good_paths(admin, upstream, path):
    assert change(admin, upstream, changes={"mp0": {"mp": path}}).status_code == 200 and f",mp={path}," in sent(upstream)[0][2]["mp0"]


# ---- a new volume ----

@pytest.mark.parametrize("vmid", [312, 313], ids=["running", "stopped"])
def test_a_new_volume(admin, upstream, vmid):
    r = change(admin, upstream, vmid, add_volumes=[NEW, {**NEW, "key": "mp255", "mp": "/logs", "size_gb": 65536, "storage": "local-lvm", "backup": True, "ro": False, "acl": True, "quota": False,
                                                       "replicate": True, "mountoptions": ["nodev", "nosuid"]}])
    assert r.status_code == 200 and r.json()["added"] == {"mp1": "scratch", "mp255": "local-lvm"}
    assert params(upstream) == {"mp1": "scratch:8,mp=/data", "mp255": "local-lvm:65536,mp=/logs,backup=1,ro=0,acl=1,replicate=1,mountoptions=nodev;nosuid"}
    assert config(upstream, vmid)["mp1"].startswith(f"scratch:vm-{vmid}-disk-") and "mp1" not in waits(r)  # plugged in at once


@pytest.mark.parametrize("more", [
    {"size_gb": 0}, {"size_gb": 65537}, {"size_gb": "8"}, {"size_gb": 1.5}, {"size_gb": None}, {"key": "rootfs"}, {"key": "mp256"}, {"key": "unused0"}, {"key": "mp01"}, {"key": None}, {"mp": None}, {"mp": "data"},
    {"mp": "/a/../b"}, {"storage": None}, {"storage": "/dev/sdb"}, {"storage": "/srv"}, {"storage": "scratch:vm-313-disk-0"}, {"storage": "a"}, {"storage": "../x"}, {"volume": "scratch:vm-313-disk-0"}, {"volid": "x"},
    {"idmap": "passthrough"}, {"shared": True}, {"format": "raw"}])
def test_a_bad_new_volume_is_400(admin, upstream, more):
    refused(change(admin, upstream, add_volumes=[{k: v for k, v in {**NEW, **more}.items() if v is not None}]), 400, "bad_request")
    assert upstream.ops_calls() == []


def test_where_a_new_volume_can_go(admin, upstream):
    for storage, status, code in (("nope", 404, "not_found"), ("backup-a", 400, "bad_request"), ("files-smb", 400, "bad_request")):
        refused(change(admin, upstream, add_volumes=[{**NEW, "storage": storage}]), status, code)
    assert refused(change(admin, upstream, add_volumes=[{**NEW, "key": "mp0"}]), 409, "slot_in_use")["detail"] == "mp0 is in use: pick a free one"
    assert refused(change(admin, upstream, add_volumes=[{**NEW, "mp": "/var/lib/ci"}]), 400, "bad_request")["detail"] == "Two volumes are mounted at /var/lib/ci"
    refused(change(admin, upstream, add_volumes=[NEW, {**NEW, "key": "mp2"}]), 400, "bad_request")
    refused(change(admin, upstream, add_volumes=[NEW, NEW]), 400, "bad_request")
    refused(change(admin, upstream, add_volumes=[{**NEW, "key": f"mp{n}", "mp": f"/d{n}"} for n in range(1, 10)]), 400, "bad_request")
    upstream.cluster.containers[312]["pending"] = {"set": {}, "delete": ["mp0"]}  # still there until the restart
    refused(change(admin, upstream, add_volumes=[{**NEW, "key": "mp0"}]), 409, "slot_in_use")
    upstream.cluster.add_container(990, {**config(upstream), "hostname": "x9"}, node="node2")  # scratch is node1's only
    r = admin.put(f"{CTS}/node2/990/resources", json={"add_volumes": [NEW], "digest": config(upstream)["digest"]}, headers=H)
    assert refused(r, 400, "bad_request")["detail"] == "scratch is not available on node2" and upstream.ops_calls() == []


# ---- a path that a mount point has until the next start is not free ----

def waiting(admin, upstream, how):
    """ct:312 runs and has mp0 at DATA; its removal, or its move to another path, waits for the restart."""
    quiet(upstream)
    upstream.cluster.set_container(312, unused0="scratch:vm-312-disk-5")
    r = post(admin, "312/volumes/mp0/detach", confirm="ci1") if how == "detached" else change(admin, upstream, changes={"mp0": {"mp": "/other"}})
    assert r.status_code == 200 and f"mp={DATA}," in config(upstream)["mp0"]


@pytest.mark.parametrize("how", ["detached", "another path"])
def test_a_new_volume_is_not_mounted_over_one_that_is_still_there(admin, upstream, how):
    waiting(admin, upstream, how)
    refused(change(admin, upstream, add_volumes=[{**NEW, "mp": DATA}]), 400, "bad_request")
    assert len(sent(upstream)) == 1


@pytest.mark.parametrize("how", ["detached", "another path"])
def test_nor_is_an_unused_one(admin, upstream, how):
    waiting(admin, upstream, how)
    refused(post(admin, "312/volumes/unused0/attach", key="mp1", mp=DATA), 400, "bad_request")
    assert len(sent(upstream)) == 1


def test_nor_at_a_path_that_another_volume_gets_at_the_next_start(admin, upstream):
    waiting(admin, upstream, "another path")
    refused(change(admin, upstream, add_volumes=[{**NEW, "mp": "/other"}]), 400, "bad_request")
    refused(post(admin, "312/volumes/unused0/attach", key="mp1", mp="/other"), 400, "bad_request")
    assert len(sent(upstream)) == 1
    assert post(admin, "312/volumes/unused0/attach", key="mp1", mp="/free").status_code == 200


@pytest.mark.parametrize("state", ["running", "locked", "stopped"])
def test_a_path_that_is_given_up_in_the_same_call(admin, upstream, state):
    """mp0 goes to another path and a new volume takes its place. mp0 stays where it is until the restart of a container that runs, or may run."""
    quiet(upstream) if state != "stopped" else stopped(upstream)
    if state == "locked":
        upstream.cluster.set_container(312, lock="backup")
    r = change(admin, upstream, changes={"mp0": {"mp": "/other"}}, add_volumes=[{**NEW, "mp": DATA}])
    if state == "stopped":
        assert r.status_code == 200 and "mp=/other," in config(upstream)["mp0"] and f"mp={DATA}" in config(upstream)["mp1"]
    else:
        assert refused(r, 400, "bad_request")["detail"] == f"Two volumes are mounted at {DATA}" and upstream.ops_calls() == []


# ---- quota: never set, only taken away (an unprivileged container with it does not start) ----

NO_QUOTA = "Quotas are not supported by unprivileged containers: the container would not start."


@pytest.mark.parametrize("how,field,label", [
    ("rootfs", "changes", "rootfs.quota: "), ("mp0", "changes", "mp0.quota: "), ("mp255", "changes", "mp255.quota: "), ("beside others", "changes", "mp0.quota: "),
    ("new", "add_volumes.0.quota", ""), ("second new", "add_volumes.1.quota", ""), ("attach", "quota", "")])
@pytest.mark.parametrize("has", ["", ",quota=1"], ids=["without", "with quota=1"])
def test_a_quota_is_never_set(admin, upstream, how, field, label, has):
    stopped(upstream, mp0=MP0 + has, unused0="scratch:vm-312-disk-5")
    before, asked = dict(config(upstream)), []
    on = {"quota": True}
    upstream.hook = lambda request: asked.append(request.url.path)  # reads count too
    r = {"new": lambda: change(admin, upstream, add_volumes=[{**NEW, **on}]),
         "second new": lambda: change(admin, upstream, add_volumes=[NEW, {**NEW, "key": "mp2", "mp": "/logs", **on}]),
         "attach": lambda: post(admin, "312/volumes/unused0/attach", key="mp1", mp="/data", **on),
         "beside others": lambda: change(admin, upstream, changes={"cores": 2, "mp0": {"ro": True, **on}}),
         }.get(how, lambda: change(admin, upstream, changes={how: on}))()
    assert refused(r, 400, "bad_request")["detail"] == [{"field": field, "msg": f"Value error, {label}{NO_QUOTA}"}]
    assert asked == [] and upstream.ops_calls() == [] and config(upstream) == before


@pytest.mark.parametrize("off", [False, None])
@pytest.mark.parametrize("key,line,want", [
    ("mp0", f"{MP0},quota=1,ro=1", f"{MP0},ro=1"), ("mp0", f"{MP0},quota=0", MP0), ("mp0", MP0, MP0),
    ("rootfs", "scratch:vm-312-disk-0,quota=1,size=12G", "scratch:vm-312-disk-0,size=12G")])
def test_a_quota_is_taken_away(admin, upstream, off, key, line, want):
    stopped(upstream, **{key: line})
    assert change(admin, upstream, changes={key: {"quota": off}}).status_code == 200
    assert params(upstream) == {key: want} and config(upstream)[key] == want


@pytest.mark.parametrize("off", [False, None])
def test_a_volume_that_is_placed_without_a_quota(admin, upstream, off):
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    assert change(admin, upstream, add_volumes=[{**NEW, "quota": off}]).status_code == 200
    assert post(admin, "312/volumes/unused0/attach", key="mp2", mp="/logs", quota=off).status_code == 200
    assert sent(upstream)[0][2]["mp1"] == "scratch:8,mp=/data" and sent(upstream)[1][2]["mp2"] == "scratch:vm-312-disk-5,mp=/logs"


@pytest.mark.parametrize("quota", ["quota=1", "quota=on", "quota=0"])
def test_a_quota_that_is_there_stays_when_another_option_changes(admin, upstream, quota):
    stopped(upstream, mp0=f"scratch:vm-312-disk-1,mp=/var/lib/ci,{quota},size=40G")
    assert change(admin, upstream, changes={"mp0": {"ro": True}}).status_code == 200
    assert params(upstream) == {"mp0": f"scratch:vm-312-disk-1,mp=/var/lib/ci,{quota},size=40G,ro=1"}


# ---- resize ----

@pytest.mark.parametrize("vmid,key", [(312, "rootfs"), (312, "mp0"), (313, "rootfs")])
def test_a_volume_grows(admin, upstream, vmid, key):
    digest = config(upstream, vmid)["digest"]
    r = admin.put(f"{CTS}/node1/{vmid}/volumes/{key}/resize", json={"grow_gb": 3, "digest": digest}, headers=H)
    assert r.status_code == 202 and r.json()["upid"].split(":")[5:7] == ["resize", str(vmid)] and r.json()["node"] == "node1"
    assert sent(upstream) == [("PUT", f"/nodes/node1/lxc/{vmid}/resize", {"disk": key, "size": "+3G", "digest": digest})] and in_reference(sent(upstream))


@pytest.mark.parametrize("value", [0, -1, 65537, 1.5, "3", "+3G", None, True])
def test_it_never_shrinks(admin, upstream, value):
    r = admin.put(f"{CI1}/volumes/mp0/resize", json={"grow_gb": value}, headers=H)
    d = refused(r, 400, "bad_request")["detail"]
    assert value not in (0, -1) or d == [{"field": "grow_gb", "msg": "Value error, Proxmox cannot shrink a volume"}]
    refused(admin.put(f"{CI1}/volumes/mp0/resize", json={"grow_gb": 1, "size": "10G"}, headers=H), 400, "bad_request")
    assert upstream.ops_calls() == []


# ---- move ----

def test_a_stopped_container_s_volume_moves(admin, upstream):
    stopped(upstream)
    for key, keep in (("mp0", True), ("rootfs", False)):
        r = post(admin, f"312/volumes/{key}/move", storage="local-lvm", delete_source=not keep)
        assert r.status_code == 202 and r.json()["upid"].split(":")[5] == "move_volume"
    d = config(upstream)["digest"]
    assert sent(upstream) == [("POST", "/nodes/node1/lxc/312/move_volume", {"volume": "mp0", "storage": "local-lvm", "delete": "0", "digest": d}),
                              ("POST", "/nodes/node1/lxc/312/move_volume", {"volume": "rootfs", "storage": "local-lvm", "delete": "1", "digest": d})]
    assert in_reference(sent(upstream))


def test_what_keeps_a_volume_from_moving(admin, upstream):
    url, body = "312/volumes/mp0/move", {"storage": "local-lvm", "delete_source": True}
    assert refused(post(admin, url, **body), 409, "wrong_state")["detail"] == "Stop the container to move a volume."
    ct = upstream.cluster.set_container(312, status="stopped")
    ct["pending"] = {"set": {}, "delete": []}
    assert refused(post(admin, url, **body), 409, "has_snapshots")["detail"] == (
        "Delete the snapshots, or keep the source volume: Proxmox does not move a volume with snapshots and delete the source.")
    assert refused(post(admin, url, **{**body, "storage": "scratch"}), 400, "bad_request")["detail"] == "mp0 is already on scratch"
    refused(post(admin, url, **{**body, "storage": "backup-a"}), 400, "bad_request")
    assert upstream.ops_calls() == []
    assert post(admin, url, **{**body, "delete_source": False}).status_code == 202  # the source stays: allowed with snapshots


@pytest.mark.parametrize("more", [{"target-vmid": 313}, {"target_vmid": 313}, {"target-volume": "mp3"}, {"bwlimit": 1}, {"volume": "rootfs"}, {"delete_source": None}, {"delete_source": 1}, {"storage": "a,b"}, {"storage": None}])
def test_a_move_has_no_other_parameter(admin, upstream, more):
    stopped(upstream)
    body = {k: v for k, v in {"storage": "local-lvm", "delete_source": True, **more}.items() if v is not None}
    refused(post(admin, "312/volumes/mp0/move", **body), 400, "bad_request")
    assert upstream.ops_calls() == []


# ---- detach, attach, delete ----

def test_the_way_of_a_volume_on_a_stopped_container(admin, upstream):
    """Detached, attached at another place, detached again and deleted. The request never names the volume."""
    stopped(upstream)
    r = post(admin, "312/volumes/mp0/detach", confirm="ci1", digest=config(upstream)["digest"])
    assert r.status_code == 200 and waits(r) == {} and config(upstream)["unused0"] == "scratch:vm-312-disk-1" and params(upstream) == {"delete": "mp0"}
    r = post(admin, "312/volumes/unused0/attach", key="mp7", mp="/data", backup=True, mountoptions=["noatime"], digest=config(upstream)["digest"])
    assert r.status_code == 200, r.text
    assert "unused0" not in config(upstream) and sent(upstream)[1][2]["mp7"] == "scratch:vm-312-disk-1,mp=/data,backup=1,mountoptions=noatime"
    assert set(sent(upstream)[1][2]) == {"mp7", "digest"}
    assert post(admin, "312/volumes/mp7/detach", confirm="ci1").status_code == 200
    r = drop(admin, 312, "unused0", confirm="ci1")
    assert (r.status_code, r.json()) == (200, {"ok": True}) and sent(upstream)[3][2]["delete"] == "unused0" and "unused0" not in config(upstream)
    assert in_reference(sent(upstream)) and all(c[:2] == ("PUT", "/nodes/node1/lxc/312/config") for c in sent(upstream))


def test_on_a_running_container_the_removal_waits(admin, upstream):
    quiet(upstream)
    r = post(admin, "312/volumes/mp0/detach", confirm="ci1")
    assert waits(r) == {"mp0": "deleted"} and config(upstream)["mp0"] == MP0
    text = "mp0 is removed at the next start: revert that first"
    digest = config(upstream)["digest"]
    for r in (post(admin, "312/volumes/mp0/detach", confirm="ci1"), admin.put(f"{CI1}/volumes/mp0/resize", json={"grow_gb": 1}, headers=H), change(admin, upstream, changes={"mp0": {"ro": True}})):
        assert refused(r, 409, "wrong_state")["detail"] == text
    r = post(admin, "312/pending/revert", keys=["mp0"])
    assert r.status_code == 200 and waits(r) == {} and sent(upstream)[1][2] == {"revert": "mp0", "digest": digest}


def test_a_volume_that_only_the_next_start_brings(admin, upstream):
    upstream.cluster.containers[312]["pending"] = {"set": {"mp3": "scratch:vm-312-disk-3,mp=/late,size=1G"}, "delete": []}
    for r in (post(admin, "312/volumes/mp3/detach", confirm="ci1"), admin.put(f"{CI1}/volumes/mp3/resize", json={"grow_gb": 1}, headers=H)):
        assert refused(r, 409, "wrong_state")["detail"] == "mp3 is only there after the next start"
    assert upstream.ops_calls() == []
    assert change(admin, upstream, changes={"mp3": {"ro": True}}).status_code == 200 and params(upstream) == {"mp3": "scratch:vm-312-disk-3,mp=/late,size=1G,ro=1"}


def test_the_name_is_typed_for_a_detach_and_a_delete(admin, upstream):
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    for name in (None, "ci", "CI1", "312"):
        refused(post(admin, "312/volumes/mp0/detach", **({"confirm": name} if name else {})), 409, "confirm_mismatch")
        refused(drop(admin, 312, "unused0", **({"confirm": name} if name else {})), *((409, "confirm_mismatch") if name else (400, "bad_request")))
    assert upstream.ops_calls() == []


@pytest.mark.parametrize("more", [
    {"volume": "scratch:vm-313-disk-0"}, {"volid": "scratch:vm-313-disk-0"}, {"unused0": "x"}, {"storage": "scratch"}, {"size_gb": 1}, {"key": "rootfs"}, {"key": "unused1"}, {"key": "mp256"}, {"key": None},
    {"mp": None}, {"mp": "/a/.."}, {"mp": "/a,volume=scratch:vm-313-disk-0"}, {"idmap": "passthrough"}, {"digest": "x"}])
def test_an_attach_names_no_volume(admin, upstream, more):
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    refused(post(admin, "312/volumes/unused0/attach", **{k: v for k, v in {"key": "mp1", "mp": "/data", **more}.items() if v is not None}), 400, "bad_request")
    assert upstream.ops_calls() == []


def test_an_attach_goes_to_a_free_place(admin, upstream):
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    refused(post(admin, "312/volumes/unused0/attach", key="mp0", mp="/data"), 409, "slot_in_use")
    refused(post(admin, "312/volumes/unused0/attach", key="mp1", mp="/var/lib/ci"), 400, "bad_request")
    refused(post(admin, "312/volumes/unused3/attach", key="mp1", mp="/data"), 404, "not_found")
    assert upstream.ops_calls() == []


ROUTES = [("PUT", "{}/resize", {"grow_gb": 1}), ("POST", "{}/move", {"storage": "local-lvm", "delete_source": True}), ("POST", "{}/detach", {"confirm": "ci1"}),
          ("POST", "{}/attach", {"key": "mp1", "mp": "/data"}), ("DELETE", "{}", {"confirm": "ci1"})]


@pytest.mark.parametrize("method,path,body", ROUTES, ids=["resize", "move", "detach", "attach", "delete"])
def test_which_keys_a_volume_route_takes(admin, upstream, method, path, body):
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    right = {"resize": ("rootfs", "mp0"), "move": ("rootfs", "mp0"), "detach": ("mp0",)}.get(path[3:], ("unused0",))
    for key in ("rootfs", "mp0", "unused0", "net0", "dev0", "hookscript", "mp256", "mp00", "mp0,rootfs", "mp0%0A", "unused256", "lock", "scratch:vm-312-disk-1"):
        if key not in right:
            refused(admin.request(method, f"{CI1}/volumes/{path.format(key)}", json=body, headers=H), 400, "bad_request")
    missing = "unused9" if right == ("unused0",) else "mp9"
    refused(admin.request(method, f"{CI1}/volumes/{path.format(missing)}", json=body, headers=H), 404, "not_found")
    assert upstream.ops_calls() == []


# ---- protection, an ID mapping, the digest ----

def everything(admin, upstream):
    return [change(admin, upstream, changes={"mp0": {"ro": True}}), *(admin.request(m, f"{CI1}/volumes/{p.format(k)}", json=b, headers=H)
                                                                    for (m, p, b), k in zip(ROUTES, ("mp0", "mp0", "mp0", "unused0", "unused0")))]


def test_protection_keeps_every_volume_as_it_is(admin, upstream):
    stopped(upstream, unused0="scratch:vm-312-disk-5", protection=1)
    for r in [*everything(admin, upstream), change(admin, upstream, changes={"rootfs": {"acl": True}}), change(admin, upstream, add_volumes=[NEW]),
              change(admin, upstream, changes={"cores": 2}, add_volumes=[NEW])]:
        assert refused(r, 409, "protected")["detail"] == "Protection is on: turn it off in Options first"
    assert upstream.ops_calls() == []
    assert change(admin, upstream, changes={"cores": 2, "net0": {"name": "eth0", "bridge": "vmbr0"}}).status_code == 200  # no volume
    assert admin.put(f"{CI1}/options", json={"protection": False}, headers=H).status_code == 200  # turned off here
    assert all(r.status_code in (200, 202) or r.json()["error"] == "not_found" for r in everything(admin, upstream))


@pytest.mark.parametrize("where", ["config", "pending"])
def test_a_volume_with_an_id_mapping_is_not_edited(admin, upstream, where):
    line = "scratch:vm-312-disk-1,mp=/var/lib/ci,idmap=u:0:100000:65536,size=40G"
    ct = stopped(upstream, **({"mp0": line} if where == "config" else {}))
    if where == "pending":
        ct["pending"] = {"set": {"mp0": line}, "delete": []}
    for r in everything(admin, upstream)[:4]:
        assert refused(r, 409, "idmap")["detail"].startswith("mp0 has its own ID mapping (idmap).")
    assert upstream.ops_calls() == []
    assert change(admin, upstream, changes={"cores": 2}).status_code == 200  # the container itself is managed


@pytest.mark.parametrize("method,path,body", ROUTES[:4], ids=["resize", "move", "detach", "attach"])
def test_each_volume_route_with_an_old_digest(admin, upstream, method, path, body):
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    url = f"{CI1}/volumes/{path.format('unused0' if 'attach' in path else 'mp0')}"
    refused(admin.request(method, url, json={**body, "digest": "ab12"}, headers=H), 409, "conflict")
    assert upstream.ops_calls() == []


def test_an_unused_volume_is_deleted_only_when_it_is_the_one_that_was_seen(admin, upstream):
    """The page showed disk-5 as unused0. Meanwhile that one was deleted and the volume with the data was detached: it is unused0 now."""
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    seen = config(upstream)["digest"]
    upstream.cluster.set_container(312, mp0=None, unused0="scratch:vm-312-disk-1", digest="a" * 40)
    refused(drop(admin, 312, "unused0", confirm="ci1", digest=seen), 409, "conflict")
    assert upstream.ops_calls() == []
    assert drop(admin, 312, "unused0", confirm="ci1", digest="a" * 40).status_code == 200


def test_a_revert_takes_the_digest_too(admin, upstream):
    refused(post(admin, "312/pending/revert", keys=["features"], digest="ab12"), 409, "conflict")
    assert upstream.ops_calls() == []
    assert post(admin, "312/pending/revert", keys=["features"], digest=config(upstream)["digest"]).status_code == 200


def test_the_digest_of_a_delete_and_a_revert_is_one_and_is_in_the_audit_log(admin, upstream, audit_dir):
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    refused(drop(admin, 312, "unused0", confirm="ci1", digest="x"), 400, "bad_request")
    refused(post(admin, "312/pending/revert", keys=["features"], digest="x"), 400, "bad_request")
    assert upstream.ops_calls() == []
    drop(admin, 312, "unused0", confirm="ci1", digest="ab12")
    post(admin, "312/pending/revert", keys=["features"], digest="ab12")
    assert [x["params"]["digest"] for x in audit_lines(audit_dir) if x["phase"] == "attempt"] == ["ab12", "ab12"]


def test_the_digest_goes_along_also_when_the_request_has_none(admin, upstream):
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    was = []

    def note(request):
        if request.method != "GET":
            was.append(config(upstream)["digest"])
    upstream.hook = note
    assert all(r.status_code in (200, 202) for r in (post(admin, "312/volumes/unused0/attach", key="mp1", mp="/data"), post(admin, "312/volumes/mp1/detach", confirm="ci1"),
                                                     drop(admin, 312, "unused0", confirm="ci1"), admin.put(f"{CI1}/volumes/mp0/resize", json={"grow_gb": 1}, headers=H)))
    assert len(was) == 4 == len(set(was)) and [c[2]["digest"] for c in sent(upstream)] == was


# ---- after a conflict the page reads anew ----

def page(admin, upstream, vmid=312):
    """The digests of the config and of the pending list that the page gets, the memory in each, and how many reads of the two reached Proxmox."""
    n = len(upstream.calls)
    ct, pending = (admin.get(f"/api/v1/vms/node1/{vmid}{tail}").json() for tail in ("", "/pending"))
    memory = next(r["value"] for r in pending["data"] if r["key"] == "memory")
    return (ct["data"]["config"]["digest"], pending["digest"], ct["data"]["config"]["memory"], memory), len(
        [c for c in upstream.calls[n:] if c.url.path.endswith((f"{vmid}/config", f"{vmid}/pending"))])


@pytest.mark.parametrize("by_proxmox", [False, True], ids=["our check", "Proxmox"])
def test_the_page_is_read_again_after_a_conflict(admin, upstream, by_proxmox):
    """Both lists are kept for 10 seconds. The person who is told to look again must not get the old ones, whoever found the conflict."""
    quiet(upstream)
    (seen, *_), _ = before = page(admin, upstream)
    other = page(admin, upstream, 313)[0]
    new = {"memory": 3072, "digest": "a" * 40}
    if by_proxmox:  # the change of somebody else comes between our check and Proxmox's
        def meanwhile(path, p):
            if "digest" in p:
                upstream.cluster.set_container(312, **new)
                return 500, {"data": None, "message": "detected modified configuration - file changed by other user? Try again.\n"}
        upstream.override = meanwhile
    else:
        upstream.cluster.set_container(312, **new)
        assert page(admin, upstream) == (before[0], 0)
    refused(admin.put(f"{CI1}/resources", json={"changes": {"cores": 3}, "digest": seen}, headers=H), 409, "conflict")
    assert len(sent(upstream)) == by_proxmox
    assert page(admin, upstream) == (("a" * 40, "a" * 40, 3072, 3072), 3)  # the config is read twice: as it runs, and with what waits
    assert page(admin, upstream, 313) == (other, 0)  # another guest's stay


def test_the_page_is_read_again_after_a_change(admin, upstream):
    """The same for a change that was made: the config and the pending list, each with its own cache key, come fresh from Proxmox."""
    quiet(upstream)
    before, _ = page(admin, upstream)
    other = page(admin, upstream, 313)[0]
    assert page(admin, upstream) == (before, 0)
    r = admin.put(f"{CI1}/resources", json={"changes": {"memory": 3072}, "digest": before[0]}, headers=H)
    assert r.status_code == 200, r.text
    after, reads = page(admin, upstream)
    assert after[2:] == (3072, 3072) != before[2:] and reads == 3
    assert page(admin, upstream, 313) == (other, 0)


@pytest.mark.parametrize("body,status,error", [
    ({"changes": {"net0": {"name": "eth0", "bridge": "vmbr9"}}}, 400, "bad_request"), ({"changes": {"cores": 0}}, 400, "bad_request"),
    ({"add_volumes": [{**NEW, "key": "mp0"}]}, 409, "slot_in_use")], ids=["no such bridge", "bad value", "slot in use"])
def test_another_refusal_leaves_what_was_read(admin, upstream, body, status, error):
    before, _ = page(admin, upstream)
    refused(change(admin, upstream, **body), status, error)
    assert page(admin, upstream) == (before, 0) and sent(upstream) == []


# ---- pending/revert ----

def test_a_pending_change_is_taken_back(admin, upstream):
    r = post(admin, "312/pending/revert", keys=["nameserver", "features"])
    assert r.status_code == 200 and waits(r) == {"searchdomain": "lab.acme.example"} and params(upstream) == {"revert": "nameserver,features"}
    assert config(upstream)["features"] == "nesting=1" and config(upstream)["nameserver"] == "10.20.0.60 10.20.0.61"


def test_only_what_waits_and_only_what_is_edited_here(admin, upstream):
    assert refused(post(admin, "312/pending/revert", keys=["nameserver", "swap", "mp0"]), 409, "not_pending")["detail"] == "Nothing pending for swap, mp0"
    upstream.cluster.containers[312]["pending"]["set"].update(entrypoint="/bin/sh", cmode="shell")
    for keys in (["cmode"], ["nameserver", "cmode"], ["entrypoint"], ["nameserver", "entrypoint"], ["nesting"], ["digest"], ["revert"]):
        refused(post(admin, "312/pending/revert", keys=keys), 400, "bad_request")
    for body in ({}, {"keys": []}, {"keys": "features"}, {"keys": ["features", "features"]}, {"keys": ["features,entrypoint"]}, {"keys": ["features"], "delete": "mp0"}):
        refused(post(admin, "312/pending/revert", **body), 400, "bad_request")
    refused(admin.post(f"{WIKI1}/pending/revert", json={"keys": ["features"]}, headers=H), 409, "not_pending")
    refused(post(admin, "314/pending/revert", keys=["features"]), 409, "template")
    assert upstream.ops_calls() == []


def test_the_audit_line_says_which_key_it_was(admin, upstream, audit_dir):
    """The log's redaction takes out fields with "key" in their name: these routes write theirs under other names."""
    stopped(upstream, unused0="scratch:vm-312-disk-5")
    post(admin, "312/volumes/unused0/attach", key="mp1", mp="/data")
    post(admin, "312/pending/revert", keys=["nameserver"])
    lines = [x for x in audit_lines(audit_dir) if x["phase"] == "attempt"]
    assert lines[0]["target"]["volume"] == "unused0" and lines[0]["params"] == {"mp1": {"mp": "/data"}} and lines[1]["params"] == {"revert": ["nameserver"]}
    assert not re.search(r"vm-312-disk", str(lines))
