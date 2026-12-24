# SPDX-License-Identifier: AGPL-3.0-or-later
"""Backup lists: Proxmox shows backup volumes only to a token with more rights than PVEAuditor.

GET nodes/node1/storage/{backup-a|backup-a-enc|backup-b-enc}/content
?content=backup&vmid=224 returns 0 entries with the read token (Proxmox lists backup volumes only to a token with
VM.Backup + Datastore.AllocateSpace, which PVEAuditor lacks) and 13 with the ops token. The three storages are 'pbs'
storages on the same PBS server (10.20.30.34) and datastore ('store1'): the same 13 snapshots appear three times,
encrypted (a made-up fingerprint). The storage config is fixtures/acme-lab/storage_cfg.json, with `encryption-key` on backup-a-enc and backup-b-enc.
"""

import json
from datetime import datetime, timezone

import pytest

from tests.conftest import WRITE_HEADERS

STORAGES = ("backup-a", "backup-a-enc", "backup-b-enc")
FINGERPRINT = "4d:07:e2:59:3e:61:0f:7c:22:9a:41:c5:d0:6e:88:17:4b:fa:93:20:6d:c1:5e:07:a8:39:b4:72:e9:11:c6:5d"  # made up
T0 = 1_791_082_800  # 2026-10-04 03:00 UTC


def snapshots(storage: str) -> list[dict]:
    """The 13 snapshots of VM 224 as Proxmox lists them through `storage` (the same ones through each)."""
    out = []
    for i in range(13):
        t = T0 - i * 86_400
        stamp = datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        row = {"volid": f"{storage}:backup/vm/224/{stamp}", "format": "pbs-vm", "size": 21_000_000_000 + i * 1_000_000,
               "ctime": t, "content": "backup", "vmid": 224, "subtype": "qemu", "notes": "files1 nightly",
               "protected": 1 if i == 12 else 0, "encrypted": FINGERPRINT,
               "verification": {"state": "ok" if i % 2 == 0 else "failed", "upid": "UPID:pbs:0:0:0:verify::root@pam:"}}
        if i == 3:
            del row["encrypted"]  # one unencrypted snapshot (taken through backup-a): restorable through any of them
        out.append(row)
    return out


@pytest.fixture
def files1(upstream):
    for s in STORAGES:
        upstream.cluster.content[s] = [r for r in upstream.cluster.content.get(s, []) if r.get("vmid") != 224] + snapshots(s)
    return upstream


def backup_gets(upstream) -> list[tuple[str, dict, str]]:
    """(path, params, token) of every storage-content GET for backups that reached the cluster."""
    out = []
    for r in upstream.calls:
        p = r.url.path[len("/api2/json"):]
        if r.method == "GET" and p.endswith("/content") and dict(r.url.params).get("content") == "backup":
            tok = "ops" if r in upstream.writes else "read"
            out.append((p, dict(r.url.params), tok))
    return out


def audit_lines(audit_dir):
    return [json.loads(x) for p in sorted(audit_dir.iterdir()) for x in p.read_text().splitlines()]


def test_the_read_token_sees_no_backups_in_the_mock_as_in_proxmox(make, files1):
    """The mock behaves as Proxmox does: the shape the fix is tested against. The API asks with the ops token."""
    c = make(role="viewer")
    assert len(c.get("/api/v1/vms/node1/224/backups").json()["data"]["backups"]) == 13
    read = [r for r in files1.calls if r not in files1.writes]
    assert not any(r.url.path.endswith("/content") for r in read)  # nothing asked with the read token
    q = {"content": "backup", "vmid": "224"}
    for s in STORAGES:
        files1.cluster.token = "read"
        assert files1.cluster.read(f"/nodes/node1/storage/{s}/content", q)[1]["data"] == []
        files1.cluster.token = "ops"
        assert len(files1.cluster.read(f"/nodes/node1/storage/{s}/content", q)[1]["data"]) == 13


def test_vm_backups_lists_each_snapshot_once_via_all_three_storages(make, files1):
    c = make(role="viewer")
    d = c.get("/api/v1/vms/node1/224/backups").json()["data"]
    assert d["listed_with"] == "ops" and d["note"] is None and d["errors"] == []
    b = d["backups"]
    assert len(b) == 13  # not 39, not 0
    assert len({x["volid"].split(":", 1)[1] for x in b}) == 13
    for x in b:
        assert x["storages"] == list(STORAGES)
        assert set(x) >= {"size", "ctime", "notes", "protected", "verification", "encrypted"}
        assert x["volids"] == {s: f"{s}:{x['volid'].split(':', 1)[1]}" for s in STORAGES}
    enc = [x for x in b if x["encrypted"]]
    plain = [x for x in b if not x["encrypted"]]
    assert len(enc) == 12 and len(plain) == 1
    # an encrypted snapshot is restored through a storage that has the key (the first, in config order)
    assert all(x["storage"] == "backup-a-enc" and x["volid"].startswith("backup-a-enc:") for x in enc)
    assert all(x["decrypts"] == ["backup-a-enc", "backup-b-enc"] for x in enc)
    # an unencrypted one through any: the first
    assert plain[0]["storage"] == "backup-a" and plain[0]["decrypts"] == []
    assert b[0]["ctime"] == T0 and b[0]["notes"] == "files1 nightly" and b[0]["verification"] == "ok"
    assert b[-1]["protected"] == 1 and b[1]["verification"] == "failed"
    assert [x["ctime"] for x in b] == sorted((x["ctime"] for x in b), reverse=True)
    pbs = next(loc for loc in d["locations"] if loc["type"] == "pbs")
    assert pbs == {"type": "pbs", "storages": list(STORAGES), "decrypts": ["backup-a-enc", "backup-b-enc"],
                   "server": "10.20.30.34", "datastore": "store1", "namespace": None}


def test_the_ops_token_reads_backups_only_once_per_location_not_audited_cached_60_s(make, files1, clock, audit_dir):
    c = make(role="viewer")
    c.get("/api/v1/vms/node1/224/backups")
    gets = backup_gets(files1)
    pbs = [g for g in gets if "/backup-" in g[0]]
    assert len(pbs) == 1 and pbs[0][2] == "ops"  # one location, one read
    assert pbs[0][1] == {"content": "backup", "vmid": "224"}
    assert all(tok == "ops" for _, _, tok in gets)
    # nothing but these GETs went with the ops token, and nothing was audited as a write
    assert all(r.method == "GET" and r.url.path.endswith("/content") for r in files1.writes)
    assert not audit_dir.exists() or audit_lines(audit_dir) == []
    # cached 60 s
    n = len(backup_gets(files1))
    clock.t += 59
    c.get("/api/v1/vms/node1/224/backups")
    assert len(backup_gets(files1)) == n  # (the storage config has its own, shorter cache)
    clock.t += 2
    c.get("/api/v1/vms/node1/224/backups")
    assert len(backup_gets(files1)) > len(gets)


def test_without_an_ops_token_the_list_says_why_it_is_empty(make, files1):
    c = make(role="viewer", writes=False)
    d = c.get("/api/v1/vms/node1/224/backups").json()["data"]
    assert d["backups"] == [] and d["listed_with"] == "read"
    assert "VM.Backup" in d["note"] and "Datastore.AllocateSpace" in d["note"]


def test_the_encryption_key_never_leaves_the_api(make, files1):
    c = make(role="viewer")
    for url in ("/api/v1/vms/node1/224/backups", "/api/v1/nodes/node1/storage/backup-a-enc/content?content=backup"):
        text = c.get(url).text
        assert "encryption-key" not in text and "<redacted>" not in text


def test_storage_content_lists_the_storages_own_volumes_with_the_location_and_restore_storage(make, files1):
    c = make(role="viewer")
    rows = c.get("/api/v1/nodes/node1/storage/backup-a/content?content=backup&vmid=224").json()["data"]
    assert len(rows) == 13 and all(r["volid"].startswith("backup-a:") and r["storage"] == "backup-a" for r in rows)
    assert all(r["storages"] == list(STORAGES) for r in rows)
    assert {r["restore_via"] for r in rows if r["encrypted"]} == {"backup-a-enc"}
    assert {r["restore_via"] for r in rows if not r["encrypted"]} == {"backup-a"}
    own = c.get("/api/v1/nodes/node1/storage/backup-b-enc/content?content=backup&vmid=224").json()["data"]
    assert {r["restore_via"] for r in own if r["encrypted"]} == {"backup-b-enc"}  # it has the key itself
    assert all(tok == "ops" for *_, tok in backup_gets(files1))


def test_restore_of_an_encrypted_snapshot_needs_a_storage_with_the_key(make, files1, audit_dir):
    admin = make(role="admin")
    snap = "backup/vm/224/2026-10-03T03:00:00Z"
    r = admin.post("/api/v1/vms/node1/restore", json={"archive": f"backup-a:{snap}", "vmid": 9106}, headers=WRITE_HEADERS)
    assert r.status_code == 409 and r.json()["error"] == "no_encryption_key"
    assert "backup-a-enc, backup-b-enc" in r.json()["detail"]
    assert not [w for w in files1.writes if w.method == "POST"]
    r = admin.post("/api/v1/vms/node1/restore", json={"archive": f"backup-a-enc:{snap}", "vmid": 9106}, headers=WRITE_HEADERS)
    assert r.status_code == 202, r.text
    posts = [w for w in files1.writes if w.method == "POST"]
    assert len(posts) == 1 and posts[0].url.path.endswith("/nodes/node1/qemu")
    # the write is audited; the backup listings (the refused try's and this one's archive check) are not
    lines = audit_lines(audit_dir)
    assert lines and all("9106" in json.dumps(x) for x in lines)
    assert not any("content=backup" in json.dumps(x) or '"content": "backup"' in json.dumps(x) for x in lines)


def test_restore_of_the_unencrypted_snapshot_through_any_of_them(make, files1):
    admin = make(role="admin")
    snap = "backup/vm/224/2026-10-01T03:00:00Z"  # i == 3: not encrypted
    r = admin.post("/api/v1/vms/node1/restore", json={"archive": f"backup-a:{snap}", "vmid": 9107}, headers=WRITE_HEADERS)
    assert r.status_code == 202, r.text
