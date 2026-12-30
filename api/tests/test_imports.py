# SPDX-License-Identifier: AGPL-3.0-or-later
"""What is in an OVA, a disk image or a VM of an ESXi host (app/imports.py): GET …/storage/{storage}/import."""
import asyncio
import copy
import json

import pytest

from tests.conftest import ENDPOINTS
from tests.importlab import ESX, GIB, LOCAL, LONG, MIB, Lab

VM_KEYS = {"name", "ostype", "cores", "sockets", "memory", "bios", "scsihw"}


@pytest.fixture
def lab(upstream):
    upstream.override = lab = Lab()
    return lab


@pytest.fixture
def look(make, lab):
    c = make(role="viewer")

    def _look(volume, node="node2", storage=None, status=200):
        r = c.get(f"/api/v1/nodes/{node}/storage/{storage or volume.split(':')[0]}/import", params={"volume": volume})
        assert r.status_code == status, r.text
        return r.json()["data"] if status == 200 else r.json()
    return _look


def codes(d):
    return [(p["code"], p["level"]) for p in d["problems"]]


def test_an_ova_with_one_disk(look, lab):
    d = look(LOCAL + "one-disk.ova")
    assert len(d.pop("seen")) == 64
    assert d == {
        "volid": LOCAL + "one-disk.ova", "name": "one-disk.ova", "kind": "ova", "format": "ova", "size": 700 * MIB,
        "vm": {"name": "shop-app", "ostype": "l26", "cores": 2, "sockets": 1, "memory": 2048, "bios": "seabios", "scsihw": "pvscsi"},
        "disks": [{"key": "scsi0", "file": "one-disk-disk1.vmdk", "size": 16 * GIB}], "nets": [{"key": "net0", "model": "vmxnet3", "mac": None}],
        "needs_working": True, "working": [{"storage": "files-smb", "avail": 200 * GIB, "shared": True}], "problems": []}
    assert lab.asked == [LOCAL + "one-disk.ova"]


def test_two_disks_come_in_their_order_and_a_name_may_have_spaces(look):
    d = look(LOCAL + "two-disks.ova")
    assert d["disks"] == [{"key": "scsi0", "file": "system.vmdk", "size": 20 * GIB}, {"key": "scsi1", "file": "data disk 2.vmdk", "size": 40 * GIB}]
    assert d["nets"] == [{"key": "net0", "model": "vmxnet3", "mac": "00:50:56:01:02:03"}, {"key": "net1", "model": "e1000", "mac": None}]
    assert d["problems"] == []


def test_the_boot_disk_is_the_first(look, lab):
    lab.things[LOCAL + "two-disks.ova"][1]["create-args"]["boot"] = "order=scsi1"
    assert [x["key"] for x in look(LOCAL + "two-disks.ova")["disks"]] == ["scsi1", "scsi0"]


def test_uefi_and_a_name_that_is_not_allowed(look):
    d = look(LOCAL + "efi.ova")
    assert (d["vm"]["bios"], d["vm"]["ostype"], d["vm"]["name"]) == ("ovmf", "win11", "Desk-7-acme-example")
    assert codes(d) == [("name_changed", "warn"), ("efi_state_lost", "warn")]


def test_an_efi_disk_is_no_disk(look, lab):
    """Proxmox may name it among the disks, or in the settings."""
    v = LOCAL + "one-disk.ova"
    lab.things[v][1]["disks"]["efidisk0"] = {"volid": f"{v}/nvram.raw", "size": "4194304"}
    d = look(v)
    assert ([x["key"] for x in d["disks"]], d["vm"]["bios"], codes(d)) == (["scsi0"], "ovmf", [("efi_state_lost", "warn")])
    del lab.things[v][1]["disks"]["efidisk0"]
    lab.things[v][1]["create-args"]["efidisk0"] = "1"
    assert look(v)["vm"]["bios"] == "ovmf"


@pytest.mark.parametrize("name, code", [("no-disk.ova", "no_disk"), ("damaged.ova", "not_readable"), ("lonely.ovf", "not_readable"), ("two..dots.ova", "not_readable")])
def test_what_stops_an_import(look, lab, name, code):
    d = look(LOCAL + name)
    assert codes(d) == [(code, "stop")] and d["problems"][0]["fix"]
    assert (d["vm"] is None) == (code == "not_readable") and d["disks"] == []
    assert lab.asked == ([] if name in ("lonely.ovf", "two..dots.ova") else [LOCAL + name])


@pytest.mark.parametrize("answer", [None, [], "x", {}, {"type": "vm"}, {"type": "ct", "create-args": {}}, {"type": "vm", "create-args": []}])
def test_an_answer_that_is_no_description(look, lab, answer):
    lab.things[LOCAL + "one-disk.ova"] = (MIB, answer)
    assert codes(look(LOCAL + "one-disk.ova")) == [("not_readable", "stop")]


@pytest.mark.parametrize("name, size, shown", [("disk.vmdk", 300 * MIB, None), ("disk.raw", 4 * GIB, 4 * GIB)])
def test_a_plain_disk_image(look, lab, name, size, shown):
    """Proxmox has no description of it and is not asked for one. How large the disk in a .vmdk is, its file does not say."""
    d = look(LOCAL + name)
    assert (d["kind"], d["format"], d["size"], d["vm"], d["nets"], d["needs_working"], d["working"]) == ("disk", name.split(".")[1], size, None, [], False, [])
    assert d["disks"] == [{"key": "disk0", "file": name, "size": shown}]
    assert codes(d) == ([] if shown else [("disk_size_unknown", "warn")]) and lab.asked == []


def test_a_vm_of_an_esxi_host(look, lab):
    d = look(ESX + "print server/print server.vmx")
    assert (d["kind"], d["format"], d["size"], d["name"], d["needs_working"]) == ("esxi", "vmx", None, "print server", False)
    assert d["vm"] == {"name": "print-server", "ostype": "win10", "cores": 4, "sockets": 1, "memory": 8192, "bios": "ovmf", "scsihw": "pvscsi"}
    assert d["disks"] == [{"key": "scsi0", "file": "print server.vmdk", "size": 60 * GIB}]
    assert d["nets"] == [{"key": "net0", "model": "e1000e", "mac": "00:50:56:0A:0B:0C"}] and codes(d) == [("efi_state_lost", "warn")]


def test_a_vm_that_runs_on_the_esxi_host(look):
    d = look(ESX + "busy/busy.vmx")
    assert codes(d) == [("guest_running", "stop"), ("cdrom_ignored", "warn")]
    assert d["problems"][0]["fix"] == "Shut it down on ESXi first" and "tools.iso" in d["problems"][1]["text"]


def test_no_working_storage(look, lab):
    lab.images = [{**lab.images[1], "active": 0}, lab.images[0], {**lab.images[1], "storage": "off", "enabled": 0}, "junk"]
    d = look(LOCAL + "one-disk.ova")
    assert d["working"] == [] and codes(d) == [("no_working_storage", "stop")] and "Disk image" in d["problems"][0]["fix"]


def test_hostile_texts(look, lab):
    """Nothing but checked values and cut texts comes out, and only the one disk that is really in this file."""
    d = look(LOCAL + "hostile.ova")
    assert set(d["vm"]) == VM_KEYS
    assert d["vm"] == {"name": "bad-31m-name-start-1", "ostype": "other", "cores": 1, "sockets": 1, "memory": 512, "bios": "seabios", "scsihw": None}
    assert d["disks"] == [{"key": "scsi0", "file": "ok.vmdk", "size": GIB}, {"key": "sata0", "file": "big.vmdk", "size": None}]
    assert d["nets"] == [{"key": "net0", "model": "unknown", "mac": None}, {"key": "net1", "model": "unknown", "mac": None}]
    assert [c for c, _ in codes(d)].count("disk_unsupported") == 9
    text = json.dumps(d, ensure_ascii=False)
    for bad in ("\x1b", "\u202e", "-monitor", "hookscript", "hostpci", "secret-looking", LONG[:300]):
        assert bad not in text
    other = next(p for p in d["problems"] if p["code"] == "other")
    assert other["text"].startswith("brand-new key xxx") and len(other["text"]) == 200
    assert all(len(p["text"]) < 400 for p in d["problems"])


def test_a_new_warning_of_proxmox_is_shown_as_text(look, lab):
    lab.things[LOCAL + "one-disk.ova"][1]["warnings"].append({"type": "tpm-state-lost", "key": "tpmstate0"})
    assert look(LOCAL + "one-disk.ova")["problems"] == [{"code": "other", "level": "warn", "text": "tpm-state-lost tpmstate0", "fix": None}]


def test_seen_says_whether_it_is_still_the_same(look, lab):
    v = LOCAL + "two-disks.ova"
    first = look(v)["seen"]
    size, meta = lab.things[v]
    lab.things[v] = (size, {**meta, "disks": dict(reversed(meta["disks"].items())), "net": dict(reversed(meta["net"].items()))})  # Proxmox has no order
    lab.images = []  # the node's storages are not the file's
    assert look(v)["seen"] == first
    seen = {first}
    for change in (lambda m: m["create-args"].update(cores="3"), lambda m: m["disks"]["scsi1"].update(size="1"),
                   lambda m: m["disks"]["scsi1"].update(volid=f"{v}/other.vmdk"), lambda m: m["net"]["net0"].update(macaddr="00:50:56:01:02:04"),
                   lambda m: m["warnings"].append({"type": "guest-is-running"})):
        now = copy.deepcopy(meta)
        change(now)
        lab.things[v] = (size, now)
        seen.add(look(v)["seen"])
    lab.things[v] = (size + 1, meta)
    seen.add(look(v)["seen"])
    assert len(seen) == 7


# ---- only what stands in the storage's list ----

@pytest.mark.parametrize("volume, storage", [
    (LOCAL + "gone.ova", None), (LOCAL + "one-disk.ova/one-disk-disk1.vmdk", None), (LOCAL + "../one-disk.ova", None), ("local:iso/one-disk.ova", None),
    (ESX + "busy/busy.vmx", "local"), (LOCAL + "one-disk.ova", "esx-lab"), ("", "local"), ("import/one-disk.ova", "local"), (LOCAL + "ONE-DISK.OVA", None)])
def test_a_volume_that_the_storage_does_not_list(look, lab, volume, storage):
    assert look(volume, storage=storage, status=404)["error"] == "not_found"
    assert lab.asked == []


@pytest.mark.parametrize("volume", [LOCAL + "a\n.ova", LOCAL + "a\u202e.ova", LOCAL + "x" * 1100 + ".ova"])
def test_a_volume_that_cannot_be_one(look, lab, volume):
    look(volume, storage="local", status=400)
    assert lab.asked == []


@pytest.mark.parametrize("node, storage, status", [("node9", "local", 400), ("node2", "san-vm", 400), ("node2", "nowhere", 404), ("node2", "a%2Cb", 400)])
def test_other_places(make, lab, node, storage, status):
    r = make().get(f"/api/v1/nodes/{node}/storage/{storage}/import", params={"volume": LOCAL + "one-disk.ova"})
    assert r.status_code == status


def test_without_a_role_there_is_no_answer(make, lab, jwks, clock):
    c = make(role=None)
    assert c.get("/api/v1/nodes/node2/storage/local/import", params={"volume": LOCAL + "one-disk.ova"}).status_code == 401


# ---- Proxmox does not answer ----

def test_a_damaged_file_is_not_the_clusters_fault(make, upstream, lab):
    """A 500 about one file must not mark the endpoint bad: every page would lose the cluster."""
    c = make()
    for _ in range(2):
        assert c.get("/api/v1/nodes/node2/storage/local/import", params={"volume": LOCAL + "damaged.ova"}).status_code == 200
    assert set(upstream.endpoints_called()) == {ENDPOINTS[0]}


@pytest.mark.parametrize("status, answer", [(500, (502, "pve_error")), (595, (502, "pve_error")), (403, (502, "pve_unauthorized"))])
def test_the_list_cannot_be_read(look, lab, status, answer):
    lab.content_status = status
    assert look(ESX + "busy/busy.vmx", status=answer[0])["error"] == answer[1]


@pytest.mark.parametrize("status, answer", [(596, 502), (403, 502)])
def test_the_description_cannot_be_asked_for(look, lab, status, answer):
    lab.things[LOCAL + "one-disk.ova"] = (MIB, status)
    look(LOCAL + "one-disk.ova", status=answer)


def test_a_host_that_is_silent(look, upstream):
    import httpx

    def hook(request):
        if request.url.path.endswith("/import-metadata"):
            raise httpx.ReadTimeout("timed out", request=request)
    upstream.hook = hook
    got = look(ESX + "busy/busy.vmx", status=502)
    assert got["error"] == "pve_error" and "node2" in got["detail"]


def test_no_endpoint_at_all(look, upstream):
    upstream.broken = dict.fromkeys(ENDPOINTS, "connect")
    assert look(LOCAL + "one-disk.ova", status=503)["error"] == "cluster_unreachable"


@pytest.mark.parametrize("volume", ["import/../x.ova", "import/a,b.ova", "import/a\nb.ova", "", "x" * 1025])
def test_the_client_refuses_such_a_volume_by_itself(make, volume):
    client = make().app.state.clusters["acme-lab"].client
    with pytest.raises(ValueError):
        asyncio.run(client.node_get("/nodes/node2/storage/local/import-metadata", {"volume": volume}))
    with pytest.raises(ValueError):  # and any such value for another path
        asyncio.run(client.get("/nodes/node2/storage/local/content", {"volume": "import/a.ova"}))


def test_the_user_name_of_a_storage_is_not_passed_on(make, lab, upstream):
    """Every viewer reads the storages' settings; the name that Proxmox signs in with there is not for them."""
    plain = upstream.override

    def with_name(path, params):
        got = plain(path, params)
        if path == "/storage":
            return 200, {"data": [{**x, "username": "root"} for x in got[1]["data"]]}
        return got
    upstream.override = with_name
    rows = make(role="viewer").get("/api/v1/storage/config").json()["data"]
    assert any(x["storage"] == "esx-lab" and x["server"] == "10.20.0.90" for x in rows)
    assert not [x for x in rows if "username" in x]
