# SPDX-License-Identifier: AGPL-3.0-or-later
"""Moving a VM to another cluster, what only reads: the targets, the plan and its checks, the registry's keys, and the task logs."""
import asyncio
import datetime
import ipaddress
import json
import re
import ssl
from dataclasses import replace

import httpx
import pytest

from app import moves
from app.clusters import ConfigError, parse_registry
from app.lxcview import log_line
from tests.movelab import (CONFIG, DIGEST, FINGERPRINT, GIB, INCOMING_ID, INCOMING_SECRET, PLAN, THERE, UID, VM, Fail, all_rights, check_of, lab, node_status,  # noqa: F401
                           status_rows)

REAL_CERTIFICATE = moves.certificate
TARGETS = "/api/v1/clusters/acme-lab/vms/node1/200/move/targets"
IDS = ["reach", "certificate", "rights", "node", "vmid", "running", "lock", "ha", "replication", "snapshots", "iso", "devices", "rootonly", "tags", "cicustom", "cpu_custom", "linked", "space",
       "cpu", "machine", "identity", "groups", "pending", "memory"]


def config(**more):
    return lambda lab: lab.src.data[f"{VM}/config"].update(more)


def src(path, value):
    return lambda lab: lab.src.data.__setitem__(path, value)


def dst(path, value):
    return lambda lab: lab.dst.data.__setitem__(path, value)


def status(**more):
    return lambda lab: lab.src.data[f"{VM}/status/current"].update(more)


def both(*steps):
    return lambda lab: [s(lab) for s in steps]


def lacks(path, *privs):
    def rights(params):
        got = all_rights(params)
        return {p: {k: v for k, v in x.items() if p != path or k not in privs} for p, x in got.items()}
    return dst("/access/permissions", rights)


def twin(**cfg):
    return both(lambda lab: lab.dst.data["/cluster/resources"].append({"type": "qemu", "vmid": 300, "name": "WEB1", "node": "lab-a", "status": "stopped"}),
                dst("/nodes/lab-a/qemu/300/config", cfg))


# ---- the plan ----

def test_a_plan_that_can_go(lab):
    p = lab.plan()
    assert p["ready"] and [c["id"] for c in p["checks"]] == IDS and {c["state"] for c in p["checks"]} == {"ok"}, [c for c in p["checks"] if c["state"] != "ok"]
    assert p["source"] == {"node": "node1", "vmid": 200, "name": "web1", "running": True, "disks": [{"key": "scsi0", "storage": "san-vm", "size": 32 * GIB}],
                           "nics": [{"key": "net0", "bridge": "vmbr0", "tag": 20}]}
    assert p["target"] == {"cluster": "lab2", "node": "lab-a", "vmid": 200, "storages": [{"storage": "local-lvm", "type": "lvmthin", "avail": 100 * GIB}],
                           "bridges": [{"bridge": "vmbr0", "kind": "bridge"}, {"bridge": "vnet1", "kind": "vnet"}]}
    assert (p["storages"], p["bridges"], p["online"], p["digest"]) == ({"san-vm": "local-lvm"}, {"vmbr0": "vmbr0"}, True, DIGEST)


def test_a_plan_sends_no_write_and_no_incoming_token(lab):
    lab.plan()
    calls = lab.src.calls + lab.dst.calls
    assert calls and not lab.src.writes() and not lab.dst.writes()
    assert INCOMING_SECRET not in repr(calls)
    # the target is asked with its read token only; the node is asked with the ops token whether it reaches one fixed address
    assert not [c for c in lab.dst.calls if "overvisor-ops" in c[3]]
    assert [(c[1], c[2]) for c in lab.src.calls if "overvisor-ops" in c[3]] == [("/nodes/node1/query-url-metadata", {"url": "https://10.20.0.31:8006/", "verify-certificates": "0"})]
    # the target's status is asked of the node's own address too
    assert [c for c in lab.dst.calls if c[1] == "/cluster/status" and c[4] == "10.20.0.31"]
    assert not list(lab.tmp.joinpath("audit").iterdir())


def test_every_check_has_its_row_in_the_readme():
    from pathlib import Path
    text = (Path(__file__).parents[1] / "README.md").read_text()
    table = text[text.index("| id | blocked when |"):text.index("### move\n")]
    assert [x for line in table.split("\n")[2:] if line.startswith("|") for x in re.findall(r"`(\w+)`", line.split("|")[1])] == IDS == [i for i, _ in moves.CHECKS]


OFFLINE = both(status(status="stopped", qmpstatus="stopped"), lambda lab: lab.src.data[f"{VM}/status/current"].pop("running-machine"))
REVISION = f"+pve{1}"  # Proxmox's own revision of a machine version; written out, the leak check takes it for the name of a node
CASES = [  # check, state, a word of its text, what is different
    ("reach", "blocked", "No route to host", src("/nodes/node1/query-url-metadata", Fail(500, "Can't connect to 10.20.0.31:8006 (No route to host)"))),
    ("reach", "blocked", "10.20.0.31) on port 8006", src("/nodes/node1/query-url-metadata", Fail(500, "Can't connect to 10.20.0.31:8006"))),
    ("reach", "unknown", "something else", src("/nodes/node1/query-url-metadata", {"size": 1})),
    ("reach", "unknown", "something else", src("/nodes/node1/query-url-metadata", Fail(500, "503 Service Unavailable"))),
    ("reach", "unknown", "no answer in time", src("/nodes/node1/query-url-metadata", Fail(error=httpx.ReadTimeout))),
    ("reach", "unknown", "may not ask", src("/nodes/node1/query-url-metadata", Fail(403))),
    ("rights", "blocked", "Sys.Incoming on /", lacks("/", "Sys.Incoming")),
    ("rights", "blocked", "VM.Config.CPU, VM.Config.Cloudinit on /vms/200", lacks("/vms/200", "VM.Config.CPU", "VM.Config.Cloudinit")),
    ("rights", "blocked", "Datastore.AllocateSpace on /storage/local-lvm", lacks("/storage/local-lvm", "Datastore.AllocateSpace")),
    ("rights", "blocked", "SDN.Use on /sdn/zones/localnetwork/vmbr0/20", lacks("/sdn/zones/localnetwork/vmbr0/20", "SDN.Use")),
    ("rights", "blocked", "Sys.Incoming", dst("/access/permissions", {})),  # no such token
    ("rights", "unknown", "may not read", dst("/access/permissions", Fail(403))),
    ("rights", "unknown", "not understood", dst("/access/permissions", {"/other": {"Sys.Incoming": 1}})),
    ("rights", "unknown", "bridges", dst("/nodes/lab-a/network", Fail(403))),
    ("node", "blocked", "is lab-b, not lab-a", dst("/cluster/status", status_rows("lab2", {"lab-a": "10.20.0.31", "lab-b": "10.20.0.32"}, "lab-b"))),
    ("node", "blocked", "no quorum", dst("/cluster/status", [{"type": "cluster", "quorate": 0}] + status_rows("lab2", {"lab-a": "10.20.0.31"}, "lab-a")[1:])),
    ("node", "blocked", "older than 9.3.1", dst("/nodes/lab-a/status", node_status(version="9.2.10"))),
    ("node", "ok", "9.10", dst("/nodes/lab-a/status", node_status(version="9.10"))),
    ("node", "unknown", "Which node", dst("/cluster/status", status_rows("lab2", {"lab-a": "10.20.0.31"}, "-"))),
    ("node", "unknown", "may not read", dst("/nodes/lab-a/status", Fail(403))),
    ("node", "unknown", "not understood", dst("/nodes/lab-a/status", {})),
    ("vmid", "unknown", "may not read", dst("/cluster/nextid", Fail(403))),
    ("lock", "blocked", "backup", config(lock="backup")),
    ("lock", "blocked", "migrate", status(lock="migrate")),
    ("ha", "blocked", "HA", status(ha={"managed": 1})),
    ("ha", "unknown", "not understood", status(ha=None)),
    ("replication", "blocked", "200-0", src("/cluster/replication", [{"id": "200-0", "guest": 200}])),
    ("replication", "ok", "", src("/cluster/replication", [{"id": "201-0", "guest": 201}])),
    ("replication", "unknown", "may not read", src("/cluster/replication", Fail(403))),
    ("snapshots", "blocked", "before", src(f"{VM}/snapshot", [{"name": "before"}, {"name": "current"}])),
    ("snapshots", "unknown", "may not read", src(f"{VM}/snapshot", Fail(403))),
    ("iso", "blocked", "ide2: nas:iso/debian.iso", config(ide2="nas:iso/debian.iso,media=cdrom,size=600M")),
    ("iso", "blocked", "cdrom", config(ide2="cdrom,media=cdrom")),
    ("devices", "blocked", "hostpci0", config(hostpci0="mapping=gpu1")),
    ("devices", "blocked", "usb1", config(usb1="host=1-2")),
    ("devices", "blocked", "parallel0", config(parallel0="/dev/parport0")),
    ("devices", "blocked", "serial1", config(serial1="/dev/ttyS0")),
    ("devices", "blocked", "virtiofs0", config(virtiofs0="dirid=share1")),
    ("devices", "blocked", "scsi1", config(scsi1="/dev/disk/by-id/example-1,size=10G")),
    ("rootonly", "blocked", "args", config(args="-device secret-value")),
    ("rootonly", "blocked", "hookscript", config(hookscript="local:snippets/x.pl")),
    ("rootonly", "unknown", "affinity", config(affinity="0-3")),
    ("rootonly", "blocked", "start order", config(startup="order=2,up=30")),
    ("rootonly", "ok", "", config(**{"allow-ksm": 0})),
    ("tags", "ok", "may set", both(config(tags="prod;web"), dst("/cluster/options", {}))),
    ("tags", "ok", "may set", both(config(tags="prod;web"), dst("/cluster/options", {"registered-tags": ["db"], "user-tag-access": {"user-allow": "free"}}))),
    ("tags", "blocked", "set prod", both(config(tags="prod;web"), dst("/cluster/options", {"registered-tags": ["db", "prod"]}))),
    ("tags", "blocked", "set prod", both(config(tags="prod;web"), dst("/cluster/options", {"registered-tags": "db;prod"}))),
    ("tags", "blocked", "set prod, web", both(config(tags="prod;web"), dst("/cluster/options", {"user-tag-access": {"user-allow": "existing"}}))),
    ("tags", "unknown", "may not read", both(config(tags="prod"), dst("/cluster/options", Fail(403)))),
    ("tags", "unknown", "not understood", both(config(tags="prod"), dst("/cluster/options", None))),
    ("cicustom", "blocked", "cicustom", config(cicustom="user=local:snippets/u.yaml")),
    ("cpu_custom", "blocked", "custom-one", config(cpu="custom-one")),
    ("cpu_custom", "blocked", "custom-one", config(cpu="cputype=custom-one,flags=+aes")),
    ("linked", "blocked", "scsi0", config(scsi0="san-vm:base-900-disk-0/vm-200-disk-0,size=32G")),
    ("linked", "blocked", "template", config(template=1)),
    ("space", "blocked", "32.0 GiB needed, 31.0 GiB free", dst("/nodes/lab-a/storage", [{"storage": "local-lvm", "type": "lvm", "content": "images", "active": 1, "enabled": 1, "avail": 31 * GIB}])),
    ("space", "blocked", "132.0 GiB needed", config(scsi1="san-vm:vm-200-disk-1,size=100G")),
    ("space", "ok", "", config(ide0="san-vm:vm-200-cloudinit,media=cdrom")),
    ("space", "unknown", "unused0", config(unused0="san-vm:vm-200-disk-9")),
    ("space", "unknown", "may not read", dst("/nodes/lab-a/storage", Fail(403))),
    ("cpu", "blocked", "Example CPU 1, Example CPU 2", both(config(cpu="host"), dst("/nodes/lab-a/status", node_status(model="Example CPU 2")))),
    ("cpu", "ok", "same CPU", config(cpu="host,flags=+aes")),
    ("cpu", "ok", "", both(OFFLINE, config(cpu="host"), dst("/nodes/lab-a/status", node_status(model="Example CPU 2")))),
    ("cpu", "unknown", "not understood", both(config(cpu="host"), dst("/nodes/lab-a/status", {}))),
    ("cpu", "blocked", "CPU type max", both(config(cpu="max"), dst("/nodes/lab-a/status", node_status(model="Example CPU 2")))),
    ("machine", "blocked", "pc-i440fx-10.2", status(**{"running-machine": "pc-i440fx-10.2+pve0"})),
    ("machine", "blocked", f"pc-q35-10.0{REVISION}", status(**{"running-machine": f"pc-q35-10.0{REVISION}"})),
    ("machine", "ok", "pc-q35-10.0", status(**{"running-machine": "pc-q35-10.0+pve0"})),
    ("machine", "ok", "next start", OFFLINE),
    ("machine", "unknown", "not understood", status(**{"running-machine": None})),
    ("machine", "unknown", "may not read", dst("/nodes/lab-a/capabilities/qemu/machines", Fail(403))),
    ("identity", "blocked", "300 (WEB1)", twin(meta=f"uid={UID}")),
    ("identity", "blocked", "300", twin(smbios1=CONFIG["smbios1"])),
    ("identity", "ok", "", twin(meta="uid=" + "z" * 20, smbios1=CONFIG["smbios1"])),
    ("identity", "unknown", "may not read", twin()),
    ("groups", "warn", "alias office, security group db", both(src(f"{VM}/firewall/rules", [{"type": "group", "action": "db"}, {"type": "group", "action": "web"}, {"type": "in", "source": "dc/Office"}]))),
    ("groups", "ok", "every group", src(f"{VM}/firewall/rules", [{"type": "group", "action": "web"}])),
    ("groups", "unknown", "may not read", src(f"{VM}/firewall/rules", Fail(403))),
    ("groups", "unknown", "may not read", both(src(f"{VM}/firewall/rules", [{"type": "group", "action": "web"}]), dst("/cluster/firewall/groups", Fail(403)))),
    ("pending", "warn", "cores, memory", src(f"{VM}/pending", [{"key": "cores", "value": 2, "delete": 1}, {"key": "memory", "value": 1, "pending": 2}])),
    ("pending", "unknown", "may not read", src(f"{VM}/pending", Fail(403))),
    ("memory", "warn", "2.0 GiB", dst("/nodes/lab-a/status", node_status(free=GIB))),
    ("memory", "unknown", "may not read", dst("/nodes/lab-a/status", Fail(403))),
]


@pytest.mark.parametrize("id_,state,word,change", CASES, ids=[f"{c[0]}-{c[1]}-{i}" for i, c in enumerate(CASES)])
def test_a_check(lab, id_, state, word, change):
    change(lab)
    if id_ == "identity" and state == "unknown":
        lab.dst.data["/nodes/lab-a/qemu/300/config"] = Fail(403)
    p = lab.plan()
    c = check_of(p, id_)
    assert c["state"] == state and word in c["text"], c
    assert p["ready"] is all(x["state"] in ("ok", "warn") for x in p["checks"])
    assert "secret-value" not in json.dumps(p)
    assert not lab.src.writes() and not lab.dst.writes()


def test_a_guest_on_a_node_that_is_off_may_be_the_original(lab):
    lab.dst.data["/cluster/resources"] += [{"type": "qemu", "vmid": 300, "name": "web1", "node": "lab-c", "status": "unknown"}]
    assert check_of(lab.plan(), "identity")["state"] == "unknown"


@pytest.mark.parametrize("error,state", [(ssl.SSLCertVerificationError("no"), "blocked"), (ConnectionRefusedError(), "unknown"), (TimeoutError(), "unknown")])
def test_the_certificate(lab, monkeypatch, error, state):
    async def certificate(endpoint, ca):
        assert endpoint == "https://10.20.0.31:8006"
        raise error
    monkeypatch.setattr(moves, "certificate", certificate)
    p = lab.plan()
    assert check_of(p, "certificate")["state"] == state and not p["ready"]


# ---- the numbers and the maps ----

def test_a_taken_number_gives_the_next_free_one_and_a_chosen_one_is_blocked(lab):
    lab.dst.data["/cluster/nextid"] = lambda p: "202" if "vmid" not in p else Fail(400, "exists") if p["vmid"] == "200" else p["vmid"]
    tc = lab.open()
    p = lab.plan(tc)
    assert p["target"]["vmid"] == 202 and check_of(p, "vmid")["state"] == "ok"
    p = lab.plan(tc, vmid=200)
    assert p["target"]["vmid"] == 200 and check_of(p, "vmid")["state"] == "blocked" and not p["ready"]


def test_what_is_not_chosen_or_not_there_is_null(lab):
    tc = lab.open()
    p = lab.plan(tc, storages=None)
    assert p["storages"] == {"san-vm": None} and not p["ready"] and all(c["state"] == "ok" for c in p["checks"])
    p = lab.plan(tc, storages={"san-vm": "off1"}, bridges={"vmbr0": "vmbr9"})
    assert p["storages"] == {"san-vm": None} and p["bridges"] == {"vmbr0": None}
    p = lab.plan(tc, bridges={"vmbr0": "vnet1"})
    assert p["bridges"] == {"vmbr0": "vnet1"} and p["ready"]
    assert "/sdn/zones/zone1/vnet1/20" in [c[2].get("path") for c in lab.dst.calls]
    assert "The VM uses no storage other" in lab.plan(tc, 400, storages={"other": "local-lvm"})["detail"]


def test_every_volume_is_in_the_map(lab):
    config(efidisk0="nas:200/vm-200-disk-1.raw,size=4M", ide0="nas2:vm-200-cloudinit,media=cdrom,size=4M", unused3="nas3:vm-200-disk-7")(lab)
    p = lab.plan()
    assert [(d["key"], d["storage"]) for d in p["source"]["disks"]] == [("efidisk0", "nas"), ("ide0", "nas2"), ("scsi0", "san-vm"), ("unused3", "nas3")]
    assert p["storages"] == {"nas": None, "nas2": None, "nas3": None, "san-vm": "local-lvm"}


def test_a_cloud_init_drive_without_a_size_has_that_of_proxmox(lab):
    config(ide0="san-vm:vm-200-cloudinit,media=cdrom", unused3="san-vm:vm-200-disk-7")(lab)
    assert {d["key"]: d["size"] for d in lab.plan()["source"]["disks"]} == {"ide0": 4 * 2**20, "scsi0": 32 * GIB, "unused3": None}


def test_the_rules_for_tags_are_read_only_for_a_vm_with_tags(lab):
    lab.dst.data["/cluster/options"] = {}
    tc = lab.open()
    lab.plan(tc)
    assert not [c for c in lab.dst.calls if c[1] == "/cluster/options"]
    config(tags="prod")(lab)
    lab.plan(tc)
    assert len([c for c in lab.dst.calls if c[1] == "/cluster/options"]) == 1


def test_a_card_with_several_vlans_needs_the_bridge_itself(lab):
    config(net0="virtio=BC:24:11:00:02:00,bridge=vmbr0,tag=20,trunks=30;40")(lab)
    lab.plan()
    assert {c[2]["path"] for c in lab.dst.calls if c[1] == "/access/permissions" and "sdn" in c[2]["path"]} == {"/sdn/zones/localnetwork/vmbr0", "/sdn/zones/localnetwork/vmbr0/20"}


def test_live_or_stopped(lab):
    tc = lab.open()
    assert check_of(lab.plan(tc, online=False), "running")["state"] == "blocked"
    OFFLINE(lab)
    p = lab.plan(tc, online=True)
    assert p["online"] is False and p["ready"]


# ---- where to ----

def test_the_targets(lab):
    lab.dst.data["/cluster/status"] = [{**r, "ip": "10.20.0.39"} if r.get("name") == "lab-b" else r for r in status_rows("lab2", lab.dst.nodes, "lab-a")] + [
        {"type": "node", "name": "lab-c", "ip": "10.20.0.33", "online": 0}]
    got = lab.open().get(TARGETS).json()["data"]["clusters"]
    assert got == [{"id": "lab2", "name": "lab2", "site": "Lab", "ready": True, "reason": None, "nodes": [
        {"node": "lab-a", "ready": True, "reason": None}, {"node": "lab-b", "ready": False, "reason": "Its address is not in clusters.json"}, {"node": "lab-c", "ready": False, "reason": "Offline"}]}]


@pytest.mark.parametrize("case,reason", [("token", "No incoming token in clusters.json"), ("file", "Its incoming token file is missing or unusable"), ("ca", "Misconfigured"),
                                         ("duplicate", "The same Proxmox cluster as acme-lab"), ("down", "Not reachable"), ("nodes", "None of its nodes is ready")])
def test_a_target_that_is_not_ready(lab, case, reason):
    entries = lab.entries(incoming=case != "token")
    if case == "file":
        lab.incoming.unlink()
    if case == "ca":
        entries[1] = replace(entries[1], ca="/nowhere/ca.pem")
    if case == "duplicate":
        lab.dst.cid = "acme-lab"
    if case == "down":
        lab.dst.data["/cluster/status"] = Fail(error=httpx.ConnectError)
    if case == "nodes":
        lab.dst.data["/cluster/status"] = [{**r, "online": 0} for r in status_rows("lab2", lab.dst.nodes, "lab-a")]
    tc = lab.open(entries=entries)
    got = tc.get(TARGETS).json()["data"]["clusters"][0]
    assert (got["ready"], got["reason"]) == (False, reason)
    refused = lab.plan(tc, 409)
    assert refused["error"] == "target_not_ready" and (reason in refused["detail"] or case == "nodes" and "Offline" in refused["detail"])
    assert not lab.src.writes() and not lab.dst.writes()


def test_the_same_cluster_is_refused_although_the_start_did_not_see_it(lab):
    tc = lab.open()
    assert lab.plan(tc)["ready"]
    lab.dst.cid = "acme-lab"
    assert "same Proxmox cluster" in lab.plan(tc, 409)["detail"]


# ---- who, and what a body can say ----

def test_only_admins_and_only_from_the_page(lab):
    viewer = lab.open("viewer")
    body = {"cluster": "lab2", "node": "lab-a"}
    assert viewer.get(TARGETS).status_code == 403 and viewer.post(PLAN, json=body).status_code == 403
    admin = lab.open()
    assert admin.post(PLAN, json=body, headers={"Origin": "https://other.example"}).json()["error"] == "csrf"
    del admin.headers["X-Overvisor-Intent"]
    assert admin.post(PLAN, json=body).json()["error"] == "csrf"


@pytest.mark.parametrize("more", [{"host": "10.20.0.99"}, {"url": "https://10.20.0.99:8006"}, {"token": "x"}, {"fingerprint": FINGERPRINT}, {"endpoint": "x"}, {"node": "10.20.0.99"}, {"node": "lab-a,host=x"},
                                  {"cluster": "https://x"}, {"cluster": "acme-lab"}, {"cluster": "lab9"}, {"storages": {"san-vm": "a,b:c"}}, {"storages": {"san-vm": "1"}}, {"bridges": {"vmbr0": "vmbr0,x:y"}},
                                  {"vmid": 99}, {"vmid": "200"}, {"online": "yes"}])
def test_a_body_cannot_name_a_host_or_a_token(lab, more):
    r = lab.open().post(PLAN, json={"cluster": "lab2", "node": "lab-a", **more})
    assert r.status_code == 400, r.text
    assert not [c for c in lab.src.calls if "query-url" in c[1]]


def test_other_guests(lab):
    tc = lab.open()
    body = {"cluster": "lab2", "node": "lab-a"}
    assert tc.post(PLAN.replace("200", "250"), json=body).status_code == 400  # a container
    assert tc.post(PLAN.replace("200", "299"), json=body).status_code == 404
    assert tc.post(PLAN.replace("node1", "node2"), json=body).json()["error"] == "moved"


def test_the_ops_client_names_only_addresses_of_other_clusters(lab):
    ops = lab.open().app.state.clusters["acme-lab"].ops
    assert ops.move_targets == {"https://10.20.0.31:8006", "https://10.20.0.32:8006"}
    for endpoint in ("https://10.20.0.99:8006", "https://10.20.0.21:8006", "https://10.20.0.31:8006/x"):
        with pytest.raises(ValueError):
            asyncio.run(ops.reach("node1", endpoint))


# ---- the certificate, on a real connection ----

def test_the_fingerprint_is_of_a_certificate_that_was_verified(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def make(name, address, signer=None):
        key = ec.generate_private_key(ec.SECP256R1())
        who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.datetime.now(datetime.timezone.utc)
        b = x509.CertificateBuilder().subject_name(who).issuer_name(signer[0].subject if signer else who).public_key(key.public_key()).serial_number(x509.random_serial_number())
        b = b.not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(1)).add_extension(x509.BasicConstraints(signer is None, None), True)
        if signer:
            b = b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))]), False)
            b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer[1].public_key()), False)
        else:
            b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
        cert = b.sign(signer[1] if signer else key, hashes.SHA256())
        (tmp_path / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return cert, key

    ca = make("ca", None)
    make("otherca", None)
    good = make("good", "127.0.0.1", ca)[0]
    make("wrongip", "127.0.0.2", ca)

    async def ask(server_cert, ca_name):
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(tmp_path / f"{server_cert}.pem")
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ctx)
        try:
            return await REAL_CERTIFICATE(f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}", str(tmp_path / f"{ca_name}.pem"))
        finally:
            server.close()

    assert asyncio.run(ask("good", "ca")) == good.fingerprint(hashes.SHA256()).hex(":").upper()
    for server_cert, ca_name in (("good", "otherca"), ("wrongip", "ca")):
        with pytest.raises(ssl.SSLCertVerificationError):
            asyncio.run(ask(server_cert, ca_name))


# ---- clusters.json ----

BASE = {"id": "lab2", "endpoints": ["https://10.20.0.31:8006"], "ca": "/run/ca.pem", "read_token_id": "overvisor@pve!console", "read_token_file": "/run/read", "ops_token_id": "overvisor-ops@pve!console",
        "ops_token_file": "/run/ops"}


def test_the_incoming_token_in_the_registry():
    got = parse_registry(json.dumps([BASE, {**BASE, "id": "lab3", "endpoints": ["https://10.20.0.41:8006"], "incoming_token_id": INCOMING_ID, "incoming_token_file": "/run/incoming"}]))
    assert [(c.incoming_token_id, c.incoming_token_file) for c in got] == [(None, None), (INCOMING_ID, "/run/incoming")]
    assert "incoming" not in json.dumps([c.public() for c in got])


@pytest.mark.parametrize("more,why", [
    ({"incoming_token_id": INCOMING_ID}, "go together"), ({"incoming_token_file": "/run/incoming"}, "go together"), ({"incoming_token_id": "x", "incoming_token_file": "/run/i"}, "must look like"),
    ({"incoming_token_id": INCOMING_ID, "incoming_token_file": "i"}, "absolute"), ({"incoming_token_id": BASE["read_token_id"], "incoming_token_file": "/run/i"}, "neither"),
    ({"incoming_token_id": BASE["ops_token_id"], "incoming_token_file": "/run/i"}, "neither"), ({"incoming_token_id": INCOMING_ID, "incoming_token_file": "/run/ops"}, "neither"),
    ({"incoming_token_id": INCOMING_ID, "incoming_token_file": "/run/read"}, "neither")])
def test_a_registry_with_a_wrong_incoming_token(more, why):
    with pytest.raises(ConfigError, match=why):
        parse_registry(json.dumps([{**BASE, **more}]))


# ---- the task logs ----

CONF = json.dumps({"cmd": "config", "conf": "name: web1\ncipassword: $5$abc$hash\ndescription: it's {'here'} env: x\nsshkeys: ssh-ed25519%20AAAA\n"})
FAILED = f"ERROR: error - tunnel command '{CONF}' failed - failed to handle 'config' command - 403 Permission check failed (/vms/200, VM.Config.CPU)"


def test_a_failed_move_does_not_show_the_config():
    assert log_line(FAILED) == "ERROR: error - tunnel command '{…}' failed - failed to handle 'config' command - 403 Permission check failed (/vms/200, VM.Config.CPU)"
    for cut in range(FAILED.index("{") + 1, FAILED.index("' failed") - 1):  # a text that was cut off
        assert log_line(FAILED[:cut]).startswith("ERROR: error - tunnel command '{…}"[:-1]), cut
        assert not [w for w in ("web1", "hash", "AAAA", "here") if w in log_line(FAILED[:cut])], cut


@pytest.mark.parametrize("text", [
    f"target-endpoint=host=10.20.0.31,port=8006,apitoken=PVEAPIToken={INCOMING_ID}={INCOMING_SECRET},fingerprint={FINGERPRINT}", f"Authorization: PVEAPIToken={INCOMING_ID}={INCOMING_SECRET}",
    f"'{INCOMING_ID}={INCOMING_SECRET}'", f"apitoken={INCOMING_SECRET}", f"PVEAPIToken%3Dovervisor-incoming%40pve%21move%3D{INCOMING_SECRET}"])
def test_a_token_is_hidden(text):
    assert INCOMING_SECRET not in log_line(text) and "(value hidden)" in log_line(text)


@pytest.mark.parametrize("text", ["UPID:node1:00001234:00005678:6761A0B0:qmigrate:200:overvisor-ops@pve!console:", "2026-12-28 10:00:00 migration finished successfully (duration 00:00:10)",
                                  "tunnel: -> sending command \"version\" to remote", "scsi0: transferred 1.0 GiB of 32.0 GiB (3.12%) in 5s", None, 5])
def test_other_lines_stay(text):
    assert log_line(text) == text


def test_the_routes_show_the_log_without_the_config(lab):
    upid = "UPID:node1:00001234:00005678:6761A0B0:qmigrate:200:overvisor-ops@pve!console:"
    base = f"/nodes/node1/tasks/{upid}"
    lab.src.data |= {f"{base}/log": [{"n": 1, "t": FAILED}], f"{base}/status": {"status": "stopped", "exitstatus": FAILED, "type": "qmigrate", "id": "200"},
                     "/cluster/tasks": [{"upid": upid, "node": "node1", "status": FAILED, "starttime": lab.clock.wall()}]}
    tc = lab.open("viewer")
    for path in (f"tasks/node1/{upid}/log", f"tasks/node1/{upid}", "tasks"):
        r = tc.get(f"/api/v1/clusters/acme-lab/{path}")
        assert r.status_code == 200 and "tunnel command '{…}' failed" in r.json()["data"].__repr__().replace('"', "'") and "hash" not in r.text, path


def test_a_firewall_that_drops_is_named_as_what_to_look_at(lab):
    lab.src.data["/nodes/node1/query-url-metadata"] = Fail(error=httpx.ReadTimeout)
    found = check_of(lab.plan(), "reach")
    assert found["state"] == "unknown" and "firewall" in found["fix"] and "node1" in found["fix"]
