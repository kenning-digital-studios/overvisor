# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01 phase 2: as e2e/net02_real.py, for e2e/sdn-real.spec.js: the real overvisor-api and the built page behind one address on 127.0.0.1, with the simulated Proxmox of the API's own tests
(api/tests/test_sdn02_write.py, class Pve), which locks, stages, throws away and applies SDN as Proxmox does. Three invented nodes; zone office (VLAN, on vmbr1) with VNet staff, on which the guest shop1
runs, and zone lab (Simple) with VNet apps, its subnet and the guest web1, with the settings that the mock's cluster has. Nothing leaves this process.

    python e2e/sdn02_real.py <dist-pve> [seconds]     prints the port, and runs until its standard input is closed. seconds: how long a node may be silent, and what an apply has to be in order in

/__real/writes and /__real/set are those of net02_real.py (?back=1: the nodes answer again; ?quicker=node3: somebody stages a network there). And for SDN:
    /__real/set?elsewhere=1   somebody else gives the VNet staff another alias      /__real/set?lock=1   somebody else holds Proxmox's lock      (0: nobody)
    /__real/set?fail=POST:/lock:lose   what becomes of the next call to Proxmox with this method and end of its path: `lose` (the answer is lost before anything is done), `done` (after it) or a status; several with a comma: of the next calls
    /__real/set?meanwhile=1   somebody else gives staff another alias right before the next change is carried out      /__real/set?dry=node2   its dry run cannot be read      (none: each can)
    /__real/set?cuts=node2,node3   the next apply cuts these off      /__real/set?bad=lab:node2:missing vmbr9   a zone that has an error on a node      /__real/set?reload=node2:<text>   how its task ends
    /__real/set?offline=node3   the node is off (none: all are there)      /__real/set?controllers=1   a controller waits (0: none)      /__real/set?evpn=1   there is an EVPN zone"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import httpx  # noqa: E402

import net02_real  # noqa: E402  it finds the API's modules

from app import sdnwatch  # noqa: E402
from tests.sdn02lab import aware, zone  # noqa: E402
from tests.test_sdn02_write import Pve  # noqa: E402

WEB = {"vmid": 251, "name": "web1", "node": "node1", "type": "qemu", "status": "running"}
SHOP = {"vmid": 218, "name": "shop1", "node": "node2", "type": "qemu", "status": "running"}


class Lab(Pve):
    dry: str | None = None  # the node whose dry run fails

    mute: str | None = None  # the node whose own address does not answer when the state of the node is asked for

    def __call__(self, request):
        if self.mute and request.url.host[-1] == self.mute[-1] and request.url.path.endswith("/status") and "/nodes/" in request.url.path:
            raise httpx.ConnectTimeout("gone", request=request)
        if self.dry and request.url.path.endswith("/cluster/sdn/dry-run") and request.url.params["node"] == self.dry:
            return self.answer(500)
        return super().__call__(request)

    half = False  # the next apply is in force, and Proxmox answers with an error all the same

    def sdn(self, method, path, form):
        got = super().sdn(method, path, form)
        if self.half and (method, path) == ("PUT", ""):
            self.half = False
            return self.die("reloading failed")
        return got


def cluster() -> Lab:
    px = Lab(None)
    px.running = {n: aware(rows) for n, rows in px.running.items()}  # vmbr1 is VLAN aware, as vmbr0 of the mock
    px.staged = dict(px.running)
    for guest, bridge in ((SHOP, "staff"), (WEB, "apps")):
        px.reads["resources"]["data"].append(dict(guest))
        px.reads["guests"]["data"].append({**guest, "template": False, "nets": {"data": {"net0": f"virtio=BC:24:11:00:0{guest['vmid'] % 10}:02,bridge={bridge}"}}})
    px.now.zones["office"]["nodes"] = "node1,node2"
    px.now.zones["lab"] |= {"mtu": 1500, "dhcp": "dnsmasq"}
    px.now.vnets["staff"]["alias"], px.now.vnets["apps"]["alias"] = "Office", "Application servers"
    px.now.subnets["lab-10.20.50.0-24"] |= {"snat": 1, "dhcp-range": [{"start-address": "10.20.50.100", "end-address": "10.20.50.199"}]}
    return px


def tell(px: Lab):
    def more(app, q: dict) -> None:
        if "elsewhere" in q:
            then = px.then.copy()
            then.vnets["staff"]["alias"] = "Somebody else" + "s" * then.vnets["staff"]["alias"].startswith("Somebody")
            px.then = then
        if "lock" in q:
            px.lock = "11111111-2222-4333-8444-555555555555" if q["lock"] == "1" else None
        for key in {"fail", "fail2"} & set(q):
            method, path, what = q[key].split(":", 2)
            px.fail[method, path] = [int(x) if x.isdigit() else x for x in what.split(",")]
        if "dry" in q:
            px.dry = None if q["dry"] == "none" else q["dry"]
        if "mute" in q:
            px.mute = None if q["mute"] == "none" else q["mute"]
        if "also" in q:  # somebody else stages a setting of the zone lab that Overvisor does not show
            name, _, value = q["also"].partition(":")
            then = px.then.copy()
            then.zones["lab"][name] = value
            px.then = then
        if "meanwhile" in q:
            def once() -> None:
                px.between = None
                more(app, {"elsewhere": "1"})
            px.between = once
        if "half" in q:
            px.half = q["half"] == "1"
        if "cuts" in q:
            px.cuts = set(filter(None, q["cuts"].split(",")))
        if "bad" in q:
            where, node, why = q["bad"].split(":", 2)
            px.bad[where, node] = why
        if "reload" in q:
            node, _, px.reload[node] = q["reload"].partition(":")
        if "offline" in q:
            for r in (*px.reads["status"]["data"], *px.reads["resources"]["data"]):
                if r["type"] == "node":
                    off = (r.get("name") or r.get("node")) == q["offline"]
                    r |= {"online": int(not off)} if "online" in r else {"status": "offline" if off else "online"}
        if "evpn" in q:
            for side in {id(c): c for c in (px.now, px.then)}.values():
                side.zones["fabric"] = zone("fabric", "evpn")
        if "controllers" in q:
            px.other["/cluster/sdn/controllers"] = [{"controller": "ctl1", "type": "evpn", "state": "new", "pending": {"asn": 65000}}] if q["controllers"] == "1" else []
    return more


if __name__ == "__main__":
    sdnwatch.SETTLES = 1.0  # the simulated cluster has a zone's new state at once
    if len(sys.argv) > 2:
        sdnwatch.RUNS_WITHIN = sdnwatch.AFTER_ALL = float(sys.argv[2])
        sdnwatch.SLOWLY = 2.0
    lab = cluster()
    net02_real.main(lab, tell(lab), sdn_config=True, node_config=True)
