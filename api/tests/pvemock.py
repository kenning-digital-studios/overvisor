# SPDX-License-Identifier: AGPL-3.0-or-later
"""A mocked Proxmox VE cluster for the tests, answering from the example data in fixtures/.

08:00 example data (fixtures/acme-lab/): resources, cluster/HA status, HA rules, storage, three VM configs.
10:00 example data (fixtures/acme-lab/metrics.json): status and 1-hour RRD for every running guest and node.
example data (fixtures/acme-lab/apt-repositories-node1.json): node1's apt/repositories, served for every node (UI-05).
"""

from __future__ import annotations

import copy
import json
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
F1506 = ROOT / "fixtures" / "acme-lab"
F1700 = ROOT / "fixtures" / "acme-lab" / "metrics.json"
SYNTH = ROOT / "fixtures" / "synthetic"  # PROV-01: template configs, ISO list, pools (none); see its README


def load(name: str):
    for d in (F1506, SYNTH):
        p = d / f"{name}.json"
        if p.exists():
            return json.loads(p.read_text())
    return None


CAPTURE = json.loads(F1700.read_text())
CHOICES = json.loads((ROOT / "fixtures" / "vm-01-synthetic" / "choices.json").read_text())
RESOURCES = load("cluster_resources")
NODES = sorted({r["node"] for r in RESOURCES if r["type"] == "node"})


def answer(path: str, params: dict[str, str]) -> tuple[int, object]:
    """(HTTP status, JSON body) as Proxmox would give for GET /api2/json<path>."""
    def ok(data):
        return 200, {"data": data}

    fixed = {
        "/cluster/resources": lambda: RESOURCES,
        "/cluster/status": lambda: load("cluster_status"),
        "/cluster/ha/status/current": lambda: load("ha_status"),
        "/cluster/ha/rules": lambda: load("ha_rules"),
        # N1-01: the HA resources' requested state, as the 08:00 example data's HA status lists it (not captured itself)
        "/cluster/ha/resources": lambda: [{"sid": x["sid"], "type": x["sid"].split(":")[0], "state": x.get("request_state", "started")}
                                          for x in load("ha_status") if x.get("type") == "service"],
        "/storage": lambda: load("storage_cfg"),
        "/version": lambda: {"version": "9.3.1", "release": "9.3", "repoid": "0123456789abcdef"},
        # CLU-01: datacenter.cfg's crs line and the HA manager's CRS figure
        # TIER-01: as PVE 9.3.1's API returns it (an object). lab2mock keeps the string form.
        "/cluster/options": lambda: {"crs": {"ha": "dynamic", "ha-auto-rebalance": 1,
                                             "ha-auto-rebalance-hold-duration": "30", "ha-auto-rebalance-margin": "10",
                                             "ha-auto-rebalance-threshold": "15", "ha-rebalance-on-start": 1}},
        "/cluster/ha/status/manager_status": lambda: {"manager_status": {"imbalance": 0.0604}},
        "/nodes": lambda: [
            {**{k: r[k] for k in ("node", "status", "cpu", "maxcpu", "mem", "maxmem", "uptime") if k in r},
             "id": r["id"], "type": "node", "level": "", "ssl_fingerprint": "AA:BB:CC"} for r in RESOURCES if r["type"] == "node"],
    }
    if path in fixed:
        return ok(fixed[path]())
    m = re.fullmatch(r"/nodes/(node\d)/storage", path)
    if m:
        rows = load(f"storage_{m[1]}") or []
        if params.get("content"):
            rows = [r for r in rows if params["content"] in str(r.get("content", "")).split(",")]
        return ok(rows)
    # VM-01: the lists the hardware forms choose from (fixtures/vm-01-synthetic, written by hand) and the bridges
    # (the 08:00 example data's network_pveN.json).
    m = re.fullmatch(r"/nodes/(node\d)/capabilities/qemu/(cpu|cpu-flags|machines)", path)
    if m:
        return ok(CHOICES[{"cpu": "cpu", "cpu-flags": "cpu_flags", "machines": "machines"}[m[2]]])
    # PROV-01 reads
    if path == "/pools":
        return ok(load("pools"))
    m = re.fullmatch(r"/nodes/(node\d)/network", path)
    if m:
        rows = load(f"network_{m[1]}") or []
        if params.get("type") == "any_bridge":
            rows = [r for r in rows if r.get("type") in ("bridge", "OVSBridge")]
        return ok(rows)
    m = re.fullmatch(r"/cluster/mapping/(pci|usb)", path)
    if m:
        return ok(CHOICES[f"mapping_{m[1]}"])
    m = re.fullmatch(r"/nodes/(node\d)/storage/([\w.-]+)/content", path)
    if m:
        return ok([r for r in CHOICES["isos"].get(m[2], []) if params.get("content") in (None, "iso")])
    m = re.fullmatch(r"/nodes/(node\d)/(status|rrddata)", path)
    if m:
        n = CAPTURE["nodes"].get(m[1])
        if not n:
            return 595, {"data": None}
        return ok(n["status"] if m[2] == "status" else n["rrd_hour"])
    m = re.fullmatch(r"/nodes/(node\d)/(qemu|lxc)/(\d+)/(config|status/current|snapshot|rrddata)", path)
    if m:
        node, kind, vmid, what = m[1], m[2], int(m[3]), m[4]
        res = next((r for r in RESOURCES if r.get("vmid") == vmid and r.get("node") == node and r["type"] == kind), None)
        if res is None:
            return 500, {"data": None}  # Proxmox: "Configuration file ... does not exist"
        live = CAPTURE["guests"].get(str(vmid))
        if what == "config":
            return ok(load(f"vm{vmid}_config") or {"name": res["name"], "memory": str(res["maxmem"] // 2**20), "cores": res["maxcpu"]})
        if what == "status/current":
            return ok((live or {}).get("status") or load(f"vm{vmid}_status") or
                      {"status": res["status"], "vmid": vmid, "name": res["name"], "cpus": res["maxcpu"], "maxmem": res["maxmem"]})
        if what == "snapshot":
            return ok(load(f"vm{vmid}_snapshots") or [{"name": "current", "description": "You are here!", "running": 1}])
        tf = params.get("timeframe")
        if tf == "hour":
            return ok((live or {}).get("rrd_hour") or load(f"vm{vmid}_rrd_hour") or [])
        return ok([])
    # UI-02: the guest agent's interfaces (fixtures/ui-02-synthetic/agent_interfaces.json, made up but for erp1's).
    m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/agent/network-get-interfaces", path)
    if m:
        vmid = int(m[2])
        res = next((r for r in RESOURCES if r.get("vmid") == vmid and r.get("node") == m[1] and r["type"] == "qemu"), None)
        if res is None:
            return 500, {"data": None, "message": f"Configuration file 'nodes/{m[1]}/qemu-server/{vmid}.conf' does not exist\n"}
        if res.get("status") != "running":
            return 500, {"data": None, "message": f"VM {vmid} not running\n"}
        a = AGENT.get(str(vmid))
        if a is None or "error" in a:
            return 500, {"data": None, "message": f"{(a or {}).get('error', 'QEMU guest agent is not running')}\n"}
        return ok({"result": a["result"]})
    return 501, {"data": None}


AGENT = json.loads((ROOT / "fixtures" / "ui-02-synthetic" / "agent_interfaces.json").read_text())["guests"]


# ---- LXC-01: containers ----

def example_containers() -> dict[int, dict]:
    """The containers of fixtures/acme-lab, each as container_read takes it."""
    out = {}
    for row in RESOURCES:
        if row["type"] != "lxc":
            continue
        name, live = f"vm{row['vmid']}", CAPTURE["guests"].get(str(row["vmid"]), {})
        ct = {"row": row, "config": load(f"{name}_config"), "status": live.get("status") or load(f"{name}_status"), "snapshots": load(f"{name}_snapshots"),
              "interfaces": load(f"{name}_interfaces"), "pending": load(f"{name}_pending"), "rrd_hour": live.get("rrd_hour")}
        out[row["vmid"]] = {k: v for k, v in ct.items() if v is not None}
    return out


def container_read(ct: dict, what: str, params: dict) -> tuple[int, object] | None:
    """What Proxmox answers for nodes/{node}/lxc/{vmid}/<what>. `ct`: `row` (its line in
    cluster/resources), `config` (the running one), `pending` ({"set": {…}, "delete": […]}), `status`, `snapshots`, `interfaces`,
    `rrd_hour`; what is not given is made from the row."""
    row, cfg = ct["row"], ct["config"]
    new, gone = ct.get("pending", {}).get("set", {}), ct.get("pending", {}).get("delete", [])
    running = row["status"] == "running"
    if what == "config":  # without current=1: the pending changes are already in it
        return 200, {"data": dict(cfg) if params.get("current") == "1" else {k: v for k, v in {**cfg, **new}.items() if k not in gone}}
    if what == "pending":  # Proxmox leaves out what is not a plain value: the raw lxc.* list
        return 200, {"data": [{"key": k, **({"value": cfg[k]} if k in cfg else {}), **({"pending": new[k]} if k in new else {}),
                               **({"delete": 1} if k in gone else {})}
                              for k in sorted(cfg.keys() | new.keys()) if not isinstance(cfg.get(k), list)]}
    if what == "status/current":
        made = {**dict.fromkeys(("cpu", "disk", "diskread", "diskwrite", "mem", "netin", "netout", "swap", "uptime"), 0),
                "status": row["status"], "vmid": row["vmid"], "name": row["name"], "type": "lxc", "cpus": row["maxcpu"], "maxmem": row["maxmem"],
                "maxdisk": row["maxdisk"], "maxswap": cfg.get("swap", 512) * 2**20, "ha": {"managed": 0}, "uid": "abcdefghijkmnopqrstu",
                **({"tags": cfg["tags"]} if "tags" in cfg else {}), **({"template": 1} if row["template"] else {})}
        if running:  # a stopped one has neither
            made |= {"pid": 4321, **{f"pressure{k}": "0.00" for k in ("cpufull", "cpusome", "iofull", "iosome", "memoryfull", "memorysome")}}
        return 200, {"data": ct.get("status") or made}
    if what == "snapshot":
        return 200, {"data": ct.get("snapshots") or [{"name": "current", "description": "You are here!", "running": int(running),
                                                      "digest": cfg.get("digest")}]}
    if m := re.fullmatch(r"snapshot/([\w-]+)/config", what):  # phase 2: `snapshot_configs` {name: config}, else the container's own
        if m[1] not in [s["name"] for s in ct.get("snapshots", [])]:
            return 500, {"data": None, "message": f"snapshot '{m[1]}' does not exist\n"}
        return 200, {"data": {**ct.get("snapshot_configs", {}).get(m[1], {k: v for k, v in cfg.items() if k != "digest"}), "snaptime": 1791000000}}
    if what == "migrate":  # these three and no list of local volumes
        return 200, {"data": ct.get("migrate") or {"running": int(running), "allowed-nodes": [n for n in NODES if n != row["node"]], "not-allowed-nodes": {}}}
    if what == "rrddata":
        return 200, {"data": ct.get("rrd_hour", []) if params.get("timeframe") == "hour" else []}
    if what == "interfaces":
        return 200, {"data": ct.get("interfaces", []) if running else None}
    return None


# ---- ACT-01: the write side of the mocked cluster (task table, writes, migrate precondition) ----

OPS_USER = "overvisor-ops@pve!console"
TASK_TYPES = {"start": "qmstart", "shutdown": "qmshutdown", "reboot": "qmreboot", "stop": "qmstop", "reset": "qmreset",
              "suspend": "qmsuspend", "resume": "qmresume"}


CT_TASKS = {"start": "vzstart", "shutdown": "vzshutdown", "reboot": "vzreboot", "stop": "vzstop"}


# what our token may not set when it creates a container, with Proxmox's words, and what is a mistake
CT_ROOT_ONLY = ((r"hookscript", "changing the hookscript is"), (r"dev\d+", "configuring device passthrough is"))
CT_CREATE = {"vmid", "ostemplate", "hostname", "rootfs", "storage", "cores", "cpulimit", "cpuunits", "memory", "swap", "nameserver", "searchdomain",
             "ssh-public-keys", "password", "features", "onboot", "startup", "protection", "tags", "description", "pool", "unprivileged", "start", "force",
             "restore", "unique", "allow-identity-mismatch", "ignore-unpack-errors", "template", "entrypoint", "env", "ostype", "arch", "cmode", "lock",
             "debug", "bwlimit", "ha-managed", "console", "tty", "timezone", "hookscript"}


def container_create(cluster: "Ops01Cluster", node: str, params: dict) -> tuple[int, object]:
    """POST nodes/{node}/lxc without `restore`, on a free ID: the container is there afterwards, also a **privileged** one. Proxmox is
    no second gate for what Overvisor must not send, so this is none either."""
    def no(message, status=500):
        return status, {"data": None, "message": message + "\n"}
    if odd := [k for k in params if k not in CT_CREATE and not re.fullmatch(r"(net|mp|dev|unused)\d+", k)]:
        return 400, {"data": None, "message": "Parameter verification failed.\n", "errors": {odd[0]: "property is not defined in schema"}}
    for name in ("unique", "allow-identity-mismatch"):
        if name in params:
            return 400, {"data": None, "message": "Parameter verification failed.\n", "errors": {name: "missing property - 'restore'"}}
    if params.get("pool") not in (None, *(p["poolid"] for p in cluster.pools)):
        return no("Permission check failed", 403)
    for pattern, what in CT_ROOT_ONLY:
        if any(re.fullmatch(pattern, k) for k in params):
            return no(f"Permission check failed ({what} only allowed for root@pam)", 403)
    if any(re.fullmatch(r"mp\d+", k) and v.startswith("/") for k, v in params.items()):
        return no("Permission check failed (mount point type bind is only allowed for root@pam)", 403)
    if {f.partition("=")[0] for f in params.get("features", "").split(",") if f} - {"nesting"}:
        return no("Permission check failed (changing feature flags (except nesting) is only allowed for root@pam)", 403)
    if params["ostemplate"] not in [r["volid"] for r in cluster.content.get(params["ostemplate"].split(":")[0], [])]:
        return no(f"volume '{params['ostemplate']}' does not exist")
    vmid = int(params["vmid"])
    config = {k: int(v) if v.isdigit() else v for k, v in params.items() if k not in (
        "vmid", "ostemplate", "rootfs", "storage", "password", "ssh-public-keys", "pool", "start", "force", "unprivileged", "bwlimit", "ha-managed")}
    storage, _, rest = params.get("rootfs", "local-lvm:4").partition(":")
    size, _, options = rest.partition(",")
    config |= {"rootfs": f"{storage}:vm-{vmid}-disk-0,{options + ',' if options else ''}size={size}G", "digest": cluster.new_digest(),
               "arch": params.get("arch", "amd64"), "ostype": params.get("ostype", "debian"),
               "meta": "ctime=1791000000,uid=abcdefghijkmnopqrstu"}
    if params.get("unprivileged", "1") == "1":
        config["unprivileged"] = 1
    for k in [k for k in config if re.fullmatch(r"net\d+", k) and "hwaddr=" not in str(config[k])]:
        cluster._pid += 1
        config[k] += f",hwaddr=BC:24:11:00:00:{cluster._pid % 256:02X}"
    config |= cluster.ct_made_with
    cluster.add_container(vmid, config, node=node, status="running" if params.get("start") == "1" else "stopped", template=int(params.get("template", 0)))
    return 200, {"data": cluster.new_task(node, "vzcreate", vmid)}


def container_write(cluster: "Ops01Cluster", method: str, node: str, rest: str, params: dict) -> tuple[int, object]:
    """What Proxmox answers to a write under nodes/{node}/lxc: a task, or its own refusal."""
    def task(kind, vmid):
        return 200, {"data": cluster.new_task(node, kind, vmid)}

    def no(message, status=500):
        return status, {"data": None, "message": message + "\n"}

    def place(vmid):
        return next((r for r in cluster.resources if r.get("vmid") == int(vmid) and r["type"] in ("qemu", "lxc")), None)
    if method == "POST" and rest == "":
        over = place(params["vmid"])
        if over and over["type"] == "qemu":
            return no(f"VM {over['vmid']} already exists on node '{over['node']}'")
        if over and params.get("force") != "1":
            return no(f"CT {over['vmid']} already exists on node '{over['node']}'")
        if over and over["status"] == "running":
            return no("can't overwrite running container")
        if params.get("restore") == "1" and ":vztmpl/" in params["ostemplate"]:
            return no("unable to restore CT - not a backup")
        return task("vzrestore", params["vmid"]) if params.get("restore") == "1" else container_create(cluster, node, params)
    vmid, _, what = rest.strip("/").partition("/")
    ct = cluster.containers.get(int(vmid))
    if ct is None or ct["row"]["node"] != node:
        return no(f"Configuration file 'nodes/{node}/lxc/{vmid}.conf' does not exist")
    row, running = ct["row"], ct["row"]["status"] == "running"
    if method == "DELETE" and what == "":
        if running:
            return no(f"unable to destroy CT {vmid} - container is running")
        return no(f"can't remove CT {vmid} - protection mode enabled") if ct["config"].get("protection") else task("vzdestroy", vmid)
    if method == "DELETE" and re.fullmatch(r"snapshot/[\w-]+", what):
        return task("vzdelsnapshot", vmid)
    if method == "POST" and what.startswith("status/"):
        action = what.removeprefix("status/")
        if running == (action == "start"):
            return no(f"CT {vmid} {'already' if running else 'not'} running")
        return task(CT_TASKS[action], vmid)
    if method == "POST" and what == "snapshot":
        return task("vzsnapshot", vmid)
    if method == "POST" and re.fullmatch(r"snapshot/[\w-]+/rollback", what):
        return task("vzrollback", vmid)
    if method == "POST" and what == "migrate":
        if any(r["sid"] == f"ct:{vmid}" for r in cluster.ha_resources):
            return task("hamigrate", vmid)
        if running and not {"online", "restart"} & set(params):
            return no("can't migrate running container without --online or --restart")
        return task("vzmigrate", vmid)
    if method == "POST" and what == "clone":
        if not row["template"] and params.get("full") != "1":
            return no(f"can't lock file '/run/lock/lxc/pve-config-{vmid}.lock' - got timeout")
        if running and "snapname" not in params:
            return no("Full clone of a running container is only possible from a snapshot")
        return task("vzclone", vmid)
    if (method, what) in (("PUT", "config"), ("PUT", "resize"), ("POST", "move_volume")):
        return container_change(cluster, ct, what, params)
    if method == "POST" and what == "template":  # a task that the answer does not name
        if "lock" in ct["config"]:
            return no(f"CT is locked ({ct['config']['lock']})")
        if any(s["name"] != "current" for s in ct.get("snapshots", [])):
            return no("unable to create template, because CT contains snapshots")
        if row["template"]:
            return no("you can't convert a template to a template")
        if running:
            return no("you can't convert a CT to template if the CT is running")
        ct["config"] = {**ct["config"], "template": 1, "digest": cluster.new_digest()}
        row["template"] = 1
        cluster.new_task(node, "vztemplate", vmid)
        return 200, {"data": None}
    if method == "POST" and what == "vncproxy":
        return 200, {"data": {"port": 5902, "ticket": VNC_TICKET, "upid": cluster.new_task(node, "vncproxy", vmid), "user": OPS_USER,
                              "cert": "-----BEGIN CERTIFICATE-----\nMIIfake\n-----END CERTIFICATE-----"}}
    return 501, {"data": None, "message": "not mocked"}


# what waits for the restart of a running container, beside a mount point that is there already and one that goes
CT_WAITS = {"nameserver", "searchdomain", "features", "tty", "console", "rootfs"}


def container_change(cluster: "Ops01Cluster", ct: dict, what: str, params: dict) -> tuple[int, object]:
    """PUT config, PUT resize and POST move_volume, with Proxmox's own refusals. The changes are kept."""
    row, cfg = ct["row"], ct["config"]
    vmid, running = row["vmid"], row["status"] == "running"
    wait = ct.setdefault("pending", {})
    new, gone = wait.setdefault("set", {}), wait.setdefault("delete", [])
    deleted, reverted = ([k for k in params.get(p, "").split(",") if k] for p in ("delete", "revert")) if what == "config" else ([], [])
    values = {k: v for k, v in params.items() if k not in ("delete", "revert", "digest")} if what == "config" else {}

    def no(message, status=500):
        return status, {"data": None, "message": message + "\n"}

    def disks(config):
        return {re.split("[:,]", str(v))[1] for k, v in config.items() if re.fullmatch(r"rootfs|(mp|unused)\d+", k) and ":" in str(v)}

    def flags(value):
        return {k: v for k, _, v in (x.partition("=") for x in str(value or "").split(",") if x) if k != "nesting"}
    if params.get("digest") not in (None, cfg.get("digest")):
        return no("detected modified configuration - file changed by other user? Try again.")
    if "lock" in cfg:
        return no(f"CT is locked ({cfg['lock']})")
    if what == "resize":
        size = next(p for p in cfg[params["disk"]].split(",") if p.startswith("size="))
        if not params["size"].startswith("+"):
            return no("unable to shrink disk size")
        grown = f"size={int(size[5:-1]) + int(params['size'][1:-1])}G"
        ct["config"] = {**cfg, params["disk"]: cfg[params["disk"]].replace(size, grown), "digest": cluster.new_digest()}
        return 200, {"data": cluster.new_task(row["node"], "resize", vmid)}
    if what == "move_volume":
        if running:
            return no("cannot move volumes of a running container")
        if params.get("delete") == "1" and any(s["name"] != "current" for s in ct.get("snapshots", [])):
            return no("you can't move a volume with snapshots and delete the source")
        return 200, {"data": cluster.new_task(row["node"], "move_volume", vmid)}
    # what root alone may set, and what Proxmox lets the token set (env, entrypoint, ostype, arch, lock: so no refusal here)
    if any(k.startswith("lxc") for k in values):
        return no("Parameter verification failed.", 400)
    if "unprivileged" in values:
        return no("unable to modify read-only option: 'unprivileged'")
    if {k for k in values if k == "hookscript" or k.startswith("dev")} or any(str(v).startswith("/") for k, v in values.items() if k.startswith("mp")) or (
            "features" in values and flags(values["features"]) != flags(cfg.get("features"))) or "features" in deleted:
        return no("Permission check failed", 403)
    for k in [*values, *deleted]:
        if cfg.get("protection") in (1, "1") and re.fullmatch(r"rootfs|(mp|unused)\d+", k):
            return no(f"can't update CT {vmid} drive '{k}' - protection mode enabled")
    for k in reverted:
        new.pop(k, None)
        if k in gone:
            gone.remove(k)
    for k, v in values.items():
        if re.fullmatch(r"net\d+", k) and "hwaddr=" not in v:
            cluster._pid += 1
            v += f",hwaddr=BC:24:11:00:00:{cluster._pid % 256:02X}"
        if m := re.fullmatch(r"([\w.-]+):(\d+)((?:,.*)?)", v if k.startswith("mp") else ""):  # a new volume
            n = next(n for n in range(99) if f"vm-{vmid}-disk-{n}" not in disks(cfg) | disks(new))
            v = f"{m[1]}:vm-{vmid}-disk-{n}{m[3]},size={m[2]}G"
        for old in [o for o in cfg if o.startswith("unused") and k.startswith("mp") and cfg[o] == v.split(",")[0]]:
            del cfg[old]
        if k in gone:
            gone.remove(k)
        v = int(v) if re.fullmatch(r"\d+", v) and k not in ("hostname", "description", "tags") else v
        if running and (k in CT_WAITS or (k.startswith("mp") and k in cfg)):
            new[k] = v
            if cfg.get(k) == v:
                del new[k]
        else:
            new.pop(k, None)
            cfg[k] = v
    for k in deleted:
        new.pop(k, None)
        if k not in cfg:
            continue
        if running and (k in CT_WAITS or k.startswith("mp")):
            gone.append(k)
        elif k.startswith("mp"):
            cfg[next(f"unused{n}" for n in range(99) if f"unused{n}" not in cfg)] = cfg.pop(k).split(",")[0]
        else:
            del cfg[k]
    cfg["digest"] = cluster.new_digest()
    return 200, {"data": None}


class Cluster:
    """Answers the write calls like Proxmox: each one that starts a task gets a UPID; a task is "running" for
    `polls_until_done` status reads, then "stopped" with `exitstatus`."""

    def __init__(self):
        self.tasks: dict[str, dict] = {}
        self.polls_until_done = 1
        self.exitstatus = "OK"
        self.config_patch: dict[int, dict] = {}
        self.migrate_pre: dict | None = None
        self.config_post_sync = False  # VM-01: POST config answers null (finished within background_delay)
        self.pending: dict[int, list] = {}  # VM-01: GET qemu/{vmid}/pending rows per VM (default: the config, nothing pending)
        self._pid = 0x1000
        self.containers = example_containers()  # LXC-01: vmid -> see container_read
        self.ct_made_with: dict = {}  # LXC-01 phase 4: options that a container has after its create, although nobody sent them
        # PROV-01
        self.created: dict[int, dict] = {}  # vmid -> {node, params, template}
        self.taken: set[int] = set()  # VMIDs someone else took meanwhile (nextid says no)
        self.ha_added: list[dict] = []
        self.rule_updates: list[tuple[str, dict]] = []
        self.fail_types: set[str] = set()  # task types that end with an error (e.g. {"qmclone"})
        # HA (PROV-01 review L1): after an HA add with state started, the LRM starts the VM with a qmstart task as
        # root@pam on the node HA picks (ha_start_node, else the VM's). ha_starts=False: nothing happens;
        # ha_state: what ha/status/current reports for the added services.
        self.ha_starts = True
        self.ha_start_node: str | None = None
        self.ha_state = "started"

    def new_task(self, node: str, kind: str, vmid: str | int, user: str = OPS_USER, start: int = 1_791_188_200) -> str:
        """`start` defaults to the tests' clock (Clock.wall() at t=1000)."""
        self._pid += 1
        upid = f"UPID:{node}:{self._pid:08X}:{0x2000 + self._pid:08X}:{start:08X}:{kind}:{vmid}:{user}:"
        self.tasks[upid] = {"upid": upid, "node": node, "type": kind, "id": str(vmid), "user": user,
                            "starttime": start, "pid": self._pid, "polls": 0, "status": "running",
                            "log": [f"starting {kind} of {vmid}", "working…"]}
        return upid

    def new_digest(self) -> str:
        """LXC-01 phase 3: a config has another one after each change."""
        self._pid += 1
        return f"{self._pid:040x}"

    def added_services(self) -> list[dict]:
        """What ha/status/current reports for the services added by HA add calls (PROV-01; OPS-01's state uses it too)."""
        return [{"id": f"service:{p['sid']}", "sid": p["sid"], "type": "service", "state": self.ha_state,
                 "request_state": p.get("state", "started"), "node": self.ha_start_node or "node2"}
                for p in self.ha_added]

    def write(self, method: str, path: str, params: dict):
        ok = lambda data: (200, {"data": data})  # noqa: E731
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/status/(\w+)", path)
        if method == "POST" and m:
            return ok(self.new_task(m[1], TASK_TYPES.get(m[3], "qm" + m[3]), m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/snapshot", path)
        if method == "POST" and m:
            return ok(self.new_task(m[1], "qmsnapshot", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/snapshot/([\w-]+)/rollback", path)
        if method == "POST" and m:
            return ok(self.new_task(m[1], "qmrollback", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/snapshot/([\w-]+)", path)
        if method == "DELETE" and m:
            return ok(self.new_task(m[1], "qmdelsnapshot", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/vzdump", path)
        if method == "POST" and m:
            return ok(self.new_task(m[1], "vzdump", params.get("vmid", "")))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/migrate", path)
        if method == "POST" and m:
            return ok(self.new_task(m[1], "qmigrate", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/config", path)
        if method == "PUT" and m:
            return ok(None)
        if method == "POST" and m:  # VM-01: the asynchronous config update returns a task
            return ok(None if self.config_post_sync else self.new_task(m[1], "qmconfig", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/resize", path)
        if method == "PUT" and m:
            return ok(self.new_task(m[1], "resize", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/move_disk", path)
        if method == "POST" and m:
            return ok(self.new_task(m[1], "qmmove", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/(unlink|cloudinit)", path)
        if method == "PUT" and m:
            return ok(None)
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)", path)
        if method == "DELETE" and m:
            return ok(self.new_task(m[1], "qmdestroy", m[2]))
        # PROV-01
        m = re.fullmatch(r"/nodes/(node\d)/qemu", path)
        if method == "POST" and m:
            vmid = int(params["vmid"])
            self.created[vmid] = {"node": m[1], "params": params, "template": False}
            return ok(self.new_task(m[1], "qmcreate", vmid))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/template", path)
        if method == "POST" and m:
            if int(m[2]) in self.created:
                self.created[int(m[2])]["template"] = True
            return ok(self.new_task(m[1], "qmtemplate", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/clone", path)
        if method == "POST" and m:
            newid = int(params["newid"])
            self.created[newid] = {"node": params.get("target", m[1]), "params": params, "template": False, "source": int(m[2])}
            return ok(self.new_task(m[1], "qmclone", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/config", path)
        if method == "POST" and m:
            return ok(self.new_task(m[1], "qmconfig", m[2]))
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/resize", path)
        if method == "PUT" and m:
            return ok(self.new_task(m[1], "qmresize", m[2]))
        if method == "POST" and path == "/cluster/ha/resources":
            self.ha_added.append(params)
            vmid = int(params["sid"].split(":")[-1])
            if self.ha_starts and params.get("state", "started") == "started":
                ct = params["sid"].startswith("ct:")
                node = self.ha_start_node or (self.containers[vmid]["row"]["node"] if ct else self.created.get(vmid, {}).get("node", "node2"))
                self.new_task(node, "vzstart" if ct else "qmstart", vmid, user="root@pam")
            return ok(None)
        m = re.fullmatch(r"/cluster/ha/rules/([\w-]+)", path)
        if method == "PUT" and m:
            self.rule_updates.append((m[1], params))
            return ok(None)
        m = re.fullmatch(r"/nodes/(node\d)/tasks/(UPID:[^/]+)", path)
        if method == "DELETE" and m and m[2] in self.tasks:
            t = self.tasks[m[2]]
            t.update(status="stopped", exitstatus="unexpected status", endtime=t["starttime"] + 3)
            return ok(None)
        return 501, {"data": None, "message": "not mocked"}

    def read(self, path: str, params: dict):
        ok = lambda data: (200, {"data": data})  # noqa: E731
        if path == "/cluster/ha/status/current" and self.ha_added:
            return ok((load("ha_status") or []) + self.added_services())
        if path == "/cluster/tasks":
            rows = [{k: v for k, v in t.items() if k not in ("polls", "log", "pid")} for t in self.tasks.values()]
            for r in rows:
                if r["status"] == "running":
                    r.pop("status")  # Proxmox: no status until the task ends
                else:
                    r["status"] = r.pop("exitstatus", "OK")
            return ok(rows)
        m = re.fullmatch(r"/nodes/(node\d)/tasks/(UPID:[^/]+)/(status|log)", path)
        if m:
            t = self.tasks.get(m[2])
            if t is None:
                return 400, {"data": None, "message": "no such task"}
            if m[3] == "log":
                start = int(params.get("start", 0))
                lines = t["log"] + ([f"TASK {t.get('exitstatus', 'OK')}"] if t["status"] == "stopped" else [])
                return ok([{"n": i + 1, "t": x} for i, x in enumerate(lines)][start:])
            t["polls"] += 1
            if t["status"] == "running" and t["polls"] > self.polls_until_done:
                exit_ = f"clone failed: no space left on device ({t['type']})" if t["type"] in self.fail_types else self.exitstatus
                t.update(status="stopped", exitstatus=exit_, endtime=t["starttime"] + 5)
            out = {k: t[k] for k in ("upid", "node", "type", "id", "user", "starttime", "pid", "status")}
            if t["status"] == "stopped":
                out["exitstatus"] = t["exitstatus"]
            return ok(out)
        m = re.fullmatch(r"/nodes/(node\d)/lxc/(\d+)/(config|pending|status/current|snapshot|snapshot/[\w-]+/config|migrate|rrddata|interfaces)", path)
        if m and int(m[2]) in self.containers and self.containers[int(m[2])]["row"]["node"] == m[1]:
            return container_read(self.containers[int(m[2])], m[3], params)
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/config", path)
        if m and int(m[2]) in self.config_patch:
            status, body = answer(path, params)
            return status, {"data": {**body["data"], **self.config_patch[int(m[2])]}}
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/pending", path)
        if m:
            if int(m[2]) in self.pending:
                return ok(self.pending[int(m[2])])
            status, body = self.read(f"/nodes/{m[1]}/qemu/{m[2]}/config", {}) or answer(f"/nodes/{m[1]}/qemu/{m[2]}/config", {})
            if status != 200:
                return status, body
            return ok([{"key": k, "value": v} for k, v in sorted(body["data"].items()) if k != "digest"])
        if path == "/cluster/nextid":
            used = {r["vmid"] for r in RESOURCES if isinstance(r.get("vmid"), int)} | set(self.created) | set(self.containers) | self.taken
            if params.get("vmid"):
                v = int(params["vmid"])
                return (400, {"data": None, "message": f"VM {v} already exists"}) if v in used else ok(v)
            n = 100
            while n in used:
                n += 1
            return ok(n)
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/migrate", path)
        if m:
            if self.migrate_pre is not None:
                return ok(self.migrate_pre)
            vmid = int(m[2])
            res = next(r for r in RESOURCES if r.get("vmid") == vmid)
            others = [n for n in NODES if n != m[1]]
            # MIG-01: as Proxmox 9.3.1, every other node is in not_allowed_nodes, an allowed one with an empty entry
            return ok({"running": int(res["status"] == "running"), "allowed_nodes": others, "not_allowed_nodes": {n: {} for n in others},
                       "local_disks": [], "local_resources": [], "mapped-resources": [], "mapped-resource-info": {},
                       "has-dbus-vmstate": 1})
        return None


# ---- OPS-01: console, nodes, HA, storage content, restore (synthetic data: fixtures/ops01-synthetic/) ----

SYN = json.loads((ROOT / "fixtures" / "ops01-synthetic" / "mock.json").read_text())
APT_NODE4 = json.loads((ROOT / "fixtures" / "acme-lab" / "apt-repositories-node1.json").read_text())
VNC_TICKET = "PVEVNC:6763F1A0::tEsTvNcTiCkEt0000aaaa+bbbb/cccc=="  # made up, like the token secrets


class Ops01Cluster(Cluster):
    """Cluster plus the OPS-01 calls. State: HA resources and rules, maintenance per node, storage content."""

    def __init__(self):
        super().__init__()
        ha = load("ha_status")
        self.ha_status = copy.deepcopy(ha)
        self.ha_resources = [{"sid": e["sid"], "state": e.get("request_state", "started"), "type": e["sid"].split(":")[0],
                              "max_restart": e.get("max_restart", 1), "max_relocate": e.get("max_relocate", 1),
                              "digest": "abc123"} for e in ha if e.get("type") == "service"]
        self.ha_rules = copy.deepcopy(load("ha_rules"))
        # BKP-01: the PBS datastore of the example cluster (a superset of ops01-synthetic's backup-a), its jobs and runs
        self.content = {**copy.deepcopy(SYN["content"]), "backup-a": load("backup_content")}
        self.backup_jobs = load("backup_jobs")
        self.not_backed_up = load("not_backed_up")
        self.backup_tasks = load("backup_tasks")
        self.resources = copy.deepcopy(RESOURCES)
        for r in self.resources:  # LXC-01 phase 2: a container's line and its state are this cluster's own
            if r["type"] == "lxc":
                self.containers[r["vmid"]]["row"] = r
        self.backup_configs: dict[str, str] = {}  # volume ID -> what vzdump/extractconfig answers
        self.status = copy.deepcopy(load("cluster_status"))
        self.vncproxy_answer: dict | None = None
        self.pools = load("pools")
        self.appliances = load("appliances")  # LXC-01 phase 4: Proxmox's list of templates to download
        self.uploads: list[dict] = []

    def add_container(self, vmid: int, config: dict, *, node: str = "node2", status: str = "running", template: int = 0, **more) -> dict:
        """LXC-01: one more container in the cluster, with a config as Proxmox answers it; `more`: see container_read."""
        row = {"id": f"lxc/{vmid}", "type": "lxc", "vmid": vmid, "node": node, "name": config.get("hostname", f"CT{vmid}"), "status": status,
               "template": template, "maxcpu": config.get("cores", 1), "maxmem": config.get("memory", 512) * 2**20, "maxdisk": 2**31,
               "cpu": 0, "mem": 0, "disk": 0, "uptime": 0}
        self.containers[vmid] = {"row": row, "config": config, **more}
        self.resources.append(row)
        return row

    def set_container(self, vmid: int, status: str | None = None, **config) -> dict:
        """LXC-01 phase 2: the example container in another state, or with other options (None takes one away)."""
        ct = self.containers[vmid]
        if status:
            ct["row"]["status"] = status
            ct.pop("status", None)
        ct["config"] = {k: v for k, v in {**ct["config"], **config}.items() if v is not None}
        return ct

    def services(self):
        return [e for e in self.ha_status if e.get("type") == "service"]

    def write(self, method, path, params):
        ok = lambda data: (200, {"data": data})  # noqa: E731
        m = re.fullmatch(r"/nodes/(node\d)/lxc(/.*)?", path)
        if m and method != "GET":
            return container_write(self, method, m[1], m[2] or "", params)
        m = re.fullmatch(r"/nodes/(node\d)/qemu/(\d+)/vncproxy", path)
        if method == "POST" and m:
            upid = self.new_task(m[1], "vncproxy", m[2])
            return ok(self.vncproxy_answer or {"port": 5901, "ticket": VNC_TICKET, "upid": upid, "user": OPS_USER,
                                               "cert": "-----BEGIN CERTIFICATE-----\nMIIfake\n-----END CERTIFICATE-----"})
        m = re.fullmatch(r"/nodes/(node\d)/maintenance", path)
        if method == "PUT" and m:
            for e in self.ha_status:
                if e.get("type") == "lrm" and e.get("node") == m[1]:
                    e["maintenance-requested"] = int(params.get("maintenance-mode") == "enable")
            return ok(None)
        m = re.fullmatch(r"/nodes/(node\d)/status", path)
        if method == "POST" and m:
            return ok(None)
        if path == "/cluster/ha/resources" and method == "POST":
            self.ha_resources.append({"sid": params["sid"], "state": params.get("state", "started"), "type": params["sid"].split(":")[0]})
            return super().write(method, path, params)  # PROV-01's LRM start and ha_added
        m = re.fullmatch(r"/cluster/ha/resources/((?:vm|ct):\d+)(/migrate|/relocate)?", path)
        if m:
            if not any(r["sid"] == m[1] for r in self.ha_resources):
                return 500, {"data": None, "message": f"no such resource '{m[1]}'"}
            if m[2] and method == "POST":
                return ok({"sid": m[1], "requested-node": params.get("node")})
            if method == "PUT":
                for r in self.ha_resources:
                    if r["sid"] == m[1] and "state" in params:
                        r["state"] = params["state"]
                return ok(None)
            if method == "DELETE":
                self.ha_resources = [r for r in self.ha_resources if r["sid"] != m[1]]
                return ok(None)
        if path == "/cluster/ha/rules" and method == "POST":
            self.ha_rules.append({k: v for k, v in params.items()})
            return ok(None)
        m = re.fullmatch(r"/cluster/ha/rules/([\w-]+)", path)
        if m and method == "DELETE":
            self.ha_rules = [r for r in self.ha_rules if r["rule"] != m[1]]
            return ok(None)
        if path in ("/cluster/ha/status/arm-ha", "/cluster/ha/status/disarm-ha") and method == "POST":
            for e in self.ha_status:
                if e.get("type") == "fencing":
                    e["armed-state"] = "armed" if path.endswith("/arm-ha") else "disarmed"
                    e.pop("resource_mode", None)
                    if "resource-mode" in params:
                        e["resource_mode"] = params["resource-mode"]
            return ok(None)
        m = re.fullmatch(r"/nodes/(node\d)/aplinfo", path)
        if m and method == "POST":  # LXC-01
            storage = next((s for s in load("storage_cfg") if s["storage"] == params["storage"]), {})
            if "vztmpl" not in storage.get("content", "").split(","):
                return 500, {"data": None, "message": f"storage '{params['storage']}' does not support templates\n"}
            if params["template"] not in [a["template"] for a in self.appliances]:
                return 400, {"data": None, "message": "Parameter verification failed.\n", "errors": {"template": "no such template"}}
            return ok(self.new_task(m[1], "download", params["template"]))  # the ID is the file name (pve-manager, PVE/API2/Nodes.pm)
        m = re.fullmatch(r"/nodes/(node\d)/storage/([\w.-]+)/download-url", path)
        if m and method == "POST":
            return ok(self.new_task(m[1], "download", params["filename"]))
        m = re.fullmatch(r"/nodes/(node\d)/storage/([\w.-]+)/content/(.+)", path)
        if m and method == "DELETE":
            from urllib.parse import unquote
            volid = unquote(m[3])
            self.content[m[2]] = [r for r in self.content.get(m[2], []) if r["volid"] != volid]
            return ok(self.new_task(m[1], "imgdel", ""))
        m = re.fullmatch(r"/nodes/(node\d)/qemu", path)
        if m and method == "POST" and "archive" in params:  # a restore; a create is PROV-01's (the base class)
            return ok(self.new_task(m[1], "qmrestore", params.get("vmid", "")))
        return super().write(method, path, params)

    def read(self, path, params):
        ok = lambda data: (200, {"data": data})  # noqa: E731
        if path == "/cluster/ha/status/current":
            return ok(self.ha_status + self.added_services())
        if path == "/cluster/ha/rules":
            return ok(self.ha_rules)
        if path == "/cluster/ha/resources":
            return ok(self.ha_resources)
        if path == "/pools":
            return ok(self.pools)
        if re.fullmatch(r"/nodes/(node\d)/aplinfo", path):
            return ok(self.appliances)
        m = re.fullmatch(r"/nodes/(node\d)/vzdump/extractconfig", path)
        if m:
            text = self.backup_configs.get(params["volume"])
            return ok(text) if text is not None else (500, {"data": None, "message": "unable to extract the config\n"})
        if path == "/cluster/ha/status/manager_status":
            return ok(SYN["ha_manager"])
        if path == "/cluster/status":
            return ok(self.status)
        if path == "/cluster/backup":
            return ok(self.backup_jobs)
        if path == "/cluster/backup-info/not-backed-up":
            return ok(self.not_backed_up)
        if path == "/cluster/jobs/schedule-analyze":  # "20:00" or "sun 02:00", in UTC; strictly after starttime, as Proxmox
            *day, hhmm = params["schedule"].split()
            t = (int(params["starttime"]) // 60 + 1) * 60
            while time.strftime("%H:%M", time.gmtime(t)) != hhmm or (day and time.strftime("%a", time.gmtime(t)).lower() != day[0]):
                t += 60
            return ok([{"timestamp": t, "utc": time.asctime(time.gmtime(t))}])
        m = re.fullmatch(r"/nodes/(node\d)/tasks/(UPID:[^/]+)/log", path)
        t = next((t for t in self.backup_tasks if m and t["upid"] == m[2]), None)
        if t is not None:
            start, limit = int(params.get("start", 0)), int(params.get("limit", 50))
            return ok([{"n": i + 1, "t": x} for i, x in enumerate(t["log"])][start:start + limit])
        if m and m[2].split(":")[5] == "vzdump" and any(t["upid"] == m[2] for ts in SYN["tasks"].values() for t in ts):
            # ops01-synthetic's backups: started by hand (no --quiet)
            return ok([{"n": 1, "t": f"INFO: starting new backup job: vzdump {m[2].split(':')[6] or '214 218'} --storage backup-a --mode snapshot"}])
        if path == "/cluster/resources":
            return ok(self.resources)
        m = re.fullmatch(r"/nodes/(node\d)/(disks/list|subscription|apt/repositories|apt/update|tasks)", path)
        if m:
            node, what = m[1], m[2]
            if what == "disks/list":
                return ok(SYN["disks"].get(node, []))
            if what == "subscription":
                return ok({**SYN["subscription"], "key": "pve4b-0000000000", "serverid": "ABCD"})
            if what == "apt/repositories":  # UI-05: the example file, for every node
                return ok(copy.deepcopy(APT_NODE4))
            if what == "apt/update":
                return ok(SYN["updates"].get(node, []))
            mine = []
            for t in self.tasks.values():
                if t["node"] != node:
                    continue
                row = {k: v for k, v in t.items() if k not in ("polls", "log", "pid", "status", "exitstatus")}
                if t["status"] == "stopped":
                    row["status"] = t.get("exitstatus", "OK")  # Proxmox: the exit status, absent while running
                mine.append(row)
            rows = list(SYN["tasks"].get(node, [])) + mine
            if params.get("typefilter") == "vzdump":  # BKP-01: only there, so that the other tests' task lists stay theirs
                rows += [{k: v for k, v in t.items() if k != "log"} for t in self.backup_tasks if t["node"] == node]
            if "typefilter" in params:
                rows = [r for r in rows if r["type"] == params["typefilter"]]
            if params.get("source") == "active":  # pve-manager, PVE/API2/Tasks.pm: a running one is RUNNING here; one that has just ended can still be there
                rows = [{**r, "status": r.get("status", "RUNNING")} for r in mine]
            if params.get("source") == "archive":  # ended tasks only
                rows = [r for r in rows if r.get("endtime")]
            if "until" in params:
                rows = [r for r in rows if r["starttime"] <= int(params["until"])]
            if "vmid" in params:
                rows = [r for r in rows if r.get("id") == params["vmid"]]
            if params.get("errors") == "1":
                rows = [r for r in rows if r.get("status") not in (None, "OK")]
            rows.sort(key=lambda r: -r["starttime"])
            return ok(rows[: int(params.get("limit", 50))])
        m = re.fullmatch(r"/nodes/(node\d)/rrddata", path)
        if m:
            n = CAPTURE["nodes"].get(m[1])
            return ok(n["rrd_hour"] if n and params.get("timeframe") == "hour" else [])
        m = re.fullmatch(r"/nodes/(node\d)/storage/([\w.-]+)/content", path)
        if m:
            rows = [r for r in self.content.get(m[2], []) if r.get("content") == params.get("content", r.get("content"))]
            if "vmid" in params:
                rows = [r for r in rows if str(r.get("vmid")) == params["vmid"]]
            # As Proxmox does: a backup volume is listed only to a token with VM.Backup and
            # Datastore.AllocateSpace. The read token (PVEAuditor) has neither and sees none; the ops token sees them.
            if getattr(self, "token", "read") != "ops":
                rows = [r for r in rows if r.get("content") != "backup"]
            return ok(rows)
        return super().read(path, params)
