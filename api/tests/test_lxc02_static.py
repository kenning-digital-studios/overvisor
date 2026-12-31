# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 2: the fixed list of /cts routes, and rule 4: the last check before a call about a container."""
import ast
import asyncio
import re
from pathlib import Path

import pytest

from app import lxcpolicy
from tests import apidoc

APP = Path(__file__).resolve().parents[1] / "app"
C = "/api/v1/cts/{node}/{vmid}"
# a container is read through the /vms/… routes of phase 1
ROUTES = {(f"{C}/migrate", "GET"), (f"{C}/power", "POST"), (f"{C}/snapshots", "POST"),
          (f"{C}/snapshots/{{name}}/rollback", "POST"), (f"{C}/snapshots/{{name}}", "DELETE"), (f"{C}/backup", "POST"), (f"{C}/migrate", "POST"),
          (f"{C}/clone", "POST"), (C, "DELETE"), ("/api/v1/cts/{node}/restore", "POST"), (f"{C}/console", "POST"), (f"{C}/console/ws", "WEBSOCKET"),
          # phase 3 (app/lxcedit.py)
          (f"{C}/options", "PUT"), (f"{C}/resources", "PUT"), (f"{C}/volumes/{{key}}/resize", "PUT"), (f"{C}/volumes/{{key}}/move", "POST"),
          (f"{C}/volumes/{{key}}/detach", "POST"), (f"{C}/volumes/{{key}}/attach", "POST"), (f"{C}/volumes/{{key}}", "DELETE"),
          (f"{C}/pending/revert", "POST"),
          # phase 4 (app/lxccreate.py)
          ("/api/v1/cts/plan", "POST"), ("/api/v1/cts", "POST"), (f"{C}/template", "POST")}


def test_the_container_routes_are_exactly_the_contracts(make):
    c = make()
    app = c.app.state.clusters[c.app.state.default_cluster].app
    got = {(r.path, m) for r in app.routes if getattr(r, "path", "").startswith("/api/v1/cts") for m in (getattr(r, "methods", None) or {"WEBSOCKET"}) - {"HEAD"}}
    assert got == ROUTES


def test_every_allowed_call_is_in_the_api_reference():
    rests = ("", "/312", "/312/status/start", "/312/status/shutdown", "/312/snapshot", "/312/snapshot/abc/rollback", "/312/snapshot/abc", "/312/migrate",
             "/312/clone", "/312/vncproxy", "/312/config", "/312/resize", "/312/move_volume", "/312/template",
             # FW-01 phase 2
             *(f"/312/firewall/{x}" for x in ("options", "rules", "rules/0", "aliases", "aliases/web", "ipset", "ipset/web", "ipset/web/10.20.0.0%2F24")))
    for method, pattern, names in lxcpolicy.CALLS:
        rest = next(x for x in rests if pattern.fullmatch(x))
        values = {"timeout": "5", "restart": "1", "full": "1", "start": "1", "restore": "1", "force": "1", "unprivileged": "1", "websocket": "1", "purge": "1",
                  "destroy-unreferenced-disks": "1", "newid": "990", "vmid": "990", "target": "node2", "storage": "san-vm", "hostname": "a1", "snapname": "abc",
                  # phase 3
                  **dict.fromkeys(("cores", "cpulimit", "cpuunits", "memory", "swap", "onboot", "protection", "console"), "1"), "memory": "16", "tty": "1",
                  "disk": "mp0", "volume": "mp0", "size": "+1G", "delete": "1",
                  # FW-01 phase 2
                  **({"enable": "1", "policy_in": "DROP", "policy_out": "ACCEPT", "dhcp": "1", "macfilter": "1", "ndp": "1", "radv": "1", "type": "in", "log": "info",
                      "moveto": "1", "nomatch": "1", "cidr": "10.20.0.0/24", "name": "web"} if "/firewall/" in rest else {})}
        # net0 to net31 and mp0 to mp255 are one parameter in the reference: net[n], mp[n]
        params = {re.sub(r"^(net|mp)\d+$", r"\1[n]", n): values.get(n, "text") for n in names}
        assert apidoc.check_call(method, f"/nodes/node1/lxc{rest}", params) == [], (method, rest)


OK = {"restore": "1", "ostemplate": "backup-a:backup/ct/312/x", "vmid": "990", "storage": "san-vm", "unprivileged": "1"}
NEVER = [
    ("POST", "", {k: v for k, v in OK.items() if k != "unprivileged"}), ("POST", "", {**OK, "unprivileged": "0"}), ("POST", "", {k: v for k, v in OK.items() if k != "restore"}),
    *[("POST", "", {**OK, k: "1"}) for k in ("hookscript", "dev0", "lxc", "lxc.environment", "entrypoint", "env", "features", "rootfs", "mp0", "allow-identity-mismatch",
                                             "ignore-unpack-errors", "start", "password", "bwlimit", "debug", "lock", "unique")],
    ("POST", "/312/migrate", {"target": "node2", "online": "1"}), ("POST", "/312/status/stop", {"skiplock": "1"}), ("POST", "/312/status/shutdown", {"forceStop": "1"}),
    ("POST", "/312/status/suspend", {}), ("POST", "/312/status/resume", {}), ("DELETE", "/312", {"force": "1"}), ("DELETE", "/312/snapshot/abc", {"force": "1"}),
    ("PUT", "/312/config", {"hookscript": "local:snippets/x"}), ("PUT", "/312/config", {}), ("POST", "/312/termproxy", {}), ("POST", "/312/spiceproxy", {}),
    ("POST", "/312/remote_migrate", {}), ("POST", "/312/template", {"experimental": "1"}), ("POST", "/312/move_volume", {}), ("PUT", "/312/resize", {}), ("POST", "/312/clone", {"newid": "990", "bwlimit": "1"}),
    # FW-01: the firewall's calls, and no other parameter of them
    ("PUT", "/312/firewall/options", {"ipfilter": "1"}), ("PUT", "/312/firewall/options", {"log_level_in": "info"}), ("PUT", "/312/firewall/options", {"log_ratelimit": "enable=0"}),
    ("POST", "/312/firewall/rules", {"type": "in", "action": "ACCEPT", "pos": "3"}), ("PUT", "/312/firewall/rules/0", {"icmp-type": "any"}),
    ("PUT", "/312/firewall/rules/0", {"moveto": "1", "action": "DROP"}), ("DELETE", "/312/firewall/ipset/web", {"force": "1"}), ("DELETE", "/312/firewall/rules", {}),
    ("GET", "/312/firewall/options", {}), ("PUT", "/312/firewall/ipset/web/a/b", {}), ("DELETE", "/312/firewall", {}), ("POST", "/312/firewall/log", {}),
    ("POST", "/312//config", {}), ("GET", "/312/config", {})]


@pytest.mark.parametrize("method,rest,params", NEVER)
def test_the_last_check_refuses_what_is_not_on_the_list(make, upstream, method, rest, params):
    c = make(role="admin")
    ctx = c.app.state.clusters[c.app.state.default_cluster].app.state.ops01.kit.ctx
    record = ctx.auditor.begin(user="t", oid="t", route="t", method=method, target={}, params={})
    with pytest.raises(ValueError):
        asyncio.run(ctx.ops.call(record, method, f"/nodes/node1/lxc{rest}", params))
    record.finish(500, error="test")
    assert upstream.ops_calls() == []


def test_the_last_check_lets_the_contracts_calls_and_all_others_through():
    lxcpolicy.check_call("POST", "/nodes/node1/lxc", OK)
    lxcpolicy.check_call("POST", "/nodes/node1/lxc", {**OK, "force": "1"})
    lxcpolicy.check_call("POST", "/nodes/node1/qemu/224/status/stop", {"skiplock": "1"})  # not its business


@pytest.mark.parametrize("path", ["/nodes/node1/./lxc/312/config", "/nodes/./node1/lxc/312/config"])
def test_the_last_check_sees_through_a_dot_segment(path):
    with pytest.raises(ValueError):
        lxcpolicy.check_call("PUT", path, {"hookscript": "local:snippets/x"})


@pytest.mark.parametrize("path", ["/nodes/node1/./qemu/224/config", "/nodes/node1//qemu/224/config", "/nodes/node1/qemu/224/config/", "/nodes/node1/qemu/../qemu/224/config",
                                  "//nodes/node1/qemu/224/config", "/", "/."])
def test_the_write_client_refuses_such_a_segment_in_every_path(make, upstream, path):
    c = make(role="admin")
    ctx = c.app.state.clusters[c.app.state.default_cluster].app.state.ops01.kit.ctx
    record = ctx.auditor.begin(user="t", oid="t", route="t", method="PUT", target={}, params={})
    with pytest.raises(ValueError):
        asyncio.run(ctx.ops.call(record, "PUT", path, {}))
    with pytest.raises(ValueError):
        lxcpolicy.check_call("PUT", path, {})
    record.finish(500, error="test")
    assert upstream.ops_calls() == []


def test_the_ops_client_has_no_live_move_for_a_container():
    from app.pve_ops import HA_SID_PATH
    assert HA_SID_PATH.fullmatch("/cluster/ha/resources/ct:311/relocate") and not HA_SID_PATH.fullmatch("/cluster/ha/resources/ct:311/migrate")


def test_only_lxc_and_the_console_name_a_containers_write_path():
    """A write below nodes/{node}/lxc is made in app/lxc.py; the console's vncproxy (one code for both kinds) in app/console.py."""
    hits = set()
    for p in APP.glob("*.py"):
        for n in ast.walk(ast.parse(p.read_text())):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "call" and "lxc" in ast.unparse(n):
                hits.add(p.name)
    assert hits <= {"lxc.py", "console.py"}
    for p in APP.glob("*.py"):  # the values that are never sent are not in a call's parameters anywhere
        if p.name in ("lxc.py", "lxcedit.py", "lxccreate.py", "ha.py"):
            assert not re.search(r'"(online|skiplock|allow-identity-mismatch|ignore-unpack-errors|suspend|resume)"', p.read_text()), p.name


def test_the_last_check_is_the_last_thing_before_the_request():
    src = (APP / "pve_ops.py").read_text()
    call = src[src.index("    async def call("):]
    body = call[:call.index("\n    async def ", 10)]
    assert body.index("check_call(method, path, form)") < body.index("return await self._send_authed(method, path, form, only, record)")


@pytest.mark.parametrize("path", ["", "nodes/node1/lxc", "/", "//nodes/node1/lxc", "/nodes/node1/lxc/", "/nodes/node1//lxc", "/nodes/node1/lxc/312/../313",
                                  "/cluster/./ha/rules", "/cluster/ha/rules/"])
def test_no_call_has_an_empty_or_a_dot_segment(path):
    with pytest.raises(ValueError):
        lxcpolicy.check_call("POST", path, {"unprivileged": "1", "restore": "1"})
