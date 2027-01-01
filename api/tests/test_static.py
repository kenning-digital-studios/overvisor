# SPDX-License-Identifier: AGPL-3.0-or-later
"""Source-level guarantees (LIVE-01, ACT-01): the read client is GET only, writes only in app/pve_ops.py and only
through the audited wrapper, TLS verification never off, fixed routes only."""
import re
from pathlib import Path

API = Path(__file__).resolve().parents[1]
SKIP_DIRS = {"tests", ".venv", "__pycache__", ".pytest_cache"}


def sources():
    for p in sorted(API.rglob("*")):
        if p.is_file() and not SKIP_DIRS & set(p.relative_to(API).parts):
            yield p


def test_sources_are_scanned():
    names = {p.relative_to(API).as_posix() for p in sources()}
    assert {"app/main.py", "app/pve.py", "app/config.py", "Dockerfile", "README.md"} <= names


WRITE_ATTRS = {"post", "put", "delete", "patch", "request", "stream", "send"}
ROUTE_OWNERS = {"app", "router"}  # FastAPI route decorators (@app.post(...)) are not HTTP calls


def _py_sources():
    return [p for p in sources() if p.suffix == ".py"]


def _write_calls(path):
    """(function name, call text) for every call of a write-ish method in a module, decorators on app/router excluded."""
    import ast
    tree = ast.parse(path.read_text())
    decorators = {id(d) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for d in n.decorator_list}
    out = []

    def visit(node, fn):
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr in WRITE_ATTRS:
                owner = child.func.value
                is_route = id(child) in decorators and isinstance(owner, ast.Name) and owner.id in ROUTE_OWNERS
                if not is_route:
                    out.append((fn, ast.unparse(child.func)))
            visit(child, name)
    visit(tree, "<module>")
    return out


# OPS-01: reading the browser's upload body (Starlette's Request.stream) is not a call out.
# OIDC-01: reading a sign-in provider's documents in pieces, so that their size has a limit: a GET, checked below.
# A person's own sign-in to Proxmox and its renewal are POSTs; test_personpve_calls_four_fixed_paths says which.
INCOMING = {"app/content.py: source: request.stream", "app/auth.py: _json: c.stream", "app/personpve.py: _one: c.stream",
            "app/freshsignin.py: _redeem: c.stream"}  # a code for an ID token, at the sign-in provider


def test_write_methods_exist_only_in_pve_ops():
    """ACT-01: the read client stays GET-only; POST/PUT/DELETE (and request/stream/send) appear only in app/pve_ops.py."""
    hits = [f"{p.relative_to(API)}: {fn}: {call}" for p in _py_sources() if p.name != "pve_ops.py"
            for fn, call in _write_calls(p)]
    assert set(hits) == INCOMING and len(hits) == len(INCOMING)


def test_every_call_in_pve_ops_goes_through_the_audited_wrapper():
    """The one HTTP call is in `_send`; `_send` only from `_send_authed`; that only from `call`, which refuses
    anything but an open AuditRecord (tests/test_writes.py checks that at runtime), and from `migrate_precondition`,
    `backup_content` (UI-02b) and `own_rights`, each GET on one path."""
    import ast
    src = (API / "app" / "pve_ops.py").read_text()
    # _send: the upload branch (OPS-01), form writes, query-string calls; ConsoleSocket.write: console bytes (OPS-01)
    assert _write_calls(API / "app" / "pve_ops.py") == [("_send", "self._http.request")] * 3 + [("write", "self._conn.send")]
    tree = ast.parse(src)
    callers = [fn.name for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
               for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "_send"]
    # the send, the one resend after a 401 with a new secret, and the upload (OPS-01), which is never resent
    assert sorted(callers) == ["_send_authed", "_send_authed", "upload"]
    authed = [fn.name for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
              for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "_send_authed"]
    # UI-02b: + backup_content, the content=backup listing (the read token cannot see backups): GET, one path
    # + reach: does a node reach an address of another cluster in clusters.json: GET, one path
    assert sorted(authed) == ["backup_content", "call", "migrate_precondition", "own_rights", "reach"]
    call = next(fn for fn in ast.walk(tree) if isinstance(fn, ast.AsyncFunctionDef) and fn.name == "call")
    assert "isinstance(record, AuditRecord)" in ast.unparse(call) and "record.finished" in ast.unparse(call)
    # The unaudited exception is read only: GET, on the migrate path only (review L1).
    pre = ast.unparse(next(fn for fn in ast.walk(tree) if isinstance(fn, ast.AsyncFunctionDef) and fn.name == "migrate_precondition"))
    assert "self._send_authed('GET', path, form, record=who)" in pre and "MIGRATE_CHECK_PATH.fullmatch(path)" in pre
    # UI-02b: the backup listing likewise: GET, the storage content path only, content fixed to backup
    bk = ast.unparse(next(fn for fn in ast.walk(tree) if isinstance(fn, ast.AsyncFunctionDef) and fn.name == "backup_content"))
    assert "self._send_authed('GET', path, form, record=who)" in bk and "BACKUP_CONTENT_PATH.fullmatch(path)" in bk
    assert "form = {'content': 'backup'}" in bk and bk.count("_send_authed") == 1
    # Nothing else in the API sends with the ops client except through ops.call(...) or the read-only migrate check
    for p in _py_sources():
        text = p.read_text()
        if p.name not in ("pve_ops.py",):
            assert "._send(" not in text and "_http.request" not in text, p
    from app.pve_ops import PveOpsClient
    assert {n for n in vars(PveOpsClient) if not n.startswith("_")} == {"call", "migrate_precondition", "aclose",
                                                                         "upload", "console", "backup_content", "reach", "remote_migrate", "has_token", "own_rights"}
    # what the token may do itself: GET, one fixed path, asked in one place, and that only right before the two kinds of changes that need the token afterwards
    own = ast.unparse(next(fn for fn in ast.walk(tree) if isinstance(fn, ast.AsyncFunctionDef) and fn.name == "own_rights"))
    assert "self._send_authed('GET', OWN_RIGHTS, {'path': path}, record=ABOUT_ITSELF)" in own and "path not in ('/', '/sdn')" in own
    assert src.count("record=ABOUT_ITSELF") == 1
    uses = {name: sorted((p.name, p.read_text().count(name)) for p in _py_sources() if name in p.read_text()) for name in (".own_rights(", ".undo_problem(", "ABOUT_ITSELF")}
    assert uses == {".own_rights(": [("writes.py", 1)], ".undo_problem(": [("fwcluster.py", 1), ("sdnwrite.py", 1)], "ABOUT_ITSELF": [("pve_ops.py", src.count("ABOUT_ITSELF"))]}
    reach = ast.unparse(next(fn for fn in ast.walk(tree) if isinstance(fn, ast.AsyncFunctionDef) and fn.name == "reach"))
    assert "self._send_authed('GET', path, " in reach and "REACH_PATH.fullmatch(path)" in reach and "endpoint not in self.move_targets" in reach
    assert "_send_authed(" not in "".join(p.read_text() for p in _py_sources() if p.name != "pve_ops.py")
    # OPS-01: the upload and the console socket need an open audit record too, checked before anything else
    for name in ("upload", "console"):
        fn = next(f for f in ast.walk(tree) if isinstance(f, ast.AsyncFunctionDef) and f.name == name)
        assert ast.unparse(fn.body[1]) == "self._check_record(record)", name
    check = ast.unparse(next(f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name == "_check_record"))
    assert "isinstance(record, AuditRecord)" in check and "record.finished" in check
    # the console's websocket is opened in one place, and its connection is only reachable through ConsoleSocket
    assert src.count("ws_connect(") == 1 and "._conn" not in "".join(p.read_text() for p in _py_sources() if p.name != "pve_ops.py")


def test_personpve_calls_four_fixed_paths():
    """Each person's own sign-in: the only calls with a person's ticket. None of them changes a guest, a node or a setting."""
    src = (API / "app" / "personpve.py").read_text()
    assert sorted(re.findall(r"client\.call\((\"\w+\", \w+)", src)) == ['"GET", PERMISSIONS', '"GET", PERMISSIONS', '"GET", PERMISSIONS', '"POST", AUTH_URL', '"POST", LOGIN', '"POST", TICKET'] and src.count("client.call(") == 6
    from app import personpve
    assert (personpve.AUTH_URL, personpve.LOGIN, personpve.TICKET, personpve.PERMISSIONS) == ("/access/openid/auth-url", "/access/openid/login", "/access/ticket", "/access/permissions")
    assert "PveClient" not in src and "PveOpsClient" not in src and "read_token" not in src
    # who asks for a person's ticket: the gate of every change, the console's websocket, a job's step, and the one place that sends
    asks = {(p.name, m) for p in _py_sources() for m in re.findall(r"signins\.(need|usable|of|ticket)\(", p.read_text())}
    assert asks == {("writes.py", "need"), ("console.py", "need"), ("prov.py", "usable"), ("pve_ops.py", "of")}
    ops = (API / "app" / "pve_ops.py").read_text()
    assert ops.count("self.__auth()") == 2 and ops.count("PVEAuthCookie") == 1 and ops.count("await self._auth(") == 2  # one place puts the token or the ticket on


def test_only_the_seven_http_modules_use_httpx():
    users = {p.relative_to(API).as_posix() for p in _py_sources() if "import httpx" in p.read_text()}
    # app/alerts.py reads the monitoring's Alertmanager (OPS-01). PROV-01's modules (prov, jobs, state) make no HTTP call of
    # their own: reads go through PveClient.get, writes through PveOpsClient.call.
    assert users == {"app/pve.py", "app/pve_ops.py", "app/auth.py", "app/alerts.py", "app/pbs.py", "app/personpve.py", "app/freshsignin.py"}
    # auth.py: one GET to Entra's keys, and one place (GET too) for another provider's discovery document and keys
    auth = (API / "app" / "auth.py").read_text()
    assert sorted(re.findall(r"\bc\.(\w+)\(", auth)) == ["get", "stream"]
    assert auth.count('c.stream("GET", url)') == 1
    # freshsignin.py: one POST, of the code to the provider's token address
    assert re.findall(r"\bc\.(\w+)\([^)]*", (API / "app" / "freshsignin.py").read_text()) == ["stream"]
    # alerts.py (OPS-01): one GET to the fixed db1 URL, no other method
    alerts = (API / "app" / "alerts.py").read_text()
    assert re.findall(r"\bhttp\.(\w+)\(", alerts) == ["get"] and "resp = await http.get(url)" in alerts
    # websockets (OPS-01): only pve_ops.py opens one
    assert {p.relative_to(API).as_posix() for p in _py_sources() if "websockets" in p.read_text()
            and "import" in p.read_text()} >= {"app/pve_ops.py"}
    assert [p.relative_to(API).as_posix() for p in _py_sources() if "ws_connect" in p.read_text()] == ["app/pve_ops.py"]


# FW-01, the one exception to the next test: "insecure" is Proxmox's own value (datacenter.cfg, `migration: type=insecure`) for a migration without encryption between nodes.
# Overvisor only compares with it, to ask whether the firewall lets such a migration through; it has nothing to do with TLS. These two lines of `migration`, each once, and nothing else.
MIGRATION_LINES = (
    """    first = options.get("migration") or ("insecure" if fwstate.flag(options.get("migration_unsecure") or 0) is not False else None)\n""",
    """        if kind != "insecure":\n""",
)


def _for_tls(p):
    text = p.read_text(errors="replace")
    if p.relative_to(API).as_posix() == "app/fwaround.py":
        for line in MIGRATION_LINES:
            assert line in text, "the exception is not needed any more: take it out"
            text = text.replace(line, "", 1)
    return text


def test_no_way_to_turn_tls_verification_off():
    pattern = re.compile(r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context|PYTHONHTTPSVERIFY|insecure", re.I)
    hits = [f"{p.relative_to(API)}" for p in sources() if pattern.search(_for_tls(p))]
    assert hits == []


def test_the_client_has_one_request_method():
    from app.pve import PveClient
    public = {n for n in vars(PveClient) if not n.startswith("_")}
    # UI-02: agent_get is a second GET (guest-agent reads only, AGENT_PATH): still GET, still only through _http.get
    # NET-01: network_get is `get` for one path (NETWORK_PATH) that keeps what Proxmox puts beside `data`; the same single _http.get
    # SDN-01: sdn_get is `get` for the paths of SDN_PATH, whose failure is not the endpoint's
    # node_get is `get` for the paths of NODE_READ_PATH, whose failure is the node's
    assert public == {"get", "agent_get", "network_get", "sdn_get", "node_get", "aclose", "bad_endpoints"}
    src = (API / "app" / "pve.py").read_text()
    assert sorted(re.findall(r"self\._http\.(\w+)\(", src)) == ["aclose", "get", "get"]
    assert ".request(" not in src and ".stream(" not in src and ".send(" not in src


def all_routes(app):
    """CLU-01: the root app's own routes plus the default cluster's app (every pre-CLU-01 route lives there now; the
    ClusterRoute that dispatches to it has no methods of its own)."""
    return list(app.routes) + list(app.state.clusters[app.state.default_cluster].app.routes)


def test_the_routes_are_exactly_the_fixed_list(settings):
    from app.main import create_app
    from app.pve import PveClient
    import certifi
    from app.config import tls_context
    app = create_app(settings, client=PveClient(settings.endpoints, "a@b!c", "x", tls_context(certifi.where())), ops=None)
    routes = {(r.path, tuple(sorted(r.methods))) for r in all_routes(app) if hasattr(r, "methods")}
    reads = {(p, ("GET",)) for p in [
        "/healthz", "/api/v1/cluster/resources", "/api/v1/cluster/status", "/api/v1/cluster/ha/status",
        "/api/v1/cluster/ha/rules", "/api/v1/nodes", "/api/v1/storage/config", "/api/v1/nodes/{node}/storage",
        "/api/v1/vms/{node}/{vmid}", "/api/v1/vms/{node}/{vmid}/rrd", "/api/v1/live", "/api/v1/remotes", "/api/v1/meta",
        # ACT-01
        "/api/v1/me", "/api/v1/tasks", "/api/v1/tasks/{node}/{upid}", "/api/v1/tasks/{node}/{upid}/log",
        "/api/v1/audit", "/api/v1/vms/{node}/{vmid}/migrate",
        # VM-01
        "/api/v1/nodes/{node}/storage/{storage}/isos", "/api/v1/nodes/{node}/capabilities/{what}",
        "/api/v1/nodes/{node}/bridges", "/api/v1/mappings/{kind}", "/api/v1/vms/{node}/{vmid}/pending",
        # PROV-01
        "/api/v1/nextid", "/api/v1/templates", "/api/v1/pools", "/api/v1/jobs", "/api/v1/jobs/{job_id}", "/api/v1/me/sshkeys",
        # UI-02: the guest agent's IP addresses
        "/api/v1/vms/{node}/{vmid}/ips", "/api/v1/ips",
        # CLU-01: the registry with a live summary (root), the cluster view and its charts (per cluster)
        "/api/v1/clusters", "/api/v1/cluster/overview", "/api/v1/attention",
        # BKP-01, BKP-02: the Backups page
        "/api/v1/cluster/backups", "/api/v1/cluster/backup-copies", "/api/v1/site", "/api/v1/cluster/rrd",
        # OIDC-01: ends our session and the provider's
        "/api/v1/sign-out",
        # each person's own sign-in to Proxmox (app/personpve.py); the callback is a root route
        "/api/v1/pve-signin", "/api/v1/pve-signin/may", "/api/v1/pve-signin/callback",
        # a fresh sign-in before risky changes (app/freshsignin.py), root routes
        "/api/v1/fresh-signin", "/api/v1/fresh-signin/callback",
        # TIER-01: "Held after failure" (tierguard's holds, from the HA comments)
        "/api/v1/cluster/tiers/held",
        # FW-01: the firewall, read only
        "/api/v1/firewall", "/api/v1/firewall/guests", "/api/v1/vms/{node}/{vmid}/firewall",
        "/api/v1/vms/{node}/{vmid}/firewall/choices",
        # NET-01: every node's interfaces, read only
        "/api/v1/network",
        # SDN-01: zones, VNets, subnets and the dry run, read only
        "/api/v1/network/sdn", "/api/v1/network/sdn/dry-run/{node}",
        # FW-01 phase 3: who uses the objects of the cluster, and what a group's rule may name
        "/api/v1/firewall/objects", "/api/v1/firewall/choices", "/api/v1/firewall/doors", "/api/v1/firewall/watch",
        # what a file or a VM of an ESXi host holds (app/imports.py)
        "/api/v1/nodes/{node}/storage/{storage}/import"]}
    # moving a VM to another cluster (app/moves.py); the plan changes nothing
    move = {("/api/v1/vms/{node}/{vmid}/move/targets", ("GET",)), ("/api/v1/vms/{node}/{vmid}/move/plan", ("POST",)),
            ("/api/v1/vms/{node}/{vmid}/move", ("POST",)), ("/api/v1/vms/{node}/{vmid}/moved", ("GET",))}
    writes = {
        ("/api/v1/vms/{node}/{vmid}/power", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/snapshots", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/snapshots/{name}/rollback", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/snapshots/{name}", ("DELETE",)),
        ("/api/v1/vms/{node}/{vmid}/backup", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/migrate", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/options", ("PUT",)),
        ("/api/v1/vms/{node}/{vmid}", ("DELETE",)),
        ("/api/v1/tasks/{node}/{upid}", ("DELETE",)),
        # VM-01
        ("/api/v1/vms/{node}/{vmid}/hardware", ("PUT",)),
        ("/api/v1/vms/{node}/{vmid}/disks/{disk}/resize", ("PUT",)),
        ("/api/v1/vms/{node}/{vmid}/disks/{disk}/move", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/disks/{disk}/detach", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/disks/{disk}", ("DELETE",)),
        ("/api/v1/vms/{node}/{vmid}/cloudinit/regenerate", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/pending/revert", ("POST",)),
        # PROV-01 (the two plan routes change nothing; they take a body, so they are POST behind the plan gate)
        ("/api/v1/vms", ("POST",)),
        ("/api/v1/vms/plan", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/template", ("POST",)),
        ("/api/v1/templates/{node}/{vmid}/deploy", ("POST",)),
        ("/api/v1/templates/{node}/{vmid}/deploy/plan", ("POST",)),
        # PROV-02: a template back to a VM, and its plan
        ("/api/v1/vms/{node}/{vmid}/convert-to-vm", ("POST",)),
        ("/api/v1/vms/{node}/{vmid}/convert-to-vm/plan", ("POST",)),
        # LXC-01 phase 2: containers (app/lxc.py, and the console in app/console.py)
        ("/api/v1/cts/{node}/{vmid}/power", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/snapshots", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/snapshots/{name}/rollback", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/snapshots/{name}", ("DELETE",)),
        ("/api/v1/cts/{node}/{vmid}/backup", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/migrate", ("GET",)),
        ("/api/v1/nodes/{node}/appliances", ("GET",)),  # LXC-01 phase 4
        ("/api/v1/cts/{node}/{vmid}/migrate", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/clone", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}", ("DELETE",)),
        ("/api/v1/cts/{node}/restore", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/console", ("POST",)),
        # LXC-01 phase 3: changes to a container (app/lxcedit.py)
        ("/api/v1/cts/{node}/{vmid}/options", ("PUT",)),
        ("/api/v1/cts/{node}/{vmid}/resources", ("PUT",)),
        ("/api/v1/cts/{node}/{vmid}/volumes/{key}/resize", ("PUT",)),
        ("/api/v1/cts/{node}/{vmid}/volumes/{key}/move", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/volumes/{key}/detach", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/volumes/{key}/attach", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/volumes/{key}", ("DELETE",)),
        ("/api/v1/cts/{node}/{vmid}/pending/revert", ("POST",)),
        # LXC-01 phase 4 (app/lxccreate.py)
        ("/api/v1/cts/plan", ("POST",)),
        ("/api/v1/cts", ("POST",)),
        ("/api/v1/cts/{node}/{vmid}/template", ("POST",)),
        ("/api/v1/nodes/{node}/storage/{storage}/appliances", ("POST",)),
        # a VM from an OVA, a disk image or an ESXi host (app/imports.py); the plan changes nothing
        ("/api/v1/imports/plan", ("POST",)),
        ("/api/v1/imports", ("POST",)),
        ("/api/v1/imports/batch", ("POST",)),
        ("/api/v1/imports/{job_id}/stop", ("POST",)),
        ("/api/v1/me/sshkeys", ("POST",)),
        ("/api/v1/pve-signin", ("POST",)),
        ("/api/v1/pve-signin", ("DELETE",)),
        ("/api/v1/fresh-signin", ("POST",)),
        ("/api/v1/me/sshkeys/{key_id}", ("DELETE",)),
    }
    assert routes == reads | writes | move | OPS01_READS | OPS01_WRITES | BAL01 | FW01_WRITES | FW03_WRITES | FW04_WRITES | NET02 | SDN02


# FW-01 phase 2 (app/fwwrite.py): a guest's firewall; `check` changes nothing (a POST with a body, behind its own gate)
_FW = "/api/v1/vms/{node}/{vmid}/firewall"
FW01_WRITES = {(f"{_FW}/options", ("PUT",)), (f"{_FW}/rules", ("POST",)), (f"{_FW}/rules/{{pos}}", ("PUT",)), (f"{_FW}/rules/{{pos}}", ("DELETE",)),
               (f"{_FW}/rules/{{pos}}/move", ("POST",)), (f"{_FW}/check", ("POST",))} | {
    (f"{_FW}/{what}{tail}", (m,)) for what in ("aliases", "ipsets") for tail, m in (("", "POST"), ("/{name}", "PUT"), ("/{name}", "DELETE"))} | {
    (f"{_FW}/ipsets/{{name}}/entries", (m,)) for m in ("POST", "PUT", "DELETE")}
# FW-01 phase 3 (app/fwcluster.py): the cluster's security groups, aliases and IP sets
_FC = "/api/v1/firewall"
FW03_WRITES = {(f"{_FC}/groups/{{group}}/rules", ("POST",)), (f"{_FC}/groups/{{group}}/rules/{{pos}}", ("PUT",)), (f"{_FC}/groups/{{group}}/rules/{{pos}}", ("DELETE",)),
               (f"{_FC}/groups/{{group}}/rules/{{pos}}/move", ("POST",)), (f"{_FC}/check", ("POST",))} | {
    (f"{_FC}/{what}{tail}", (m,)) for what, name in (("groups", "group"), ("aliases", "name"), ("ipsets", "name"))
    for tail, m in (("", "POST"), (f"/{{{name}}}", "PUT"), (f"/{{{name}}}", "DELETE"))} | {
    (f"{_FC}/ipsets/{{name}}/entries", (m,)) for m in ("POST", "PUT", "DELETE")}
# FW-01 phase 4 (app/fwdoors.py): the cluster's own rules, `policy_in`, and on and off. No rule or option of a node
FW04_WRITES = {(f"{_FC}/rules", ("POST",)), (f"{_FC}/rules/{{pos}}", ("PUT",)), (f"{_FC}/rules/{{pos}}", ("DELETE",)), (f"{_FC}/rules/{{pos}}/move", ("POST",)),
               (f"{_FC}/options", ("PUT",)), (f"{_FC}/enable", ("POST",))}

# NET-01 phase 2 (app/netwrite.py): the network of a node; `check` and the read of what is staged behind a gate of their own
_NET = "/api/v1/network"
NET02 = {(f"{_NET}/watch", ("GET",)), (f"{_NET}/watch/end", ("POST",)), (f"{_NET}/{{node}}/check", ("POST",)), (f"{_NET}/{{node}}/interfaces", ("POST",)), (f"{_NET}/{{node}}/interfaces/{{iface}}", ("PUT",)),
         (f"{_NET}/{{node}}/interfaces/{{iface}}", ("DELETE",)), (f"{_NET}/{{node}}/staged", ("GET",)), (f"{_NET}/{{node}}/staged", ("DELETE",)), (f"{_NET}/{{node}}/apply", ("POST",))}


# SDN-01 phase 2 (app/sdnwrite.py): zones, VNets and subnets
_SDN = f"{_NET}/sdn"
SDN02 = {(f"{_SDN}/check", ("POST",)), (f"{_SDN}/staged", ("GET",)), (f"{_SDN}/staged", ("DELETE",)), (f"{_SDN}/apply", ("POST",))} | {
    (path + tail, (m,)) for path in (f"{_SDN}/zones", f"{_SDN}/vnets", f"{_SDN}/vnets/{{vnet}}/subnets") for tail, m in (("", "POST"), ("/{id}", "PUT"), ("/{id}", "DELETE"))}


# BAL-01 (app/balsettings.py): the settings read; CRS and the rating's parameters; the preview (a POST, writes nothing)
# N1-01 §D: the rating's parameters and preview routes were removed with the rating
BAL01 = {("/api/v1/cluster/balance/settings", ("GET",)), ("/api/v1/cluster/balance/crs", ("PUT",))}


# OPS-01 (app/ops01.py and its modules). The console websocket is a WebSocketRoute, checked on its own.
OPS01_READS = {(p, ("GET",)) for p in [
    "/api/v1/nodes/updates", "/api/v1/nodes/{node}/detail", "/api/v1/nodes/{node}/rrd", "/api/v1/nodes/{node}/maintenance",
    "/api/v1/cluster/ha/resources", "/api/v1/cluster/ha/manager",
    "/api/v1/nodes/{node}/storage/{storage}/content", "/api/v1/vms/{node}/{vmid}/backups",
    "/api/v1/activity", "/api/v1/activity.csv", "/api/v1/alerts"]}
OPS01_WRITES = {
    ("/api/v1/vms/{node}/{vmid}/console", ("POST",)),
    ("/api/v1/nodes/{node}/maintenance", ("PUT",)),
    ("/api/v1/nodes/{node}/power", ("POST",)),
    ("/api/v1/cluster/ha/resources", ("POST",)),
    ("/api/v1/cluster/ha/resources/{sid}", ("PUT",)),
    ("/api/v1/cluster/ha/resources/{sid}", ("DELETE",)),
    ("/api/v1/cluster/ha/resources/{sid}/migrate", ("POST",)),
    ("/api/v1/cluster/ha/resources/{sid}/relocate", ("POST",)),
    ("/api/v1/cluster/ha/rules", ("POST",)),
    ("/api/v1/cluster/ha/rules/{rule}", ("PUT",)),
    ("/api/v1/cluster/ha/rules/{rule}", ("DELETE",)),
    ("/api/v1/cluster/ha/arm", ("POST",)),
    ("/api/v1/cluster/ha/disarm", ("POST",)),
    ("/api/v1/nodes/{node}/storage/{storage}/upload", ("POST",)),
    ("/api/v1/nodes/{node}/storage/{storage}/download-url", ("POST",)),
    ("/api/v1/nodes/{node}/storage/{storage}/content", ("DELETE",)),
    ("/api/v1/vms/{node}/restore", ("POST",)),
}


def test_ops01_websocket_route_is_the_console_only(settings):
    from app.main import create_app
    from app.pve import PveClient
    import certifi
    from app.config import tls_context
    from starlette.routing import WebSocketRoute
    app = create_app(settings, client=PveClient(settings.endpoints, "a@b!c", "x", tls_context(certifi.where())), ops=None)
    assert [r.path for r in all_routes(app) if isinstance(r, WebSocketRoute)] == [
        "/api/v1/vms/{node}/{vmid}/console/ws", "/api/v1/cts/{node}/{vmid}/console/ws"]


def test_every_ops01_write_route_declares_the_write_gate(settings):
    """ACT-01 review L3: the gate is a dependency, resolved before the body is parsed. Every OPS-01 write has it."""
    from app.main import create_app
    from app.pve import PveClient
    import certifi
    from app.config import tls_context
    app = create_app(settings, client=PveClient(settings.endpoints, "a@b!c", "x", tls_context(certifi.where())), ops=None)
    for r in all_routes(app):
        if hasattr(r, "methods") and (r.path, tuple(sorted(r.methods))) in OPS01_WRITES:
            deps = [d.call.__name__ for d in r.dependant.dependencies]
            assert "write_gate" in deps, r.path


def test_every_write_route_of_the_cluster_firewall_declares_a_gate(settings):
    """FW-01 phase 3: before the body is parsed; `check` has the gate with a budget of its own."""
    import certifi

    from app.config import tls_context
    from app.main import create_app
    from app.pve import PveClient
    app = create_app(settings, client=PveClient(settings.endpoints, "a@b!c", "x", tls_context(certifi.where())), ops=None)
    seen = 0
    for r in all_routes(app):
        if hasattr(r, "methods") and (r.path, tuple(sorted(r.methods))) in FW03_WRITES | FW04_WRITES:
            seen += 1
            assert ("check_gate" if r.path.endswith("/check") else "write_gate") in [d.call.__name__ for d in r.dependant.dependencies], r.path
    assert seen == 17 + 6


def test_every_route_that_changes_a_network_has_its_gate(settings):
    import certifi

    from app.config import tls_context
    from app.main import create_app
    from app.pve import PveClient
    app = create_app(settings, client=PveClient(settings.endpoints, "a@b!c", "x", tls_context(certifi.where())), ops=None)
    gates = {(r.path, tuple(sorted(r.methods))): [d.call.__name__ for d in r.dependant.dependencies] for r in all_routes(app) if hasattr(r, "methods") and (r.path, tuple(sorted(r.methods))) in NET02 | SDN02}
    assert (len(NET02), len(SDN02), len(gates)) == (9, 13, 22)
    for (path, methods), names in gates.items():
        assert names == ([] if path.endswith("/watch") else ["look_gate"] if path.endswith("/check") or methods == ("GET",) else ["own_gate"] if path.endswith("/watch/end") else ["write_gate"]), path  # own_gate: it ends only Overvisor's own waiting


def test_install_md_removes_each_token_before_its_user():
    """Deleting only the user leaves the token's secret line in /etc/pve/priv/token.cfg on the node."""
    lines = (API.parent / "docs/INSTALL.md").read_text().splitlines()
    for user in ("overvisor@pve", "overvisor-ops@pve"):
        assert lines.index(f"pveum user token remove {user} console") < lines.index(f"pveum user delete {user}")
