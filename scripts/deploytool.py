#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""deploytool.py: the parsing half of scripts/deploy.sh and scripts/smoke.sh (DEPLOY-01). Standard library only
(the Docker host's python3). It never runs a command and never opens a host file itself: the shell scripts make every call
(so the tests' stubs see them) and hand the output in on stdin or as arguments.

    deploytool.py steps <manual-steps.json>            id, work order, introduced_in, docs, host_file, description, check (TSV)
    deploytool.py host-files <manual-steps.json> --env <.env>   repo path, host path, owner, mode, reload, source (TSV;
                                                       source: "template", a file on this host, or "none": not used)
    deploytool.py render <manual-steps.json> <repo path> --env <.env>   stdin: the repo's example; out: with this
                                                       deployment's host name in it
    deploytool.py cluster-id --env <.env>              a configured cluster's id (.env, else the first in clusters.json)
    deploytool.py host-paths <manual-steps.json> [--env <.env>]   path, the path on this host, note (TSV; "-": not used)
    deploytool.py resolve-path <manual-steps.json> <path> [--env <.env>]   the path on this host, or "-" and why
    deploytool.py path-check <manual-steps.json> <path> <"%F|%u:%g|%a" from stat>   ok, or the reason (exit 1)
    deploytool.py fix-command <manual-steps.json> <path> [--actual P]               the sudo commands that set it right
    deploytool.py nginx-routes --server host|container --cluster C [--forms legacy,cluster,ct] [--kinds console,upload]
                                                       reads `nginx -T`; is each sample path routed as it must be?
    deploytool.py healthz --version V --ref R          reads /healthz's JSON; exit 1 on a mismatch
    deploytool.py image-info                           reads `docker image inspect` JSON: id, revision, version, run, created
    deploytool.py container-info                       reads `docker inspect` JSON: image id, status, health
    deploytool.py api-log --path P [--route R] --status S   reads `docker logs overvisor-api`; finds P's access line
    deploytool.py proxy-log --path P --status S        reads `docker logs overvisor-oauth2`; finds P's request line
    deploytool.py env-get <.env> <NAME>                one line of a .env file (never a secret file)
    deploytool.py record key=value …                   one JSON line for /var/lib/overvisor/deploys.jsonl
"""

from __future__ import annotations

import argparse
import json
import re
import sys

# ---------------------------------------------------------------- manual-steps.json

STEP_FIELDS = ("id", "work_order", "introduced_in", "description", "docs", "check")


def load_manifest(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    for key in ("host_files", "host_paths", "steps"):
        if not isinstance(doc.get(key), list):
            raise SystemExit(f"{path}: '{key}' must be a list")
    for s in doc["steps"]:
        missing = [k for k in STEP_FIELDS if not isinstance(s.get(k), str) or not s[k].strip()]
        if missing:
            raise SystemExit(f"{path}: step {s.get('id', '?')}: missing {', '.join(missing)}")
        for k in STEP_FIELDS:
            if "\t" in s[k] or "\n" in s[k]:
                raise SystemExit(f"{path}: step {s['id']}: {k} holds a tab or newline")
    return doc


def cmd_steps(a) -> int:
    for s in load_manifest(a.manifest)["steps"]:
        print("\t".join([s["id"], s["work_order"], s["introduced_in"], s["docs"], s.get("host_file") or "-",
                         s["description"], s["check"]]))
    return 0


def cmd_host_files(a) -> int:
    """A host file is the repo's example with this deployment's host name filled in ("template": the name in the example,
    the .env line that replaces it), or this deployment's own file ("env": the .env line with its path, or "none")."""
    if a.env is None:
        # a deploy.sh from before these fields existed: it would compare, and install, the example as it is
        print("host files are not compared: this deploy.sh is older than the release", file=sys.stderr)
        return 0
    env = read_env(a.env)
    for h in load_manifest(a.manifest)["host_files"]:
        print("\t".join([h["repo"], h["host"], h.get("owner", "0:0"), h.get("mode", "644"), h.get("reload", "-"),
                         env.get(h.get("env", "")) or "template"]))
    return 0


LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOST_NAME_RE = re.compile(rf"(?=.{{1,253}}$){LABEL}(?:\.{LABEL})*")
DOMAIN_RE = re.compile(rf"(?=.{{1,253}}$){LABEL}(?:\.{LABEL})+")


def cmd_check_value(a) -> int:
    """Is this setting's value what it must be? "*" as a sign-in domain means everybody to oauth2-proxy."""
    if a.kind == "host" and not HOST_NAME_RE.fullmatch(a.value):
        print(f"not a host name: {a.value!r} (no https://, no port, no leading dot)")
        return 1
    if a.kind == "domains" and not all(DOMAIN_RE.fullmatch(d) for d in a.value.split(",")):
        print(f"not a list of domains separated by commas: {a.value!r} (no spaces, no leading dot; * would let in every address)")
        return 1
    return 0


def cmd_render(a) -> int:
    entry = next((h for h in load_manifest(a.manifest)["host_files"] if h["repo"] == a.repo), None)
    if entry is None:
        raise SystemExit(f"{a.repo}: not in host_files of {a.manifest}")
    text = sys.stdin.read()
    for placeholder, name in entry.get("template", {}).items():
        value = read_env(a.env).get(name, "")
        if not HOST_NAME_RE.fullmatch(value):
            print(f".env {name} is not a host name: {value!r}", file=sys.stderr)
            return 1
        text = text.replace(placeholder, value)
    sys.stdout.write(text)
    return 0


def cmd_cluster_id(a) -> int:
    env = read_env(a.env)
    cid = env.get("OVERVISOR_CLUSTER_ID", "")
    if not cid and env.get("OVERVISOR_CLUSTERS_FILE"):
        try:
            with open(env["OVERVISOR_CLUSTERS_FILE"], encoding="utf-8") as f:
                cid = json.load(f)[0]["id"]
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            pass
    if not (isinstance(cid, str) and re.fullmatch(r"[a-z][a-z0-9-]*", cid)):
        return 1
    print(cid)
    return 0


def read_env(path: str | None) -> dict[str, str]:
    """NAME=value lines of a .env file (ids and paths; the secrets are files). Missing or unreadable: {}."""
    out: dict[str, str] = {}
    if not path:
        return out
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if line and not line.startswith("#") and "=" in line:
                    k, _, v = line.partition("=")
                    out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def resolve(e: dict, env: dict[str, str]) -> tuple[str, str]:
    """Where a host_paths entry is on this host. compose takes these paths from .env when set (review M3):
    "env": NAME and "env_default": the compose default it replaces (a prefix of "path", or the whole path).
    "unused_if": a value of NAME that means the file is not used at all (OVERVISOR_PVE_OPS_TOKEN=/dev/null).
    "env_file": a NAME that holds this one file's path; it wins over "env".
    Returns (path, note); path "-" when not used."""
    own = e.get("env_file")
    if own and env.get(own):
        return ("-" if env[own] == e.get("unused_if") else env[own]), f".env {own}={env[own]}"
    name = e.get("env")
    if not name or not env.get(name):
        return e["path"], ""
    v = env[name]
    if e.get("unused_if") and v == e["unused_if"]:
        return "-", f".env {name}={v}"
    default = e.get("env_default", e["path"])
    if e["path"] == default:
        return v, f".env {name}"
    if e["path"].startswith(default + "/"):
        return v.rstrip("/") + e["path"][len(default):], f".env {name}"
    return e["path"], ""


def cmd_host_paths(a) -> int:
    env = read_env(a.env)
    for p in load_manifest(a.manifest)["host_paths"]:
        actual, note = resolve(p, env)
        print("\t".join([p["path"], actual, note or "-"]))
    return 0


def cmd_resolve_path(a) -> int:
    actual, note = resolve(_expect(a.manifest, a.path), read_env(a.env))
    print(actual if actual != "-" else f"-\t{note}")
    return 0


def _expect(manifest: str, path: str) -> dict:
    for p in load_manifest(manifest)["host_paths"]:
        if p["path"] == path:
            return p
    raise SystemExit(f"{path}: not in host_paths of {manifest}")


def path_problem(e: dict, actual: str) -> str | None:
    """`actual` is stat's "%F|%u:%g|%a" (file type, uid:gid, octal mode)."""
    parts = actual.strip().split("|")
    if len(parts) != 3:
        return f"missing ({actual.strip() or 'stat failed'})"
    kind, owner, mode = parts
    want_kind = e.get("type", "regular file")
    if not (kind == want_kind or (want_kind == "regular file" and kind.startswith("regular"))):
        return f"is a {kind}, should be a {want_kind}"
    if e.get("owner") and owner != e["owner"]:
        return f"owner {owner}, should be {e['owner']}"
    if e.get("mode") and mode.lstrip("0") != e["mode"].lstrip("0"):
        return f"mode {mode}, should be {e['mode']}"
    if e.get("mode_re") and not re.fullmatch(e["mode_re"], mode):
        return f"mode {mode}, should match {e['mode_re']} ({e.get('mode_note', '')})".rstrip(" ()")
    return None


def cmd_path_check(a) -> int:
    problem = path_problem(_expect(a.manifest, a.path), a.actual)
    print("ok" if problem is None else problem)
    return 0 if problem is None else 1


def cmd_fix_command(a) -> int:
    e = _expect(a.manifest, a.path)
    actual = a.actual or a.path
    if e.get("fix"):
        print(e["fix"].replace(a.path, actual))
        return 0
    cmds = []
    if e.get("owner"):
        cmds.append(f"sudo chown {e['owner']} {actual}")
    if e.get("mode"):
        cmds.append(f"sudo chmod {e['mode']} {actual}")
    print(" && ".join(cmds) or f"see {e.get('docs', 'docs/DEPLOY.md')}")
    return 0


# ---------------------------------------------------------------- nginx -T

def tokenize(text: str):
    """nginx's config syntax: words (quoted or not), ';', '{', '}'; '#' comments to end of line."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in ";{}":
            yield c
            i += 1
        elif c in "\"'":
            j, buf = i + 1, []
            while j < n and text[j] != c:
                if text[j] == "\\" and j + 1 < n:
                    j += 1
                buf.append(text[j])
                j += 1
            yield "".join(buf)
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in ";{}" and not (text[j] == "#" and j == i):
                if text[j] in "\"'" and j > i:
                    break
                j += 1
            yield text[i:j]
            i = j


def parse_blocks(tokens):
    """[(args, children|None)]: a directive ends with ';' (children None) or opens a block."""
    out, cur = [], []
    for t in tokens:
        if t == ";":
            out.append((cur, None))
            cur = []
        elif t == "{":
            out.append((cur, parse_blocks(tokens)))
            cur = []
        elif t == "}":
            return out
        else:
            cur.append(t)
    return out


def servers(conf: str):
    """Every server block, from `nginx -T` output (all files concatenated, '# configuration file' lines are comments).
    Only http{} server blocks; the 'include' lines are already expanded by nginx -T."""
    tree = parse_blocks(iter(list(tokenize(conf))))
    found = []

    def visit(items):
        for args, children in items:
            if children is None:
                continue
            if args and args[0] == "server":
                found.append(children)
            else:
                visit(children)
    visit(tree)
    return found


def directives(block, name):
    return [args[1:] for args, ch in block if ch is None and args and args[0] == name]


def pick_server(conf: str, which: str, host_name: str):
    for s in servers(conf):
        listens = [" ".join(a) for a in directives(s, "listen")]
        names = [n for a in directives(s, "server_name") for n in a]
        if which == "host" and host_name in names and any(re.search(r"(^|:|\s)443(\s|$)", l) for l in listens):
            return s
        if which == "container" and any(re.match(r"^(\S*:)?8080(\s|$)", l) for l in listens):
            return s
    return None


def match_location(server, path: str):
    """nginx's order: exact '=' match; else the longest prefix; '^~' on it stops; else the first regex in file order
    that matches (~ case-sensitive, ~* not); else the longest prefix."""
    locs = [(args[1:], ch) for args, ch in server if ch is not None and args and args[0] == "location"]
    for a, ch in locs:
        if len(a) == 2 and a[0] == "=" and a[1] == path:
            return a, ch
    best = None
    for a, ch in locs:
        if len(a) == 1 and path.startswith(a[0]) or (len(a) == 2 and a[0] == "^~" and path.startswith(a[1])):
            pre = a[-1]
            if best is None or len(pre) > len(best[0][-1]):
                best = (a, ch)
    if best is not None and best[0][0] == "^~":
        return best
    for a, ch in locs:
        if len(a) == 2 and a[0] in ("~", "~*"):
            if re.search(a[1], path, re.IGNORECASE if a[0] == "~*" else 0):
                return a, ch
    return best


SIZE_RE = re.compile(r"^(\d+)([kKmMgG]?)$")


def size_bytes(v: str) -> int:
    m = SIZE_RE.match(v)
    if not m:
        return -1
    return int(m[1]) * {"": 1, "k": 2**10, "m": 2**20, "g": 2**30}[m[2].lower()]


def seconds(v: str) -> int:
    m = re.match(r"^(\d+)(ms|s|m|h)?$", v)
    if not m:
        return -1
    return int(m[1]) * {"ms": 0, "s": 1, None: 1, "m": 60, "h": 3600}[m[2]]


def samples(cluster: str, forms, kinds):
    """(kind, form, path) of what nginx must route. The form `ct` is a container's console (LXC-01), with both starts of a path. It is not
    among the default forms: a release from before it has no such location in its own image."""
    base = {"legacy": "/api/v1", "cluster": f"/api/v1/clusters/{cluster}"}
    rest = {"console": "/vms/node1/224/console/ws", "upload": "/nodes/node1/storage/local/upload"}
    for k in kinds:
        for f in forms:
            if f != "ct":
                yield k, f, base[f] + rest[k]
            elif k == "console":
                yield from ((k, f, b + "/cts/node1/312/console/ws") for b in base.values())


def location_problems(kind: str, which: str, loc, inherited: dict | None = None) -> list[str]:
    """`inherited`: the server block's client_max_body_size, which a location without its own inherits."""
    a, block = loc
    d = dict(inherited or {})
    d.update({args[0]: args[1:] for args, ch in block if ch is None and args})
    headers = {h[0].lower(): " ".join(h[1:]) for h in directives(block, "proxy_set_header") if h}
    problems = []
    if "proxy_pass" not in d:
        problems.append("no proxy_pass")
    if kind == "console":
        if headers.get("upgrade") != "$http_upgrade":
            problems.append("no 'proxy_set_header Upgrade $http_upgrade' (the websocket upgrade is dropped)")
        if headers.get("connection", "").lower() != "upgrade":
            problems.append("no 'proxy_set_header Connection upgrade'")
        if d.get("proxy_http_version") != ["1.1"]:
            problems.append("no 'proxy_http_version 1.1'")
        if seconds((d.get("proxy_read_timeout") or ["60s"])[0]) < 600:
            problems.append("proxy_read_timeout under 600 s (a quiet console is cut)")
    if kind == "upload":
        size = size_bytes((d.get("client_max_body_size") or ["0"])[0])
        if size < 2**30:
            problems.append(f"client_max_body_size {(d.get('client_max_body_size') or ['(server default)'])[0]}: "
                            "an upload over it gets 413")
        if d.get("proxy_request_buffering") != ["off"]:
            problems.append("proxy_request_buffering is not off (the upload is spooled to disk first)")
    if which == "container" and "allow" not in d:
        problems.append("no 'allow' of the gate proxy address")
    return problems


def cmd_nginx_routes(a) -> int:
    conf = sys.stdin.read()
    server = pick_server(conf, a.server, a.host_name)
    if server is None:
        what = f"server_name {a.host_name} on 443" if a.server == "host" else "listen 8080"
        print(f"FAIL {a.server} nginx: no server block with {what} in nginx -T")
        return 1
    kinds = [k for k in a.kinds.split(",") if k]
    if not kinds:
        print(f"ok   {a.server} nginx: server block found")
        return 0
    bad = 0
    inherited = {args[0]: args[1:] for args, ch in server if ch is None and args and args[0] == "client_max_body_size"}
    for kind, form, path in samples(a.cluster, a.forms.split(","), kinds):
        loc = match_location(server, path)
        where = "no location" if loc is None else "location " + " ".join(loc[0])
        problems = ["no location matches"] if loc is None else location_problems(kind, a.server, loc, inherited)
        if problems:
            bad += 1
            print(f"FAIL {a.server} nginx {kind} ({form}) {path} -> {where}: {'; '.join(problems)}")
        else:
            print(f"ok   {a.server} nginx {kind} ({form}) {path} -> {where}")
    return 1 if bad else 0


# ---------------------------------------------------------------- docker and HTTP answers

def cmd_healthz(a) -> int:
    raw = sys.stdin.read()
    try:
        h = json.loads(raw)
    except ValueError:
        print(f"not JSON: {raw.strip()[:120]!r}")
        return 1
    problems = []
    if h.get("ok") is not True:
        problems.append("ok is not true")
    if a.version and h.get("version") != a.version:
        problems.append(f"version {h.get('version')!r}, expected {a.version!r}")
    if a.ref and h.get("ref") != a.ref:
        problems.append(f"ref {h.get('ref')!r}, expected {a.ref!r}")
    print("; ".join(problems) if problems else f"version {h.get('version')} ref {h.get('ref')}")
    return 1 if problems else 0


def cmd_image_info(_a) -> int:
    try:
        doc = json.loads(sys.stdin.read() or "[]")
    except ValueError:
        doc = []
    if not doc:
        print("-\t-\t-\t-\t-")
        return 1
    img = doc[0]
    labels = (img.get("Config") or {}).get("Labels") or {}
    print("\t".join([img.get("Id") or "-",
                     labels.get("org.opencontainers.image.revision") or "-",
                     labels.get("org.opencontainers.image.version") or "-",
                     labels.get("org.overvisor.deploy-run") or "-",
                     img.get("Created") or "-"]))
    return 0


def cmd_container_info(_a) -> int:
    try:
        doc = json.loads(sys.stdin.read() or "[]")
    except ValueError:
        doc = []
    if not doc:
        print("-\tmissing\t-")
        return 1
    c = doc[0]
    state = c.get("State") or {}
    print("\t".join([c.get("Image") or "-", state.get("Status") or "-",
                     ((state.get("Health") or {}).get("Status")) or "none"]))
    return 0


def cmd_api_log(a) -> int:
    seen = []
    for line in sys.stdin:
        line = line.strip()
        start = line.find("{")
        if start < 0:
            continue
        try:
            rec = json.loads(line[start:])
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("path") == a.path:
            seen.append(rec)
    if not seen:
        print(f"no access line for {a.path} in the API log (the request never reached overvisor-api)")
        return 1
    rec = seen[-1]
    if a.route and [rec.get(k) for k in ("method", "status", "route", "auth")] == ["WEBSOCKET", 404, "unmatched", "missing token"]:
        # Where a cluster has `access`, the router itself refuses a websocket without a sign-in, as for a cluster that does not exist
        # (api/app/main.py, ws_access; "missing token" is its note only then). An upgrade that was dropped on the way is a GET.
        print("reached overvisor-api as a websocket; a cluster has `access`, so without a sign-in it is told nothing (404)")
        return 0
    problems = []
    if str(rec.get("status")) != str(a.status):
        problems.append(f"status {rec.get('status')}, expected {a.status}")
    if a.route and rec.get("route") != a.route:
        problems.append(f"route {rec.get('route')!r}, expected {a.route!r}")
    print("; ".join(problems) if problems else
          f"reached overvisor-api: route {rec.get('route')} status {rec.get('status')} ({rec.get('auth')})")
    return 1 if problems else 0


PROXY_LINE = re.compile(r'"(?P<uri>(?:[^"\\]|\\.)*)"\s+(?P<proto>HTTP/[\d.]+)\s+"(?:[^"\\]|\\.)*"\s+(?P<status>\d{3})\b')


def cmd_proxy_log(a) -> int:
    """oauth2-proxy's request log (its default format: client - reqid - user [time] host METHOD upstream "uri" proto
    "user agent" status size duration). The request for P must be there with status S: oauth2-proxy itself answered
    it, so host nginx routed it there (and did not refuse its size first)."""
    seen = []
    for line in sys.stdin:
        for m in PROXY_LINE.finditer(line):
            if m["uri"].split("?", 1)[0] == a.path:
                seen.append(m["status"])
    if not seen:
        print(f"no request line for {a.path} in oauth2-proxy's log (the reverse proxy did not pass it on)")
        return 1
    if seen[-1] != str(a.status):
        print(f"oauth2-proxy answered {seen[-1]}, expected {a.status}")
        return 1
    print(f"oauth2-proxy answered {seen[-1]}")
    return 0


def cmd_env_get(a) -> int:
    try:
        with open(a.file, encoding="utf-8") as f:
            for line in f:
                if line.startswith(a.name + "="):
                    print(line.rstrip("\n")[len(a.name) + 1:])
                    return 0
    except OSError:
        pass
    return 1


def cmd_record(a) -> int:
    rec: dict = {}
    for kv in a.items:
        k, _, v = kv.partition("=")
        if k.endswith("[]"):
            rec[k[:-2]] = [x for x in v.split(",") if x]
        elif k.endswith("{}"):
            try:
                rec[k[:-2]] = json.loads(v) if v else {}
            except ValueError:
                rec[k[:-2]] = v
        else:
            rec[k] = v
    print(json.dumps(rec, separators=(",", ":"), sort_keys=False))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="deploytool.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("steps", cmd_steps), ("host-files", cmd_host_files)):
        s = sub.add_parser(name)
        s.add_argument("manifest")
        s.add_argument("--env")
        s.set_defaults(fn=fn)
    s = sub.add_parser("render")
    s.add_argument("manifest")
    s.add_argument("repo")
    s.add_argument("--env", default="")
    s.set_defaults(fn=cmd_render)
    s = sub.add_parser("check-value")
    s.add_argument("kind", choices=("host", "domains"))
    s.add_argument("value")
    s.set_defaults(fn=cmd_check_value)
    s = sub.add_parser("cluster-id")
    s.add_argument("--env", default="")
    s.set_defaults(fn=cmd_cluster_id)
    s = sub.add_parser("host-paths")
    s.add_argument("manifest")
    s.add_argument("--env", default="")
    s.set_defaults(fn=cmd_host_paths)
    s = sub.add_parser("resolve-path")
    s.add_argument("manifest")
    s.add_argument("path")
    s.add_argument("--env", default="")
    s.set_defaults(fn=cmd_resolve_path)
    s = sub.add_parser("path-check")
    s.add_argument("manifest")
    s.add_argument("path")
    s.add_argument("actual")
    s.set_defaults(fn=cmd_path_check)
    s = sub.add_parser("fix-command")
    s.add_argument("manifest")
    s.add_argument("path")
    s.add_argument("--actual", default="")
    s.set_defaults(fn=cmd_fix_command)
    s = sub.add_parser("nginx-routes")
    s.add_argument("--server", choices=("host", "container"), required=True)
    s.add_argument("--cluster", default="acme-lab")
    s.add_argument("--forms", default="legacy,cluster")
    s.add_argument("--kinds", default="console,upload")
    s.add_argument("--host-name", default="")
    s.set_defaults(fn=cmd_nginx_routes)
    s = sub.add_parser("healthz")
    s.add_argument("--version", default="")
    s.add_argument("--ref", default="")
    s.set_defaults(fn=cmd_healthz)
    sub.add_parser("image-info").set_defaults(fn=cmd_image_info)
    sub.add_parser("container-info").set_defaults(fn=cmd_container_info)
    s = sub.add_parser("api-log")
    s.add_argument("--path", required=True)
    s.add_argument("--route", default="")
    s.add_argument("--status", required=True)
    s.set_defaults(fn=cmd_api_log)
    s = sub.add_parser("proxy-log")
    s.add_argument("--path", required=True)
    s.add_argument("--status", required=True)
    s.set_defaults(fn=cmd_proxy_log)
    s = sub.add_parser("env-get")
    s.add_argument("file")
    s.add_argument("name")
    s.set_defaults(fn=cmd_env_get)
    s = sub.add_parser("record")
    s.add_argument("items", nargs="*")
    s.set_defaults(fn=cmd_record)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
