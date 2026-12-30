# SPDX-License-Identifier: AGPL-3.0-or-later
"""DEPLOY-01 test stub: one program installed under many names (git, docker, sudo, nginx, curl, stat, …) at the front
of PATH for scripts/deploy.sh and scripts/smoke.sh. Every call is recorded (STUB_DIR/calls.jsonl). Scripted answers come
from STUB_DIR/scenario.json; the fake docker's images, containers and API log live in STUB_DIR/state.json.
Real commands (git, cat, cp, …) are passed through to the binaries found when the stubs were made (STUB_DIR/real.json).
Nothing here talks to a network or a real docker/nginx/sudo."""

import base64
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

D = Path(os.environ["STUB_DIR"])
NAME = os.path.basename(sys.argv[0])
ARGS = sys.argv[1:]


def load(name, default):
    p = D / name
    return json.loads(p.read_text()) if p.exists() else default


SC = load("scenario.json", {})
REAL = load("real.json", {})


def record(**extra):
    with open(D / "calls.jsonl", "a") as f:
        f.write(json.dumps({"cmd": NAME, "argv": ARGS, "cwd": os.getcwd(), **extra}) + "\n")


def passthrough(name=NAME, args=None):
    real = REAL.get(name)
    if not real:
        sys.stderr.write(f"stub: no real {name}\n")
        sys.exit(127)
    os.execv(real, [real] + (ARGS if args is None else args))


def state():
    return load("state.json", {})


def save(st):
    (D / "state.json").write_text(json.dumps(st, indent=1))


def out(s="", rc=0, err=""):
    if s:
        sys.stdout.write(s)
    if err:
        sys.stderr.write(err)
    sys.stdout.flush()
    sys.exit(rc)


def drain():
    try:
        if not sys.stdin.isatty():
            sys.stdin.buffer.read()
    except Exception:
        pass


# ---------------------------------------------------------------- docker

def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def image_json(st, ref):
    iid = st["tags"].get(ref)
    if iid is None:
        return None
    img = st["store"][iid]
    return [{"Id": iid, "Created": img["created"], "RepoTags": [t for t, v in st["tags"].items() if v == iid],
             "Config": {"Labels": img["labels"]}}]


def read_env(path=".env"):
    env = {}
    try:
        for line in Path(path).read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env[k] = v
    except OSError:
        pass
    return env


def compose(args):
    st = state()
    while args and args[0].startswith("-"):
        args = args[2:] if args[0] in ("-f", "-p", "--project-name", "--file") else args[1:]
    sub = args[0] if args else ""
    if sub == "config":
        out(rc=SC.get("compose_config_rc", 0), err="" if SC.get("compose_config_rc", 0) == 0 else "required variable missing\n")
    if sub == "build":
        mode = SC.get("build", "ok")
        print("#1 [overvisor build] fake build output")
        if mode == "fail":
            out(rc=1, err="failed to solve: process did not complete successfully\n")
        if mode in ("noop",):
            out()  # "the build never ran": nothing changes
        env = read_env()
        run = os.environ.get("DEPLOY_RUN_ID", "")
        for name in ("overvisor", "overvisor-api"):
            old = st["store"].get(st["tags"].get(f"{name}:latest", ""), {"labels": {}})
            iid = f"sha256:{name}-{len(st['store'])}-{int(time.time() * 1000) % 100000}"
            labels = {"org.opencontainers.image.revision": env.get("GIT_REF", ""),
                      "org.opencontainers.image.version": env.get("APP_VERSION", ""),
                      "org.overvisor.deploy-run": run}
            if mode == "stale":  # built, but from the old ref (as if the old .env was used)
                labels["org.opencontainers.image.revision"] = old["labels"].get("org.opencontainers.image.revision", "")
            if mode == "old_run":  # the target's ref, but left over from an earlier run (cache, never rebuilt)
                labels["org.overvisor.deploy-run"] = "20261201T000000Z-1"
            st["store"][iid] = {"created": now_iso(), "labels": labels}
            st["tags"][f"{name}:latest"] = iid
        save(st)
        out()
    if sub == "up":
        if not SC.get("up_keeps_old"):
            for c, img in (("overvisor", "overvisor:latest"), ("overvisor-api", "overvisor-api:latest")):
                st["containers"][c]["image"] = st["tags"][img]
        for c in st["containers"].values():
            c["health"] = SC.get("health", "healthy")
        save(st)
        out(rc=SC.get("up_rc", 0))
    if sub in ("ps", "pull", "logs"):
        out("NAME STATUS\n")
    out(rc=0)


def docker():
    st = state()
    a = ARGS
    if a[:1] == ["version"] and SC.get("docker_down"):
        out(rc=1, err="permission denied while trying to connect to the Docker daemon socket\n")
    if a[:1] == ["compose"]:
        return compose(a[1:])
    if a[:2] == ["image", "inspect"]:
        j = image_json(st, a[-1])
        if j is None:
            out(rc=1, err=f"Error response from daemon: No such image: {a[-1]}\n")
        out(json.dumps(j) + "\n")
    if a[:2] == ["image", "tag"]:
        src, dst = a[2], a[3]
        if src in st["store"]:  # an image id (deploy.sh tags what a container runs)
            st["tags"][dst] = src
            save(st)
            out()
        if src not in st["tags"]:
            out(rc=1, err=f"Error: No such image: {src}\n")
        st["tags"][dst] = st["tags"][src]
        save(st)
        out()
    if a[:1] == ["inspect"]:
        c = st["containers"].get(a[-1])
        if c is None:
            out("[]\n", rc=1)
        out(json.dumps([{"Name": "/" + a[-1], "Image": c["image"],
                         "State": {"Status": "running", "Health": {"Status": c.get("health", "healthy")}}}]) + "\n")
    if a[:1] == ["logs"]:
        key = "proxy_log" if a[-1] == "overvisor-oauth2" else "api_log"
        out("".join(line + "\n" for line in st.get(key, [])))
    if a[:1] == ["exec"]:
        rest = [x for x in a[1:] if x != "-i"]
        container, cmd = rest[0], rest[1:]
        return docker_exec(st, container, cmd)
    out(rc=0)


def header_args(cmd):
    return [cmd[i + 1] for i, x in enumerate(cmd[:-1]) if x == "--header"]


def proxy_line(path, method, status):
    """oauth2-proxy's default request log format."""
    return (f'172.31.255.1:40122 - 0f3c9a1e-smoke - - [2026/12/15 16:36:41] overvisor.acme.example {method} - '
            f'"{path}" HTTP/1.1 "curl/8.5.0" {status} 13 0.001')


def docker_exec(st, container, cmd):
    line = " ".join(cmd)
    if container == "overvisor" and cmd[:2] == ["nginx", "-T"]:
        p = SC.get("container_conf")
        text = Path(p).read_text().replace("__OVERVISOR_GATE_PROXY_IP__", "172.31.255.2") if p else ""
        out("# configuration file /etc/nginx/nginx.conf:\nhttp {\n# configuration file /etc/nginx/conf.d/default.conf:\n"
            + text + "\n}\n", err="nginx: configuration file /etc/nginx/nginx.conf test is successful\n")
    if container == "overvisor" and "api-calls.json" in line:
        calls = SC.get("api_calls")
        if calls is None:
            out(rc=1, err="cat: can't open '/usr/share/nginx/html/api-calls.json': No such file or directory\n")
        out(calls)
    if container == "overvisor-api" and "app.routecheck" in line:
        if SC.get("routecheck") in ("missing", "missing-long"):   # long: more than a pipe holds
            drain()
            out(rc=1, err="/usr/local/bin/python: No module named app.routecheck\n" + "x\n" * (150_000 if SC["routecheck"] == "missing-long" else 0))
        if SC.get("routecheck") == "record":   # what was asked, and yes to all of it
            st["routecheck_in"] = json.loads(sys.stdin.read())
            save(st)
            out('{"ok":true}\n')
        api = Path(os.environ["STUB_API_DIR"])
        r = subprocess.run([sys.executable, "-m", "app.routecheck"], cwd=api, input=sys.stdin.buffer.read(),
                           capture_output=True)
        sys.stdout.buffer.write(r.stdout)
        sys.stderr.buffer.write(r.stderr)
        sys.exit(r.returncode)
    if container == "overvisor-oauth2" and cmd[:1] == ["wget"]:
        url = cmd[-1]
        path = re.sub(r"^https?://[^/]+", "", url)
        form = "cluster" if "/clusters/" in path else "old"
        log = st.setdefault("api_log", [])
        if path.endswith("/console/ws"):
            key = next((h.split(":", 1)[1].strip() for h in header_args(cmd) if h.lower().startswith("sec-websocket-key:")), "")
            try:
                key_ok = len(base64.b64decode(key, validate=True)) == 16
            except ValueError:
                key_ok = False
            if not key_ok:  # uvicorn's websockets handshake: 400 before the app, no access line
                out(rc=1, err="wget: server returned error: HTTP/1.1 400 Bad Request\n")
            if SC.get("gate_ws_access"):  # a cluster has `access`: the router answers before the console's handler
                log.append(json.dumps({"user": "-", "auth": SC["gate_ws_access"], "method": "WEBSOCKET", "cluster": "acme-lab",
                                       "route": "unmatched", "path": path, "status": 404}))
            elif SC.get("gate_ws_routed", {}).get(form, True):
                log.append(json.dumps({"user": "-", "auth": "missing token", "method": "WEBSOCKET",
                                       "route": "/api/v1/vms/{node}/{vmid}/console/ws", "path": path, "status": 401}))
            else:  # the upgrade was dropped on the way: a plain GET that matches no route
                log.append(json.dumps({"user": "-", "auth": "missing token", "method": "GET", "route": "unmatched",
                                       "path": path, "status": 401 if SC.get("gate_ws_plain_401") else 404}))
            save(st)
            out(rc=1, err="wget: server returned error: HTTP/1.1 403 Forbidden\n")
        if path.endswith("/upload"):
            drain()
            status = SC.get("gate_upload_status", {}).get(form, 401)
            if status != 413:  # 413 from the app nginx never reaches the API
                log.append(json.dumps({"user": "-", "auth": "missing token", "method": "POST", "route": "unmatched",
                                       "path": path, "status": status}))
                save(st)
            out(rc=1, err=f"wget: server returned error: HTTP/1.1 {status}\n")
    out(rc=0)


# ---------------------------------------------------------------- curl

def curl():
    a, i = ARGS, 0
    opts, url, method, data, headers = {}, None, "GET", None, []
    while i < len(a):
        x = a[i]
        if x in ("-o", "-w", "-X", "-H", "--resolve", "--max-time", "--data-binary", "-d"):
            v = a[i + 1]
            if x == "-X":
                method = v
            elif x == "-H":
                headers.append(v)
            elif x in ("--data-binary", "-d"):
                data = v
                method = "POST" if method == "GET" else method
            else:
                opts[x] = v
            i += 2
            continue
        if x.startswith("http"):
            url = x
        elif x.startswith("-") and not x.startswith("--"):
            for ch in x[1:]:
                opts["-" + ch] = True
        i += 1
    if data == "@-":
        drain()
    st = state()
    m = re.match(r"^(https?)://([^/]+)(/.*)?$", url or "")
    scheme, host, path = m[1], m[2], m[3] or "/"
    public = scheme == "https"
    form = "cluster" if "/clusters/" in path else "old"
    body, code = "", 404
    if public and SC.get("public_down"):
        out(rc=7, err="curl: (7) Failed to connect\n")
    if not public and SC.get("loopback_down"):
        out(rc=7, err="curl: (7) Failed to connect\n")
    if path == "/healthz":
        c = st["containers"].get("overvisor")
        img = st["store"].get(c["image"]) if c else None
        if img is None:
            out(rc=7, err="curl: (7) Failed to connect\n")
        lab = img["labels"]
        body = json.dumps({"ok": True, "version": SC.get("healthz_version") or lab.get("org.opencontainers.image.version"),
                           "ref": lab.get("org.opencontainers.image.revision")})
        code = 200
    elif path.startswith("/api/") and not public:
        code = 403
    elif path.endswith("/upload") and method == "POST":
        code = SC.get("public_upload_status", {}).get(form, 401)
        if code != 413 and not SC.get("public_upload_not_proxied", {}).get(form):  # 413: host nginx refused it
            # oauth2-proxy answers 401 at once; with broken_pipe host nginx then answers 502
            st.setdefault("proxy_log", []).append(proxy_line(path, "POST", SC.get("proxy_upload_status", 401)))
            save(st)
            if SC.get("public_upload_broken_pipe"):
                code = 502
    elif path.endswith("/console/ws"):
        code = SC.get("public_ws_status", {}).get(form, 401)
        if code == 401:
            st.setdefault("proxy_log", []).append(proxy_line(path, "GET", 401))
            save(st)
    elif path.startswith("/api/"):
        code = SC.get("public_api_status", 401)
    rc = 22 if opts.get("-f") and code >= 400 else 0
    if opts.get("-o") != "/dev/null" and not (rc and opts.get("-f")):
        sys.stdout.write(body)
    if "-w" in opts:
        sys.stdout.write(opts["-w"].replace("%{http_code}", str(code)))
    if rc:
        sys.stderr.write(f"curl: (22) The requested URL returned error: {code}\n")
    sys.exit(rc)


# ---------------------------------------------------------------- the rest

def nginx():
    if ARGS[:1] == ["-t"]:
        rcs = SC.get("nginx_t_rc", 0)
        st = state()
        n = st.get("nginx_t_calls", 0)
        st["nginx_t_calls"] = n + 1
        save(st)
        rc = rcs[min(n, len(rcs) - 1)] if isinstance(rcs, list) else rcs
        out(rc=rc, err="nginx: configuration file /etc/nginx/nginx.conf test " + ("is successful\n" if rc == 0 else "failed\n"))
    if ARGS[:1] == ["-T"]:
        site = Path(os.environ.get("PM_HOST_ROOT", "") + "/etc/nginx/sites-available/overvisor")
        text = site.read_text() if site.exists() else ""
        out("# configuration file /etc/nginx/nginx.conf:\nhttp {\n"
            "# configuration file /etc/nginx/sites-enabled/overvisor:\n" + text + "\n}\n",
            err="nginx: configuration file /etc/nginx/nginx.conf test is successful\n")
    out(rc=0)


def stat():
    path = ARGS[-1]
    table = SC.get("stat", {})
    if path in table:
        if table[path] is None:
            out(rc=1, err=f"stat: cannot statx '{path}': No such file or directory\n")
        out(table[path] + "\n")
    if path.startswith(("/etc/", "/var/lib/", "/root/")):
        out(rc=1, err=f"stat: cannot statx '{path}': No such file or directory\n")
    passthrough("stat")


def sudo():
    a = ARGS
    if a[:1] == ["-n"]:
        a = a[1:]
    if not SC.get("sudo_ok", True):
        out(rc=1, err="sudo: a password is required\n")
    if a[:1] == ["true"]:
        out()
    if a and a[0] in ("chown", "chgrp"):
        out()  # the tests run unprivileged; ownership is not simulated
    os.execvp(a[0], a)


def main():
    record()
    if NAME == "docker":
        docker()
    elif NAME == "curl":
        curl()
    elif NAME == "nginx":
        nginx()
    elif NAME == "stat":
        stat()
    elif NAME == "sudo":
        sudo()
    elif NAME == "hostname":
        out(SC.get("host", "dockerhost") + "\n")
    elif NAME == "id":
        if ARGS == ["-un"]:
            out(SC.get("user", "deploy") + "\n")
        if ARGS == ["-u"]:
            out("1000\n")
        passthrough()
    elif NAME == "systemctl":
        out(rc=SC.get("systemctl_rc", 0))
    elif NAME == "git":
        if ARGS[:1] == ["fetch"] and SC.get("fetch_fails"):
            out(rc=128, err="ssh: Could not resolve hostname git.acme.example\nfatal: Could not read from remote repository.\n")
        passthrough()
    else:
        passthrough()


main()
