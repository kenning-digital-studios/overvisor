# SPDX-License-Identifier: AGPL-3.0-or-later
"""DEPLOY-01: drive scripts/deploy.sh and scripts/smoke.sh against stubs (deploy_fixtures/stub.py).

A Rig is a throwaway world in tmp_path:
  origin.git     a bare repo standing in for GitHub (git fetch origin works offline)
  opt/           the /opt/overvisor checkout, at the "running" commit, with the real scripts/ and deploy/ of this
                 worktree and a .env holding the OVERVISOR_* lines
  host/          PM_HOST_ROOT: /etc/nginx/sites-available/overvisor, /root, /var/lib/overvisor
  stub/          the stubs on PATH, their scenario, state (fake docker) and the recorded calls
Every run asserts that no secret file was read (only stat may name one).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
API = ROOT / "api"
FIX = Path(__file__).resolve().parent / "deploy_fixtures"
PRE_CLU01_SITE = FIX / "nginx-overvisor.pre-clu01.conf"
PRE_CLU01_CONTAINER = FIX / "nginx-container.pre-clu01.conf"

STUBBED = ["git", "docker", "sudo", "nginx", "curl", "stat", "hostname", "id", "systemctl",
           "cat", "head", "tail", "wc", "grep", "cp", "tee", "diff", "install", "sha256sum", "mv", "rm", "test", "less",
           "dd", "base64", "od", "xxd", "openssl", "chmod"]
PASSTHROUGH = [c for c in STUBBED if c not in ("docker", "nginx", "curl", "systemctl", "hostname", "sudo")]

SECRET_PATHS = ("/etc/overvisor/oauth2/client_secret", "/etc/overvisor/oauth2/cookie_secret",
                "/etc/overvisor/pve/token", "/etc/overvisor/pve/ops-token", "/etc/overvisor/pbs/pbs-a/token")

# a healthy Docker host (DEPLOY.md §4, §8, §12.1, §13, §15.1): stat "%F|%u:%g|%a"
TODAY_STAT = {
    "/etc/nginx/sites-enabled/overvisor": "symbolic link|0:0|777",
    "/etc/overvisor/oauth2": "directory|65532:65532|700",
    "/etc/overvisor/oauth2/client_secret": "regular file|65532:65532|400",
    "/etc/overvisor/oauth2/cookie_secret": "regular file|65532:65532|400",
    "/etc/overvisor/pve/token": "regular file|10098:10098|400",
    "/etc/overvisor/pve/pve-root-ca.pem": "regular file|0:0|444",
    "/etc/overvisor/pve/ops-token": "regular file|10098:10098|400",
    "/etc/overvisor/site.json": "regular file|0:0|644",
    "/var/lib/overvisor/audit": "directory|10098:10098|750",
    "/var/lib/overvisor/state": "directory|10098:10098|750",
}

ENV_LINES = ("OVERVISOR_PUBLIC_HOST=overvisor.acme.example\n"
             "OVERVISOR_TENANT_ID=00000000-0000-0000-0000-000000000000\n"
             "OVERVISOR_OAUTH2_CLIENT_ID=00000000-0000-0000-0000-0000000000c1\n"
             "OVERVISOR_OAUTH2_ALLOWED_GROUP=00000000-0000-0000-0000-0000000000a1\n"
             "OVERVISOR_ADMIN_GROUP=00000000-0000-0000-0000-0000000000a2\n"
             "OVERVISOR_SIGNIN_DOMAINS=acme.example\n"
             "OVERVISOR_SITE_FILE=/etc/overvisor/site.json\n"
             "OVERVISOR_CLUSTER_ID=acme-lab\n"
             "PVE_ENDPOINTS=https://10.20.0.21:8006\n"
             "OVERVISOR_DEPLOY_HOST=dockerhost\n"
             "OVERVISOR_DEPLOY_USER=deploy\n")

# Review L2: what may run without changing the host is an allow-list; everything else counts as a change.
# `git status` is not on it: it may rewrite .git/index. deploy.sh runs `git --no-optional-locks status`, which does not
# (review N3).
READ_ONLY_GIT = {"rev-parse", "cat-file", "show", "merge-base", "log", "diff", "ls-files", "ls-tree"}
READ_ONLY_DOCKER_EXEC = ("overvisor nginx -T", "overvisor cat /usr/share/nginx/html/api-calls.json",
                         "overvisor-api python -m app.routecheck", "overvisor-oauth2 wget")
READ_ONLY_SUDO = (["true"], ["stat"], ["nginx", "-T"], ["cat"], ["test"])
READ_ONLY_TOOLS = {"cat", "head", "tail", "wc", "grep", "diff", "sha256sum", "test", "less", "base64", "od", "xxd",
                   "curl", "hostname", "id", "stat", "nginx"}
WRITES_FILES = {"cp", "tee", "mv", "rm", "install", "chmod", "dd"}
# The script's own mktemp dir and its log dir. Rig.calls() gives each call the exact prefixes of this rig
# ("scratch"); a call without them (a Result built by hand) has no scratch at all. Review N3: a substring "/logs/"
# matched any path with a logs directory in it.
FIND_WRITES = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"}


def is_read_only(c: dict) -> bool:
    cmd, a = c["cmd"], c["argv"]
    if cmd == "git":
        return (a[:1] != [] and a[0] in READ_ONLY_GIT) or a[:2] == ["--no-optional-locks", "status"]
    if cmd == "docker":
        if a[:1] in (["version"], ["inspect"], ["logs"]) or a[:2] == ["image", "inspect"]:
            return True
        if a[:2] in (["compose", "config"], ["compose", "ps"]):
            return True
        if a[:1] == ["exec"]:
            return " ".join(x for x in a[1:] if x != "-i").startswith(READ_ONLY_DOCKER_EXEC)
        return False
    if cmd == "sudo":
        inner = a[1:] if a[:1] == ["-n"] else a
        if inner[:1] == ["find"]:
            return not FIND_WRITES.intersection(inner)
        return any(inner[:len(p)] == p for p in READ_ONLY_SUDO) and not (inner[:1] == ["nginx"] and inner != ["nginx", "-T"])
    if cmd == "nginx":
        return a == ["-T"]
    if cmd in WRITES_FILES:
        scratch = tuple(c.get("scratch", ()))
        return all(not x.startswith("/") or x.startswith(scratch) for x in a) if scratch else all(not x.startswith("/") for x in a)
    return cmd in READ_ONLY_TOOLS


def git(cwd, *args, env=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid", **(env or {})}).stdout.strip()


@dataclass
class Result:
    rc: int
    out: str
    calls: list[dict]

    @property
    def last(self) -> str:
        lines = [l for l in self.out.splitlines() if l.strip()]
        return lines[-1] if lines else ""

    def cmds(self, name: str) -> list[list[str]]:
        return [c["argv"] for c in self.calls if c["cmd"] == name]

    def index(self, name: str, pred) -> int:
        for i, c in enumerate(self.calls):
            if c["cmd"] == name and pred(c["argv"]):
                return i
        return -1

    def mutations(self) -> list[dict]:
        """Every recorded call not on the read-only allow-list (review L2)."""
        return [c for c in self.calls if not is_read_only(c)]


@dataclass
class Rig:
    tmp: Path
    scenario: dict = field(default_factory=dict)

    def __post_init__(self):
        self.origin = self.tmp / "origin.git"
        self.opt = self.tmp / "opt"
        self.host = self.tmp / "host"
        self.stub = self.tmp / "stub"
        self.bin = self.stub / "bin"
        self.logs = self.tmp / "logs"
        self.home = self.tmp / "home"
        for d in (self.bin, self.host / "etc/nginx/sites-available", self.host / "root",
                  self.host / "var/lib/overvisor", self.logs, self.home):
            d.mkdir(parents=True, exist_ok=True)
        self._stubs()
        self._repo()
        self.site = self.host / "etc/nginx/sites-available/overvisor"
        shutil.copy(ROOT / "deploy/nginx-overvisor.conf", self.site)
        self.scenario = {"stat": dict(TODAY_STAT), "container_conf": str(ROOT / "deploy/nginx-container.conf"),
                         "api_calls": json.dumps({"calls": ["/me", "/vms/{}/{}/console/ws", "/nodes/{}/storage/{}/upload"]}),
                         **self.scenario}
        self.save_scenario()
        self._state()

    # ---- setup
    def _stubs(self):
        real = {}
        for name in PASSTHROUGH:
            p = shutil.which(name)
            if p:
                real[name] = p
        (self.stub / "real.json").write_text(json.dumps(real))
        stub = self.stub / "stub.py"
        stub.write_text(f"#!{sys.executable}\n" + (FIX / "stub.py").read_text())
        stub.chmod(0o755)
        for name in STUBBED:
            (self.bin / name).symlink_to(stub)

    def _repo(self):
        git(self.tmp, "init", "-q", "--bare", "-b", "main", str(self.origin))
        git(self.tmp, "clone", "-q", str(self.origin), str(self.opt))
        for rel in ("scripts", "deploy"):
            shutil.copytree(ROOT / rel, self.opt / rel, ignore=shutil.ignore_patterns("__pycache__"))
        for rel in ("docker-compose.yml", ".gitignore"):
            shutil.copy(ROOT / rel, self.opt / rel)
        (self.opt / "src").mkdir()
        (self.opt / "src/app.txt").write_text("v1\n")
        git(self.opt, "add", "-A")
        git(self.opt, "commit", "-q", "-m", "running release", env={"GIT_COMMITTER_DATE": "2026-12-14T17:00:00Z"})
        self.running = git(self.opt, "rev-parse", "HEAD")
        (self.opt / "src/app.txt").write_text("v2\n")
        git(self.opt, "commit", "-q", "-am", "target release", env={"GIT_COMMITTER_DATE": "2026-12-15T16:00:00Z"})
        self.target = git(self.opt, "rev-parse", "HEAD")
        git(self.opt, "push", "-q", "origin", "main")
        git(self.opt, "checkout", "-q", "--detach", self.running)
        (self.opt / ".env").write_text(f"APP_VERSION=2026.12.14-1\nGIT_REF={self.running}\n" + ENV_LINES)

    def _state(self):
        lab = {"org.opencontainers.image.revision": self.running, "org.opencontainers.image.version": "2026.12.14-1",
               "org.overvisor.deploy-run": "20261214T170000Z-1"}
        st = {"store": {"sha256:app-old": {"created": "2026-12-14T17:00:00Z", "labels": dict(lab)},
                        "sha256:api-old": {"created": "2026-12-14T17:00:00Z", "labels": dict(lab)},
                        "sha256:oauth2": {"created": "2026-11-01T00:00:00Z", "labels": {}}},
              "tags": {"overvisor:latest": "sha256:app-old", "overvisor-api:latest": "sha256:api-old",
                       "quay.io/oauth2-proxy/oauth2-proxy:v7.15.6-alpine": "sha256:oauth2"},
              "containers": {"overvisor": {"image": "sha256:app-old", "health": "healthy"},
                             "overvisor-oauth2": {"image": "sha256:oauth2", "health": "healthy"},
                             "overvisor-api": {"image": "sha256:api-old", "health": "healthy"}},
              "api_log": []}
        (self.stub / "state.json").write_text(json.dumps(st, indent=1))

    # ---- helpers
    def save_scenario(self):
        (self.stub / "scenario.json").write_text(json.dumps(self.scenario, indent=1))

    def set(self, **kw):
        self.scenario.update(kw)
        self.save_scenario()

    def state(self) -> dict:
        return json.loads((self.stub / "state.json").read_text())

    def commit_target(self, path: str, content: str, msg: str = "change") -> str:
        """A new commit on origin/main (made in a scratch clone, so the checkout stays as it is)."""
        work = self.tmp / f"scratch-{len(list(self.tmp.glob('scratch-*')))}"
        git(self.tmp, "clone", "-q", str(self.origin), str(work))
        p = work / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", msg)
        git(work, "push", "-q", "origin", "main")
        self.target = git(work, "rev-parse", "HEAD")
        return self.target

    def env(self, **extra) -> dict:
        return {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.home), "STUB_DIR": str(self.stub),
                "STUB_API_DIR": str(API), "PM_HOST_ROOT": str(self.host), "PM_LOG_DIR": str(self.logs),
                "PM_DEPLOY_DIR": str(self.opt),
                "PM_HEALTH_TIMEOUT": "2", "PM_POLL": "0.1", "PM_SMOKE_LOG_WAIT": "0", "TMPDIR": str(self.tmp),
                "LANG": "C.UTF-8", **extra}

    def calls(self) -> list[dict]:
        p = self.stub / "calls.jsonl"
        scratch = [f"{self.tmp}/overvisor-deploy.", f"{self.logs}/"]
        return [{**json.loads(l), "scratch": scratch} for l in p.read_text().splitlines()] if p.exists() else []

    def _run(self, argv, timeout=120, **env) -> Result:
        p = self.stub / "calls.jsonl"
        if p.exists():
            p.unlink()
        r = subprocess.run(argv, cwd=self.opt, env=self.env(**env), capture_output=True, text=True, timeout=timeout)
        res = Result(r.returncode, r.stdout + r.stderr, self.calls())
        assert_no_secret_read(res)
        assert "unexpected failure" not in res.out, res.out[-3000:]
        return res

    def deploy(self, *args, **env) -> Result:
        return self._run(["bash", str(self.opt / "scripts/deploy.sh"), *args], **env)

    def smoke(self, *args, **env) -> Result:
        return self._run(["bash", str(self.opt / "scripts/smoke.sh"), *args], **env)


def assert_no_secret_read(res: Result) -> None:
    """Only stat may name a secret file: called directly or as sudo's inner command (review L2: `sudo python3 -c
    open(token)` or `sudo awk` would not be stubbed, so sudo's own argv is checked, not skipped)."""
    for c in res.calls:
        a = c["argv"]
        if c["cmd"] == "stat":
            continue
        if c["cmd"] == "sudo":
            inner = a[1:] if a[:1] == ["-n"] else a
            if inner[:1] == ["stat"]:
                continue
        for arg in a:
            for s in SECRET_PATHS:
                assert s not in arg, f"{c['cmd']} {' '.join(a)} names the secret {s}"
