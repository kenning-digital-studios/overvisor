# SPDX-License-Identifier: AGPL-3.0-or-later
"""DEPLOY-01 §2, §4: deploy/manual-steps.json is complete and well formed, and DEPLOY.md cannot gain a host step in
prose only.

The guard works per unit: each `### N.M` subsection, each unnumbered `###` subsection and the text of a `## N.` section
before its first `###`, from `## 12.` on (review M5: per top-level section, a covered §18 hid a new `### 18.9`). A unit
with a host-side line (host nginx, /etc/…, /var/lib/…, /root/…, sudo, or .env: review L1) needs a manual-steps.json
entry whose `docs` names that unit: `§18.9`, `§18` (the intro), or `§18 "Add a second cluster"` (an unnumbered
subsection, by a prefix of its title). A `not_steps` entry says why a unit has nothing to do. An unnumbered `##`
release section is always reported: number it (the appendices are not release sections).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = json.loads((ROOT / "deploy/manual-steps.json").read_text())
DEPLOY_MD = (ROOT / "docs/DEPLOY.md").read_text()
LIB = (ROOT / "scripts/deploy-lib.sh").read_text()

FIRST_RELEASE_SECTION = 12
HOST_SIDE = re.compile(r"host nginx|/etc/|/var/lib/|/root/|\bsudo\b|\.env\b", re.IGNORECASE)
SECTION_RE = re.compile(r"^## (\d+)\.\s", re.MULTILINE)
SUBSECTION_RE = re.compile(r"^### (\d+)\.(\d+)\s", re.MULTILINE)
REF_RE = re.compile(r'§(\d+)(?:\.(\d+))?(?: "([^"]+)")?')


def sections(md: str) -> dict[int, str]:
    """Top-level numbered sections: number -> text up to the next '## ' heading."""
    out = {}
    heads = list(re.finditer(r"^## .*$", md, re.MULTILINE))
    for i, h in enumerate(heads):
        m = SECTION_RE.match(h.group(0) + " ")
        if not m:
            continue
        end = heads[i + 1].start() if i + 1 < len(heads) else len(md)
        out[int(m[1])] = md[h.start():end]
    return out


def covered_sections(manifest: dict) -> set[int]:
    refs = [s["docs"] for s in manifest["steps"]] + [n["docs"] for n in manifest.get("not_steps", [])]
    return {int(m[1]) for r in refs for m in REF_RE.finditer(r)}


def units(md: str) -> list[tuple[str, tuple, str]]:
    """The release units from '## 12.' on: (key, (section, sub, title), text). key is how a report names it; the
    tuple is what a docs reference must match: (n, m, None) for '### n.m', (n, None, None) for the intro of '## n.',
    (n, None, title) for an unnumbered '### title' in '## n.', (None, None, title) for an unnumbered '## title'."""
    heads = list(re.finditer(r"^(##|###) (.*)$", md, re.MULTILINE))
    out, cur, started = [], None, False
    for i, h in enumerate(heads):
        level, title = h[1], h[2].strip()
        end = heads[i + 1].start() if i + 1 < len(heads) else len(md)
        if level == "##":
            m = re.match(r"(\d+)\.\s", title)
            cur = int(m[1]) if m else None
            if cur is not None and cur >= FIRST_RELEASE_SECTION:
                started = True
            if not started or title.startswith("Appendix"):
                continue
            ident = (cur, None, None) if cur is not None else (None, None, title)
            key = f"§{cur}" if cur is not None else f'"{title}" (unnumbered)'
        else:
            if not started or cur is None:
                continue
            m = re.match(r"(\d+)\.(\d+)\s", title)
            ident = (int(m[1]), int(m[2]), None) if m else (cur, None, title)
            key = f"§{m[1]}.{m[2]}" if m else f'§{cur} "{title}"'
        out.append((key, ident, md[h.end():end]))
    return out


def covers(ref: re.Match, ident: tuple) -> bool:
    n, sub, title = ident
    if n is None:
        return False  # an unnumbered release section: number it
    if int(ref[1]) != n:
        return False
    if sub is not None:
        return ref[2] is not None and int(ref[2]) == sub
    if title is not None:
        return ref[2] is None and ref[3] is not None and title.startswith(ref[3])
    return ref[2] is None and ref[3] is None


def uncovered(md: str, manifest: dict) -> list[tuple[str, str]]:
    """Release units with a host-side line and no manual-steps entry naming them: (unit, the first such line)."""
    refs = [m for e in manifest["steps"] + manifest.get("not_steps", []) for m in REF_RE.finditer(e["docs"])]
    out = []
    for key, ident, text in units(md):
        if any(covers(r, ident) for r in refs):
            continue
        hit = next((l for l in text.splitlines() if HOST_SIDE.search(l)), None)
        if hit:
            out.append((key, hit.strip()))
    return out


# ---------------------------------------------------------------- the guard

def test_every_release_section_with_a_host_step_has_an_entry():
    assert uncovered(DEPLOY_MD, MANIFEST) == []


def test_guard_catches_a_host_step_added_in_prose_only():
    # synthetic sections are numbered 90+ so a real new section never collides with them (TIER-01 added §20)
    md = DEPLOY_MD + "\n## 90. Widgets (WID-01)\n\n```bash\nsudo install -d -o 10098 -g 10098 -m 0750 /var/lib/overvisor/widgets\n```\n"
    assert uncovered(md, MANIFEST) == [("§90", "sudo install -d -o 10098 -g 10098 -m 0750 /var/lib/overvisor/widgets")]
    md2 = DEPLOY_MD + "\n## 91. Gadgets (GAD-01)\n\n1. **Host nginx**: add a `location /gadgets` block.\n"
    assert [n for n, _ in uncovered(md2, MANIFEST)] == ["§91"]
    fixed = json.loads(json.dumps(MANIFEST))
    fixed["steps"].append({**MANIFEST["steps"][0], "id": "wid01-widgets-dir", "docs": "§90"})
    assert uncovered(md, fixed) == []


def test_guard_works_per_subsection():
    """Review M5: a host step added to an already covered section (§18 has entries) is still reported."""
    md = DEPLOY_MD.replace("## 19. One-command deploy", "### 18.9 Widgets (WID-01)\n\n```bash\nsudo install -d "
                           "/var/lib/overvisor/widgets\n```\n\n## 19. One-command deploy")
    assert uncovered(md, MANIFEST) == [("§18.9", "sudo install -d /var/lib/overvisor/widgets")]
    md2 = DEPLOY_MD.replace("## 19. One-command deploy", "### Widgets\n\nOn the Docker host add a line to host nginx.\n\n"
                            "## 19. One-command deploy")
    assert [k for k, _ in uncovered(md2, MANIFEST)] == ['§18 "Widgets"']
    fixed = json.loads(json.dumps(MANIFEST))
    fixed["not_steps"].append({"docs": '§18.9, §18 "Widgets"', "reason": "test"})
    assert uncovered(md, fixed) == [] and uncovered(md2, fixed) == []
    # §18 alone covers the intro only
    fixed["not_steps"][-1]["docs"] = "§18"
    assert uncovered(md, fixed) != []


def test_guard_reports_unnumbered_sections_and_env_lines():
    """Review L1: an unnumbered release section, and a step that only adds an .env line."""
    md = DEPLOY_MD + "\n## Widgets (WID-01)\n\nSet `OVERVISOR_WIDGETS=1` in `.env`.\n"
    assert [k for k, _ in uncovered(md, MANIFEST)] == ['"Widgets (WID-01)" (unnumbered)']
    md2 = DEPLOY_MD + "\n## 90. Gadgets (GAD-01)\n\nIn `/opt/overvisor/.env` add `OVERVISOR_GADGET_URL=…`.\n"
    assert [k for k, _ in uncovered(md2, MANIFEST)] == ["§90"]


def test_guard_ignores_sections_without_host_steps():
    md = DEPLOY_MD + "\n## 92. Nothing (NOP-01)\n\nA normal redeploy (section 10) of both images.\n"
    assert uncovered(md, MANIFEST) == []


def test_back_filled_sections_12_to_18():
    cov = covered_sections(MANIFEST)
    for n in (12, 13, 14, 15, 16, 18):
        assert n in cov, f"§{n}"
    ids = {s["id"] for s in MANIFEST["steps"]}
    assert {"live01-pve-read-token-and-ca", "act01-ops-token", "act01-audit-dir", "act01-env-admin-group",
            "prov01-state-dir", "ops01-host-nginx-console-upload", "clu01-host-nginx-cluster-paths",
            "lxc01-host-nginx-ct-console",
            "gen01-env-required", "gen01-site-file", "gen01-env-cluster"} <= ids


def test_every_docs_reference_names_an_existing_section():
    tops = {int(m[1]) for m in SECTION_RE.finditer(DEPLOY_MD)}
    subs = {(int(m[1]), int(m[2])) for m in SUBSECTION_RE.finditer(DEPLOY_MD)}
    titled = {ident for _, ident, _ in units(DEPLOY_MD) if ident[2] is not None}
    refs = [s["docs"] for s in MANIFEST["steps"]] + [n["docs"] for n in MANIFEST["not_steps"]] + \
           [p["docs"] for p in MANIFEST["host_paths"] + MANIFEST["optional_host_paths"]] + [h["docs"] for h in MANIFEST["host_files"]]
    for r in refs:
        found = list(REF_RE.finditer(r))
        assert found, r
        for m in found:
            assert int(m[1]) in tops, f"{r}: no '## {m[1]}.' in DEPLOY.md"
            if m[2]:
                assert (int(m[1]), int(m[2])) in subs, f"{r}: no '### {m[1]}.{m[2]}' in DEPLOY.md"
            if m[3]:
                assert any(covers(m, ident) for ident in titled), f"{r}: no '### {m[3]}…' in DEPLOY.md §{m[1]}"


# ---------------------------------------------------------------- the manifest itself

def test_steps_are_well_formed():
    ids = [s["id"] for s in MANIFEST["steps"]]
    assert len(ids) == len(set(ids))
    for s in MANIFEST["steps"]:
        for k in ("id", "work_order", "introduced_in", "description", "docs", "check"):
            assert isinstance(s.get(k), str) and s[k].strip(), (s.get("id"), k)
            assert "\t" not in s[k] and "\n" not in s[k], (s["id"], k)
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)+", s["id"]), s["id"]
        assert re.fullmatch(r"[A-Z]+-\d+", s["work_order"]), s["work_order"]
        assert s["id"].startswith(s["work_order"].lower().replace("-", "") + "-"), s["id"]
        assert date.fromisoformat(s["introduced_in"]).isoformat() == s["introduced_in"], s["id"]


def git_out(*args) -> str | None:
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, env={**os.environ, "TZ": "UTC"})
    return r.stdout.strip() if r.returncode == 0 else None


def test_introduced_in_is_not_in_the_future():
    """The date of the change that needs the step. (It was a commit until GEN-01: the published product starts a new
    history, in which those commits do not exist.)"""
    for s in MANIFEST["steps"]:
        assert date.fromisoformat(s["introduced_in"]) <= datetime.now(UTC).date(), s["id"]


@pytest.mark.skipif(git_out("rev-parse", "--git-dir") is None, reason="not a git checkout")
def test_introduced_in_is_not_after_the_commit_that_added_the_step():
    """A date after the step reached the history would call the step new forever."""
    for s in MANIFEST["steps"]:
        added = git_out("log", "--reverse", "--format=%cd", "--date=format-local:%Y-%m-%d", f'-S"id": "{s["id"]}"', "--",
                        "deploy/manual-steps.json")
        if added:   # not committed yet: the test above
            assert s["introduced_in"] <= added.splitlines()[0], s["id"]


def test_checks_use_only_known_helpers_and_listed_paths():
    helpers = set(re.findall(r"^([a-z_]+)\(\)", LIB, re.MULTILINE))
    paths = {p["path"] for p in MANIFEST["host_paths"]}
    for s in MANIFEST["steps"]:
        words = re.split(r"\s*(?:&&|\|\||!)\s*", s["check"])
        for w in words:
            if not w.strip():
                continue
            cmd = w.split()[0]
            assert cmd in helpers, f"{s['id']}: '{cmd}' is not a helper in scripts/deploy-lib.sh"
        for p in re.findall(r"path_ok (\S+)", s["check"]):
            assert p in paths, f"{s['id']}: {p} is not in host_paths"


def test_no_check_reads_a_secret():
    secrets = [p["path"] for p in MANIFEST["host_paths"] if p.get("secret")]
    assert {"/etc/overvisor/pve/token", "/etc/overvisor/pve/ops-token", "/etc/overvisor/oauth2/client_secret",
            "/etc/overvisor/oauth2/cookie_secret"} <= set(secrets)
    for s in MANIFEST["steps"]:
        for sec in secrets:
            for m in re.finditer(re.escape(sec) + r"(?=\s|$)", s["check"]):
                assert s["check"][:m.start()].endswith("path_ok "), f"{s['id']} names {sec} outside path_ok"
    # the helpers look at files by stat only
    assert re.search(r"\bstat -c", LIB) and not re.search(r"\b(cat|head|tail|less|dd|sha256sum|wc)\s", LIB)


def test_host_files_exist_and_steps_name_only_those():
    owned = {h["repo"] for h in MANIFEST["host_files"]}
    for h in MANIFEST["host_files"]:
        assert (ROOT / h["repo"]).is_file(), h["repo"]
        assert h["host"].startswith("/etc/"), h["host"]
    for s in MANIFEST["steps"]:
        if s.get("host_file"):
            assert s["host_file"] in owned, s["id"]


def test_host_paths_match_deploy_md():
    """The owners and modes DEPLOY.md lists (§4, §12.1, §13.2, §15.1)."""
    by = {p["path"]: p for p in MANIFEST["host_paths"]}
    assert by["/var/lib/overvisor/audit"]["owner"] == "10098:10098" and by["/var/lib/overvisor/audit"]["mode"] == "750"
    assert by["/var/lib/overvisor/state"]["owner"] == "10098:10098" and by["/var/lib/overvisor/state"]["mode"] == "750"
    for p in ("/etc/overvisor/pve/token", "/etc/overvisor/pve/ops-token"):
        assert (by[p]["owner"], by[p]["mode"]) == ("10098:10098", "400")
    for p in ("/etc/overvisor/oauth2/client_secret", "/etc/overvisor/oauth2/cookie_secret"):
        assert (by[p]["owner"], by[p]["mode"]) == ("65532:65532", "400")
    assert (by["/etc/overvisor/oauth2"]["owner"], by["/etc/overvisor/oauth2"]["mode"]) == ("65532:65532", "700")
    for path in by:
        assert path in DEPLOY_MD, f"{path} is not in DEPLOY.md"


def test_optional_host_paths():
    """The files of a backup server. They are a list of their own because the check of host_paths knows no "only when the
    variable is set": it would ask every installation for them. pbs_connection_ok reads this list."""
    by = {p["path"]: p for p in MANIFEST["optional_host_paths"]}
    one = "/etc/overvisor/pbs/<server-id>"
    assert {p: (e["type"], e["owner"], e["mode"]) for p, e in by.items()} == {
        "/etc/overvisor/pbs": ("directory", "0:0", "755"), one: ("directory", "0:0", "755"),
        f"{one}/cert.pem": ("regular file", "0:0", "444"), f"{one}/token": ("regular file", "10098:10098", "400")}
    assert [p for p, e in by.items() if e.get("secret")] == [f"{one}/token"]
    for path, e in by.items():
        assert (e["env"], e["unused_if"]) == ("OVERVISOR_PBS_SECRETS_DIR", "unset") and path in DEPLOY_MD
        assert path not in {p["path"] for p in MANIFEST["host_paths"]}


def test_the_backup_servers_directory_is_mounted_like_the_other_optional_ones():
    compose = (ROOT / "docker-compose.yml").read_text()
    api = compose[compose.index("\n  overvisor-api:"):]
    mount = lambda var, target: ("      - type: bind\n        source: ${%s:-/dev/null}\n        target: %s\n        read_only: true\n"
                                 "        bind:\n          create_host_path: false\n") % (var, target)
    assert mount("OVERVISOR_SIGNIN_EMAILS_DIR", "/etc/overvisor/signin") in api
    assert mount("OVERVISOR_PBS_SECRETS_DIR", "/run/secrets/pbs") in api
    assert compose.count("/run/secrets/pbs\n") == 1   # the API only
    assert "\n#OVERVISOR_PBS_SECRETS_DIR=/etc/overvisor/pbs\n" in (ROOT / ".env.example").read_text()


# ---------------------------------------------------------------- process guards (§4)

def test_deploy_md_redeploy_and_rollback_are_the_script():
    s = sections(DEPLOY_MD)
    assert "scripts/deploy.sh <ref>" in s[10] or "scripts/deploy.sh <" in s[10]
    assert "scripts/deploy.sh --rollback" in s[11]
    assert "only if the script itself is broken" in DEPLOY_MD
    # the manual commands live in the appendices, not in §10/§11's command blocks
    blocks = lambda text: "\n".join(re.findall(r"```bash\n(.*?)```", text, re.DOTALL))
    for n in (10, 11):
        for cmd in ("docker compose build", "docker image tag", "git checkout", "> /root/overvisor.prev_ref"):
            assert cmd not in blocks(s[n]), (n, cmd)


def test_contributing_asks_for_deploy_impact():
    readme = (ROOT / "CONTRIBUTING.md").read_text()
    assert "Deploy impact" in readme
    for word in ("none", "host files", "new secrets", "new dirs", "manual steps", "deploy/manual-steps.json"):
        assert word in readme, word
