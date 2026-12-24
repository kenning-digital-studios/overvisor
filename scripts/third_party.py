#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""third_party.py: the third-party software list and the SBOMs, from the lock files and the installed packages.

    scripts/third_party.py            write THIRD_PARTY_LICENSES.md, sbom/web.cdx.json and sbom/api.cdx.json
    scripts/third_party.py --check    write nothing; exit 1 if one of them is out of date or a licence is not compatible
    scripts/third_party.py --os       first read the packages of the two pinned base images (docker run, no network) into
                                      sbom/os-packages.json. Run it after changing a FROM line.

Needs `npm ci` (node_modules/) and the API's Python environment (--python, default api/.venv/bin/python) with
api/requirements.txt installed: licence names and texts come from the packages themselves. It lists what is shipped:
runtime dependencies, vendored code and base images. Development tools (vite, playwright, pytest, …) are not shipped.
The SBOMs (CycloneDX 1.6) hold no date, so the same input always gives the same files. Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCT_LICENSE = json.loads((ROOT / "scripts" / "license.json").read_text())["license"]
# Licences whose code may be combined into an AGPL-3.0-or-later work.
COMPATIBLE = {"MIT", "MIT-0", "ISC", "0BSD", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "MPL-2.0", "PSF-2.0",
              "OFL-1.1", "Zlib", "Unlicense", "CC0-1.0", "BlueOak-1.0.0", "LGPL-3.0-or-later", "GPL-3.0-or-later",
              "AGPL-3.0-or-later"}
# Older Python packages name their licence only in words.
WORDS = {"MIT License": "MIT", "BSD License": "BSD-3-Clause", "Apache Software License": "Apache-2.0",
         "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0"}
TEXT = re.compile(r"^(licen[cs]e|copying|notice|authors)", re.I)
VENDORED = [
    {"name": "@novnc/novnc", "version": "1.7.0", "license": "MPL-2.0", "eco": "npm", "url": "https://github.com/novnc/noVNC",
     "path": "src/vendor/novnc", "texts": ["src/vendor/novnc/LICENSE.txt", "src/vendor/novnc/AUTHORS", "LICENSES/MPL-2.0.txt"],
     "note": "vendored in `src/vendor/novnc/`; one file changed: `core/util/browser.js`. `core/crypto/des.js` has its "
             "own permissive notices, in the file"},
    {"name": "pako", "version": "1.0.3", "license": "MIT", "eco": "npm", "url": "https://github.com/nodeca/pako",
     "path": "src/vendor/novnc/vendor/pako", "texts": ["src/vendor/novnc/vendor/pako/LICENSE"],
     "note": "vendored with noVNC, as converted by the noVNC project"},
]
PROBE = r"""
import importlib.metadata as m, json, sys
out = []
for name in json.load(sys.stdin):
    d = m.distribution(name); md = d.metadata
    files = [f for f in d.files or [] if '.dist-info/' in str(f)]
    out.append({'name': md['Name'], 'version': d.version, 'expr': md.get('License-Expression'), 'lic': md.get('License'),
                'cls': [c.split(' :: ')[-1] for c in md.get_all('Classifier') or [] if c.startswith('License ::')],
                'urls': (md.get_all('Project-URL') or []) + ['Homepage, ' + (md.get('Home-page') or '')],
                'texts': [[f.name, f.locate().read_text(encoding='utf-8', errors='replace')] for f in files]})
json.dump(out, sys.stdout)
"""


def compatible(expr: str) -> bool:
    """An SPDX expression with AND / OR and parentheses. Anything unknown is not compatible."""
    toks = re.findall(r"\(|\)|[^\s()]+", expr or "")
    pos = 0

    def atom():
        nonlocal pos
        t = toks[pos] if pos < len(toks) else ""
        pos += 1
        if t == "(":
            v = either()
            pos += 1
            return v
        return t in COMPATIBLE

    def both():
        nonlocal pos
        v = atom()
        while pos < len(toks) and toks[pos] == "AND":
            pos += 1
            v = atom() and v
        return v

    def either():
        nonlocal pos
        v = both()
        while pos < len(toks) and toks[pos] == "OR":
            pos += 1
            v = both() or v
        return v
    return bool(toks) and either() and pos == len(toks)


def npm(root: Path) -> list[dict]:
    out = {}
    for key, p in json.loads((root / "package-lock.json").read_text())["packages"].items():
        if not key or p.get("dev") or p.get("devOptional"):
            continue
        name, d = key.split("node_modules/")[-1], root / key
        installed = json.loads((d / "package.json").read_text())
        if installed["version"] != p["version"]:
            sys.exit(f"third_party: {name} {installed['version']} is installed, the lock file says {p['version']}: run npm ci")
        repo = installed.get("repository")
        url = (repo.get("url") if isinstance(repo, dict) else repo) or installed.get("homepage") or ""
        algo, _, digest = p.get("integrity", "").partition("-")
        out[name, p["version"]] = {
            "name": name, "version": p["version"], "license": p.get("license") or installed.get("license") or "unknown",
            "eco": "npm", "url": tidy(url), "note": "",
            "hash": ("SHA-512", base64.b64decode(digest).hex()) if algo == "sha512" else None,
            "texts": [(f.name, f.read_text(encoding="utf-8", errors="replace")) for f in sorted(d.iterdir())
                      if f.is_file() and TEXT.match(f.name)]}
    return sorted(out.values(), key=lambda x: (x["name"], x["version"]))


def tidy(url: str) -> str:
    url = re.sub(r"^(git\+|git:)", lambda m: "" if m[1] == "git+" else "https:", url.strip())
    url = re.sub(r"^(ssh://git@|git@)github\.com[:/]", "https://github.com/", url)
    url = re.sub(r"\.git$", "", url)
    return f"https://github.com/{url}" if re.fullmatch(r"[\w.-]+/[\w.-]+", url) else url


def python(root: Path, exe: str) -> list[dict]:
    want = dict(re.findall(r"^([A-Za-z0-9._-]+)==(\S+)", (root / "api" / "requirements.txt").read_text(), re.M))
    r = subprocess.run([exe, "-c", PROBE], input=json.dumps(sorted(want)), capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"third_party: {exe} lacks a package of api/requirements.txt:\n{r.stderr[-500:]}")
    out = []
    for d, name in zip(json.loads(r.stdout), sorted(want)):
        if d["version"] != want[name]:
            sys.exit(f"third_party: {name} {d['version']} is installed, api/requirements.txt says {want[name]}")
        lic = d["expr"] or next((WORDS[c] for c in d["cls"] if c in WORDS), None) or d["lic"] or "unknown"
        urls = {k.strip().lower(): v.strip() for k, _, v in (u.partition(",") for u in d["urls"])}
        url = next((urls[k] for k in ("source", "source code", "repository", "github", "homepage") if urls.get(k)), "")
        out.append({"name": name, "version": d["version"], "license": lic, "eco": "pypi", "url": tidy(url), "note": "",
                    "hash": None, "texts": sorted((n, t) for n, t in d["texts"] if TEXT.match(n))})
    return out


def images(root: Path) -> dict[str, dict]:
    """The final FROM of each Dockerfile: the base image the shipped image starts from."""
    out = {}
    for key, f in (("web", "Dockerfile"), ("api", "api/Dockerfile")):
        ref = re.findall(r"^FROM (\S+)", (root / f).read_text(), re.M)[-1]
        name, digest = ref.split("@")
        out[key] = {"ref": ref, "name": name.split(":")[0], "version": name.split(":")[1], "digest": digest}
    return out


def read_os(root: Path) -> None:
    script = ("if command -v apk >/dev/null; then echo apk; cat /lib/apk/db/installed; else echo deb; "
              "dpkg-query -W -f '${Package}\\t${Version}\\n'; fi")
    out = {}
    for key, im in images(root).items():
        text = subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "65534", "--entrypoint", "/bin/sh",
                               im["ref"], "-c", script], capture_output=True, text=True, check=True).stdout
        kind, _, body = text.partition("\n")
        if kind == "apk":
            recs = [dict(x.split(":", 1) for x in r.split("\n") if re.match(r"[PVL]:", x)) for r in body.split("\n\n")]
            pk = [{"name": r["P"], "version": r["V"], "license": r.get("L", "")} for r in recs if "P" in r]
        else:
            pk = [dict(zip(("name", "version"), x.split("\t"))) for x in body.splitlines()]
        out[key] = {"image": im["ref"], "type": kind, "packages": sorted(pk, key=lambda p: p["name"])}
    (root / "sbom" / "os-packages.json").write_text(json.dumps(out, indent=1) + "\n")


def component(p: dict) -> dict:
    purl = (f"pkg:npm/{p['name'].replace('@', '%40')}@{p['version']}" if p["eco"] == "npm"
            else f"pkg:pypi/{p['name']}@{p['version']}")
    lic = p["license"]
    c = {"type": "library", "bom-ref": purl, "name": p["name"], "version": p["version"],
         "licenses": [{"expression": lic}] if " " in lic else [{"license": {"id": lic}}], "purl": purl}
    if p.get("hash"):
        c["hashes"] = [{"alg": p["hash"][0], "content": p["hash"][1]}]
    if p["url"].startswith("https://"):
        c["externalReferences"] = [{"type": "website", "url": p["url"]}]
    if p.get("path"):
        c["evidence"] = {"occurrences": [{"location": p["path"]}]}
    return c


def sbom(name: str, image: dict, parts: list[dict], os_part: dict) -> str:
    comps = [component(p) for p in parts]
    comps.append({"type": "container", "bom-ref": f"image:{image['name']}", "name": image["name"],
                  "version": image["version"],
                  "hashes": [{"alg": "SHA-256", "content": image["digest"].split(":")[1]}]})
    distro = {"apk": "apk/alpine", "deb": "deb/debian"}[os_part["type"]]
    for p in os_part["packages"]:
        purl = f"pkg:{distro}/{p['name'].replace('+', '%2B')}@{p['version'].replace('+', '%2B').replace(':', '%3A')}"
        c = {"type": "library", "bom-ref": purl, "name": p["name"], "version": p["version"], "purl": purl}
        if p.get("license"):
            c["licenses"] = [{"license": {"name": p["license"]}}]
        comps.append(c)
    body = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "container", "bom-ref": name, "name": name,
                                       "licenses": [{"license": {"id": PRODUCT_LICENSE}}]},
                         "properties": [{"name": "note", "value": "OS packages are those of the pinned base image; the "
                                         "build also installs the distribution's updates"}]},
            "components": comps}
    serial = uuid.uuid5(uuid.NAMESPACE_URL, hashlib.sha256(json.dumps(body).encode()).hexdigest())
    return json.dumps({**{k: body[k] for k in ("bomFormat", "specVersion")}, "serialNumber": f"urn:uuid:{serial}",
                       **{k: body[k] for k in ("version", "metadata", "components")}}, indent=1, ensure_ascii=False) + "\n"


def table(parts: list[dict]) -> list[str]:
    rows = ["| Package | Version | Licence | Compatible | Source |", "|---|---|---|---|---|"]
    return rows + [f"| {p['name']} | {p['version']} | {p['license']} | {'yes' if compatible(p['license']) else '**NO**'} "
                   f"| {p['url'] or 'not given'} |" for p in parts]


def document(web: list[dict], api: list[dict], vend: list[dict], ims: dict, osp: dict) -> str:
    out = ["# Third-party licences", "",
           "Written by `scripts/third_party.py`. Do not edit it by hand.", "",
           f"This project is {PRODUCT_LICENSE}. The software below is shipped with it and keeps its own licence. "
           "\"Compatible\" means that the licence allows combining it into an AGPL-3.0-or-later work. Code derived from "
           "Proxmox software is listed in `NOTICE`.", "",
           "## In the web app", "", *table(web), "",
           "## Vendored in this repository", "", *table(vend), "", *[f"- **{p['name']}**: {p['note']}." for p in vend], "",
           "## In the API", "", *table(api), "",
           "## Base images", "",
           "The images are built on these. Their operating system packages are separate programs with their own licences, "
           "some of them GPL; `sbom/` lists them. Whoever distributes a built image must also meet those licences.", "",
           "| Image | Base | Packages |", "|---|---|---|",
           *[f"| {k} | `{ims[k]['ref']}` | {len(osp[k]['packages'])} ({osp[k]['type']}) |" for k in ("web", "api")], "",
           "## Licence texts", ""]
    seen: dict[str, list[str]] = {}
    for p in web + vend + api:
        if not p["texts"]:
            out += [f"- {p['name']} {p['version']} ({p['license']}): the package contains no licence file."]
        for name, text in p["texts"]:
            body = "\n".join(x.rstrip() for x in text.replace("\r\n", "\n").replace("\f", "").strip("\n").split("\n"))
            seen.setdefault(body, []).append(f"{p['name']} {p['version']} ({name})")
    for body, users in seen.items():
        fence = "`" * max(3, 1 + max((len(m) for m in re.findall(r"`+", body)), default=0))
        out += ["", "### " + ", ".join(users), "", fence + "text", body, fence]
    return "\n".join(out) + "\n"


def build(root: Path, exe: str) -> tuple[dict[str, str], list[str]]:
    vend = [{**v, "hash": None, "texts": [(Path(t).name, (root / t).read_text(encoding="utf-8")) for t in v["texts"]]}
            for v in VENDORED]
    web, api, ims = npm(root), python(root, exe), images(root)
    osp = json.loads((root / "sbom" / "os-packages.json").read_text())
    problems = [f"{p['name']} {p['version']}: licence '{p['license']}' is not known to be compatible"
                for p in web + vend + api if not compatible(p["license"])]
    problems += [f"sbom/os-packages.json is for another {k} base image: run scripts/third_party.py --os"
                 for k in ims if osp[k]["image"] != ims[k]["ref"]]
    return {"THIRD_PARTY_LICENSES.md": document(web, api, vend, ims, osp),
            "sbom/web.cdx.json": sbom("web", ims["web"], web + vend, osp["web"]),
            "sbom/api.cdx.json": sbom("api", ims["api"], api, osp["api"])}, problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="third-party licence list and SBOMs")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--os", action="store_true")
    ap.add_argument("--python", default=str(ROOT / "api" / ".venv" / "bin" / "python"))
    a = ap.parse_args(argv)
    if a.os:
        read_os(ROOT)
    docs, problems = build(ROOT, a.python)
    for name, text in docs.items():
        f = ROOT / name
        if not a.check:
            f.write_text(text, encoding="utf-8")
        elif not f.is_file() or f.read_text(encoding="utf-8") != text:
            problems.append(f"{name} is out of date: run scripts/third_party.py")
    print("\n".join(problems) or f"third_party: {'up to date' if a.check else 'written'}, every licence is compatible")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
