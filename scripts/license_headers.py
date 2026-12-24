#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""license_headers.py: SPDX licence headers on every source file we wrote, from one setting.

    scripts/license_headers.py                   check: list the files without the right header, exit 1 if there are any
    scripts/license_headers.py --apply [PATH…]   write the header (all files, or only those under PATH)

The setting is scripts/license.json:
    license   the SPDX id. Change it and run --apply: every header is rewritten.
    derived   {path: notice}: files derived from someone else's code. The notice follows the SPDX line.
    pending   path prefixes still to do. The check skips files under them, and fails when every file under a prefix is
              right, so that a finished prefix is taken off the list. Empty means everything is checked.

Files that are not ours keep their own headers and are never touched (EXCLUDE). Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = "scripts/license.json"
STYLE = {".py": "#", ".ps1": "#", ".sh": "#", ".conf": "#", ".pl": "#", ".pm": "#", ".service": "#",
         ".js": "//", ".jsx": "//", ".mjs": "//", ".css": "/*"}
EXCLUDE = ("src/vendor/", "docs/reference/", "node_modules/", "tierguard/sim/scenarios/", "dist", "api/.venv/")
SPDX = "SPDX-License-Identifier:"
# Lines that must stay above the header: a shebang, a coding line, PowerShell's #Requires.
KEEP_FIRST = re.compile(r"^(#!|#.*coding[:=]|#Requires\b)", re.I)


def files(root: Path) -> list[str]:
    """Tracked files, or every file in a tree without git (an export)."""
    if (root / ".git").exists():
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True).stdout.decode()
        names = [n for n in out.split("\0") if n]
    else:
        names = [str(p.relative_to(root)) for p in root.rglob("*")]
    return sorted(n for n in set(names) if Path(n).suffix in STYLE and not n.startswith(EXCLUDE)
                  and (root / n).is_file() and not (root / n).is_symlink())


def header(cfg: dict, name: str) -> list[str]:
    text = [f"{SPDX} {cfg['license']}", *(cfg["derived"][name].split("\n") if name in cfg["derived"] else [])]
    mark = STYLE[Path(name).suffix]
    if mark == "/*":
        return [f"/* {t} */" for t in text]
    # PowerShell reads the help block below as help only when an empty line separates it from other comments
    return [f"{mark} {t}" for t in text] + ([""] if name.endswith(".ps1") else [])


def split(name: str, lines: list[str]) -> tuple[int, int]:
    """(where the header goes, where an existing header block ends). No header: both are the same."""
    at = 0
    while at < len(lines) and KEEP_FIRST.match(lines[at]):
        at += 1
    if at >= len(lines) or SPDX not in lines[at]:
        return at, at
    end = at + 1
    if end < len(lines) and "Derived " in lines[end]:  # a derived notice runs to its "Modified:" line
        while end < len(lines) and "Modified: " not in lines[end - 1]:
            end += 1
    if name.endswith(".ps1") and end < len(lines) and not lines[end].strip():
        end += 1
    return at, end


def right(cfg: dict, name: str, text: str) -> bool:
    lines = text.splitlines()
    at, end = split(name, lines)
    return lines[at:end] == header(cfg, name)


def apply(cfg: dict, name: str, text: str) -> str:
    eol = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(eol)
    at, end = split(name, lines)
    return eol.join(lines[:at] + header(cfg, name) + lines[end:])


def under(name: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return name == prefix or name.startswith(prefix + "/")


def check(root: Path, cfg: dict) -> list[str]:
    problems, still = [], set()
    for name in files(root):
        text = (root / name).read_bytes().decode("utf-8")
        if right(cfg, name, text):
            continue
        waiting = [p for p in cfg.get("pending", []) if under(name, p)]
        if waiting:
            still.update(waiting)
        else:
            problems.append(f"{name}: no '{SPDX} {cfg['license']}' header, or not the expected one")
    problems += [f"{CONFIG}: pending '{p}' is no longer needed: remove it"
                 for p in cfg.get("pending", []) if p not in still]
    problems += [f"{CONFIG}: derived '{p}' does not exist" for p in cfg["derived"] if not (root / p).is_file()]
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SPDX licence headers (setting: scripts/license.json)")
    ap.add_argument("--apply", action="store_true", help="write the headers instead of checking them")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("paths", nargs="*", help="with --apply: only files under these paths")
    a = ap.parse_args(argv)
    if a.paths and not a.apply:
        ap.error("paths are for --apply; the check always looks at every file")
    cfg = json.loads((a.root / CONFIG).read_text())
    if a.apply:
        n = 0
        for name in files(a.root):
            if a.paths and not any(under(name, p) for p in a.paths):
                continue
            path = a.root / name
            old = path.read_bytes().decode("utf-8")
            new = apply(cfg, name, old)
            if new != old:
                path.write_bytes(new.encode("utf-8"))
                n += 1
        print(f"license_headers: {n} file(s) changed")
        return 0
    problems = check(a.root, cfg)
    print("\n".join(problems) or f"license_headers: {len(files(a.root))} files, no problem "
          f"({len(cfg.get('pending', []))} path(s) pending)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
