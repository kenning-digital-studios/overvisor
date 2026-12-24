#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""rename.py: give the product another name, everywhere, in this checkout.

    scripts/rename.py <newname>                      list what would change
    scripts/rename.py <newname> --apply              change it (needs a clean git checkout); then run every test
    … --old <name>                                   the present name (default: "name" in package.json)
    … --force                                        also when the new name is in the files already
    … --paths <git pathspec>…                        only these files

A name is one lower-case word: a letter, then 2 to 19 letters or digits. The one setting is "name" in package.json; this
script changes it and everything that must follow it, in file contents and file names:
  name  identifiers: containers, images, paths on the host, users and tokens in Proxmox, addresses
  NAME  settings (NAME_PUBLIC_HOST)
  Name  what people read, and parts of longer identifiers (NameOps, X-Name-Intent). "name" alone in a sentence of a
        document or a message becomes Name too, and so does the default display name
Not touched: licence texts, vendored and reference files, and a deployment's own documents. Pictures must be made
again. A new name that the files use already is refused: after a second rename its other uses would change too. An installation under the old name is not moved. Run it again with another name to change it back or further.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = ("docs/reference/", "src/vendor/", "LICENSE")   # and the docs/ rules of EXCLUDE
EXCLUDE = "scripts/product-exclude.txt"                # only in a deployment repository: what is not in the product
NAME_RE = r"[a-z][a-z0-9]{2,19}"
PROSE = ("src/", "e2e/", "api/app/", "api/tests/test_", "fixtures/", "index.html")   # messages; elsewhere only .md
SHELL = re.compile(r"^api/tests/test_(deploy|pester|smoke|token)")   # these quote commands
DISPLAY_NAME = re.compile(r"(^|/)site(\.example|_minimal)?\.(js|py|json)$")  # files with the default display name
COMMAND = re.compile(r"\b(docker|compose|systemctl|journalctl|container|service|user|role)\b", re.I)


class Renamer:
    def __init__(self, old: str, new: str):
        self.old, self.new = old, new
        self.any = re.compile(rf"[A-Za-z0-9_./@!-]*{old}[A-Za-z0-9_./@!-]*", re.I)
        self.word = re.compile(rf"(?:(?<=[\s(>\"'“‘*\[])|^){old}(?=$|[\s,;)<\"”’*\]?]|'s\b|'|\$/|[.!](?:$|[\s\"'<)*]))")

    def plain(self, text: str) -> str:
        o, n = self.old, self.new
        return text.replace(o, n).replace(o.upper(), n.upper()).replace(o.capitalize(), n.capitalize())

    def prose(self, line: str) -> str:
        """The name alone in a sentence → Name. In quotes of its own it is an identifier."""
        def one(m: re.Match) -> str:
            before, after = line[:m.start()][-1:], line[m.end():][:1]
            quoted = before in "\"'" and after == before and before != ""
            return m.group() if quoted else self.new.capitalize()
        return self.word.sub(one, line)

    def file(self, name: str, text: str) -> str:
        if DISPLAY_NAME.search(name):
            text = re.sub(rf"""((?:\bname|["']name["'])\s*(?::\s*str\s*=|[:=]|,)\s*["']){self.old}(["'])""",
                          lambda m: m[1] + self.new.capitalize() + m[2], text)
        if name.startswith("e2e/"):   # the shown name
            text = re.sub(rf"""(\bto(?:Have|Contain)T(?:itle|ext)\((?:["']|/\^?)){self.old}(?=["' ])""",
                          lambda m: m[1] + self.new.capitalize(), text)
        if name.endswith(".md"):
            out, code = [], False
            for line in text.split("\n"):
                if "│" in line:   # a drawing: keep the width
                    line = re.sub(rf"({self.old}[\w-]*)( *)", lambda m: self.new + m[1][len(self.old):] + " " * max(
                        min(len(m[2]), 1), len(m[2]) + len(self.old) - len(self.new)), line)
                if line.lstrip().startswith("```"):
                    code = not code
                elif not code:   # every second part is inside backticks
                    parts = line.split("`")
                    line = "`".join(p if i % 2 else self.prose(p) for i, p in enumerate(parts))
                out.append(line)
            text = "\n".join(out)
        elif name.startswith(PROSE) and not SHELL.match(name):
            text = "\n".join(x if COMMAND.search(x) else self.prose(x) for x in text.split("\n"))
        return self.plain(text)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="rename the product")
    ap.add_argument("new")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--old")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--paths", nargs="+", default=[])
    ap.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    old = a.old or json.loads((a.root / "package.json").read_text())["name"]
    for n in (old, a.new):
        if not re.fullmatch(NAME_RE, n):
            ap.error(f"{n!r} is not one lower-case word of 3 to 20 letters and digits")
    if old == a.new:
        ap.error(f"the name is {old} already")
    ren = Renamer(old, a.new)

    def git(*args: str) -> str:
        r = subprocess.run(["git", "-C", str(a.root), *args], capture_output=True, text=True)
        if r.returncode and not (args[0] == "grep" and r.returncode == 1):   # grep: 1 is "nothing found"
            raise SystemExit(f"rename: git {args[0]}: {r.stderr.strip()}")
        return r.stdout
    if a.apply and git("status", "--porcelain", "--untracked-files=no").strip():
        print("rename: the checkout has uncommitted changes", file=sys.stderr)
        return 1
    f = a.root / EXCLUDE
    own = [x.strip() for x in f.read_text().splitlines() if x.startswith("docs/")] if f.is_file() else []
    taken = [n for n in git("grep", "-il", "-F", "-e", a.new, "--", *(a.paths or ["."])).splitlines()
             if not n.startswith((*SKIP, *own))]
    if taken and not a.force:
        print(f"rename: {a.new} is in {len(taken)} of these files already ({', '.join(taken[:5])}). Renaming again later would "
              "change those places too. Take another name, or --force.", file=sys.stderr)
        return 1
    words, files, moves, odd = Counter(), 0, [], []
    for name in git("ls-files", "-z", "--", *a.paths).split("\0"):
        p = a.root / name
        if not name or name.startswith((*SKIP, *own)) or p.is_symlink() or not p.is_file():
            continue
        if ren.plain(name) != name:
            moves.append((name, ren.plain(name)))
        try:
            text = p.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            continue   # a picture
        words.update(ren.any.findall(text))
        new = ren.file(name, text)
        if new != text:
            files += 1
            if a.apply:
                p.write_bytes(new.encode("utf-8"))
        odd += [f"{name}: {w}" for w in ren.any.findall(new)]
    for o, n in moves:
        print(f"file  {o} -> {n}")
        if a.apply:
            os.makedirs((a.root / n).parent, exist_ok=True)
            git("mv", o, n)
    if not a.apply:
        for w, n in words.most_common():
            print(f"{n:5}  {w} -> {ren.plain(w)}")
    for x in odd:
        print(f"NOT renamed (another spelling): {x}")
    print(f"rename {old} -> {a.new}: {sum(words.values())} places in {files} files, {len(moves)} file names"
          + ("" if a.apply else "; nothing changed (--apply)"))
    return 1 if odd else 0


if __name__ == "__main__":
    sys.exit(main())
