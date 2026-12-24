#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""check_sanitized.py: fails if anything that would be published contains a deny-listed string.

    SANITIZE_DENYLIST=/path/to/denylist.txt scripts/check_sanitized.py [--root DIR] [--show] [BUILD_DIR…]

The deny list is NOT in this repository: it would leak what it protects. It is a text file with one case-insensitive
regular expression per line; empty lines and lines starting with # are skipped. scripts/denylist.example.txt shows the
format.

An IPv4 address is compared in every form that means the same address: dotted, zero-padded, octal, hexadecimal, short
(10.1310741) and one number (169082901). A name is also found inside snake_case and camelCase, which a word
boundary alone would miss.

Checked: the path and the content of every tracked file, and of every file in the BUILD_DIRs (a built bundle such as
dist/). gzip files are unpacked. In other binary files (images, fonts) only runs of readable text are searched, so a
picture must also be looked at by a person: the number of images is printed. In a deployment repository, paths listed in
scripts/product-exclude.txt are skipped, because they never go to the product repository.

Two exceptions are built in: a copyright line "Copyright <year> <name> and contributors" in NOTICE or LICENSE, and the
address of the public repository, HOME, exactly as written there. Your own go into a file next to the deny list, with
.allow added to its name ($SANITIZE_DENYLIST.allow), because an exception says as much about the list as the list
itself. One per line: a kind, a sha256 and a path. Lines starting with # are skipped:

    line <sha256 of one line, without its line end> src/vendor/acme/widget.js
    file <sha256 of the whole file> docs/reference/acme-manual.txt.gz

"line" allows that exact line in that file; "file" does not search that file while its content is unchanged.

A hit is printed as file:line and the deny list's line number, not the string itself, so that a log can be shared;
--show prints the text. Exit: 0 clean, 1 hits, 2 not checked (no deny list, or a bad one). Standard library only.
"""
from __future__ import annotations

import argparse
import fnmatch
import gzip
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = "SANITIZE_DENYLIST"
EXCLUDE_FILE = "scripts/product-exclude.txt"
COPYRIGHT = re.compile(r"^\s*Copyright (\(C\) )?\d{4}(-\d{4})? [^,;]+ and contributors\s*$")
HOME = "https://github.com/kenning-digital-studios/overvisor"   # its last part is the name in package.json
HOME_RE = re.compile(re.escape(HOME) + r"(?![\w-])")
COPYRIGHT_FILES = ("NOTICE", "LICENSE")
ALLOW = re.compile(r"(line|file)\s+([0-9a-f]{64})\s+(\S.*)")
IMAGES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico")
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", "dist", "dist-pve", "test-results"}
TEXT_RUN = re.compile(rb"[\x20-\x7e]{8,}")


NUM = r"(?:0[xX][0-9a-fA-F]+|[0-9]+)"
ADDRESS = re.compile(rf"(?<![\w.]){NUM}(?:\.{NUM}){{0,3}}(?![\w]|\.\w)")
WORD_EDGE = re.compile(r"_|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


class NotChecked(Exception):
    pass


def patterns(path: Path) -> list[tuple[int, re.Pattern]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        raise NotChecked(f"cannot read the deny list: {e.strerror}") from None
    out = []
    for n, line in enumerate(lines, 1):
        if line.strip() and not line.lstrip().startswith("#"):
            try:
                out.append((n, re.compile(line.strip(), re.I)))
            except re.error as e:
                raise NotChecked(f"deny list line {n} is not a regular expression: {e}") from None
    if not out:
        raise NotChecked("the deny list is empty")
    return out


def allowed(path: Path) -> set[tuple[str, str, str]]:
    """{(kind, path, sha256)} from the file next to the deny list; none if there is no such file."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return set()
    except OSError as e:
        raise NotChecked(f"cannot read the exceptions: {e.strerror}") from None
    out = set()
    for n, line in enumerate(lines, 1):
        if line.strip() and not line.lstrip().startswith("#"):
            m = ALLOW.fullmatch(line.strip())
            if not m:
                raise NotChecked(f"line {n} of the exceptions is not: line|file <sha256> <path>")
            out.add((m[1], m[3], m[2]))
    return out


def excluded(root: Path) -> list[str]:
    f = root / EXCLUDE_FILE
    if not f.is_file():
        return []
    return [x.strip() for x in f.read_text().splitlines() if x.strip() and not x.startswith("#")]


def is_excluded(name: str, rules: list[str]) -> bool:
    """A rule is a directory (ends with /), a file, or a glob."""
    return any(name.startswith(r) if r.endswith("/") else fnmatch.fnmatchcase(name, r) for r in rules)


def walk(top: Path, skip: set[str]) -> list[Path]:
    out = []
    for d, dirs, names in os.walk(top):
        dirs[:] = [x for x in dirs if x not in skip]
        out += [Path(d) / n for n in names]
    return out


def tree(root: Path) -> list[str]:
    if (root / ".git").exists():
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout.decode()
        names = [n for n in out.split("\0") if n and os.path.lexists(root / n)]
    else:
        names = [str(p.relative_to(root)) for p in walk(root, SKIP_DIRS)]
    rules = excluded(root)
    return sorted(n for n in names if not is_excluded(n, rules))


def lines_of(path: Path) -> list[str]:
    if path.is_symlink():
        return [os.readlink(path)]
    data = path.read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    if b"\0" in data[:8192]:
        return [m.group().decode("ascii") for m in TEXT_RUN.finditer(data)]
    return data.decode("utf-8", "replace").splitlines()


def _number(part: str, padded: bool) -> int | None:
    """One part of an address as inet_aton reads it; padded: a leading 0 is only padding, not octal."""
    try:
        if part[:2] in ("0x", "0X"):
            return int(part, 16)
        return int(part, 8 if len(part) > 1 and part[0] == "0" and not padded else 10)
    except ValueError:
        return None


def addresses(line: str) -> set[str]:
    """Every IPv4 address in the line that is not written in the normal dotted form, in the normal dotted form."""
    out = set()
    for m in ADDRESS.finditer(line):
        parts = m.group().split(".")
        for padded in (False, True):
            n = [_number(p, padded) for p in parts]
            if None in n or any(x > 255 for x in n[:-1]) or n[-1] >= 256 ** (5 - len(n)):
                continue
            value = sum(x << (8 * (3 - i)) for i, x in enumerate(n[:-1])) + n[-1]
            if value >= 1 << 24:   # 0.x.x.x is a small number, not an address
                out.add(".".join(str(value >> s & 255) for s in (24, 16, 8, 0)))
    return {a for a in out if a not in line}


def forms(line: str) -> list[str]:
    """What the patterns are compared with: the line, its words taken apart, and the addresses it hides."""
    return [line, WORD_EDGE.sub(" ", line), *sorted(addresses(line))]


def scan(label: str, path: Path, pats: list, allow: set = frozenset()) -> list[tuple[str, int, int, str]]:
    """[(file, line, deny-list line, text)]; line 0 is the path itself."""
    hits = [(label, 0, n, label) for n, p in pats if any(p.search(f) for f in forms(label))]
    kinds = {k for k, name, _ in allow if name == label}
    if "file" in kinds and ("file", label, hashlib.sha256(path.read_bytes()).hexdigest()) in allow:
        return hits
    for i, line in enumerate(lines_of(path), 1):
        if label in COPYRIGHT_FILES and COPYRIGHT.match(line):
            continue
        if "line" in kinds and ("line", label, hashlib.sha256(line.encode()).hexdigest()) in allow:
            continue
        line = HOME_RE.sub("<home>", line)
        texts = forms(line)
        for n, p in pats:
            m = next(filter(None, map(p.search, texts)), None)
            if m:
                hits.append((label, i, n, m.group()))
    return hits


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="leak check; the deny list's path is in $" + ENV)
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--show", action="store_true", help="print the matching text (do not share that output)")
    ap.add_argument("builds", nargs="*", type=Path)
    a = ap.parse_args(argv)
    try:
        if not os.environ.get(ENV):
            raise NotChecked(f"{ENV} is not set (the path of the deny list)")
        pats = patterns(Path(os.environ[ENV]))
        allow = allowed(Path(os.environ[ENV] + ".allow"))
        for b in a.builds:
            if not b.is_dir():
                raise NotChecked(f"no such build directory: {b}")
    except NotChecked as e:
        print(f"check_sanitized: NOT CHECKED: {e}", file=sys.stderr)
        return 2
    todo = [(n, a.root / n) for n in tree(a.root)]
    todo += [(str(p), p) for b in a.builds for p in sorted(walk(b, set()))]
    hits = [h for label, path in todo for h in scan(label, path, pats, allow)]
    for label, line, n, text in hits:
        where = f"{label}:{line}" if line else f"{label} (its name)"
        print(f"{where}: deny list line {n}" + (f": {text}" if a.show else ""))
    images = sum(1 for n, _ in todo if n.lower().endswith(IMAGES))
    print(f"check_sanitized: {len(hits)} hit(s) in {len({h[0] for h in hits})} of {len(todo)} files; "
          f"{images} image(s) to check by eye")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
