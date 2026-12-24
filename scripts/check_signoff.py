#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""check_signoff.py RANGE: every commit in RANGE (e.g. main..HEAD) carries a DCO sign-off by its author.

A sign-off is a line "Signed-off-by: Name <email>" at the end of the message, with the author's email (CONTRIBUTING.md).
Merge commits are skipped. Exit: 0 all signed, 1 some are not, 2 the range cannot be read. Standard library only.
"""
from __future__ import annotations

import subprocess
import sys


def unsigned(rng: str, cwd=None) -> list[str]:
    out = subprocess.run(["git", "log", "--no-merges", "-z",
                          "--format=%h%x1f%s%x1f%ae%x1f%(trailers:key=Signed-off-by,valueonly,unfold)", rng, "--"],
                         capture_output=True, text=True, check=True, cwd=cwd).stdout
    bad = []
    for rec in filter(None, out.split("\0")):
        sha, subject, email, trailers = rec.split("\x1f", 3)
        if f"<{email.lower()}>" not in trailers.lower():
            bad.append(f"{sha} {subject}")
    return bad


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        sys.exit("usage: check_signoff.py RANGE   (e.g. main..HEAD)")
    try:
        missing = unsigned(sys.argv[1])
    except subprocess.CalledProcessError as e:
        print(e.stderr.strip(), file=sys.stderr)
        sys.exit(2)
    print("\n".join(f"no sign-off by the author: {m}" for m in missing) or "check_signoff: every commit is signed off")
    sys.exit(1 if missing else 0)
