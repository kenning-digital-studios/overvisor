# SPDX-License-Identifier: AGPL-3.0-or-later
"""The one redaction rule (LIVE-01): drop every key whose name looks like a credential, at any depth.

Applied to every payload the API returns (VM config, status, storage config, node status, resources, ...), so nothing
depends on knowing which call can carry which secret. Public SSH keys (`sshkeys`) and the console `keyboard` layout
match the pattern by name only and are kept.
"""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY = re.compile(r"(password|passwd|secret|token|key|cipassword)", re.IGNORECASE)
KEEP_KEYS = frozenset({"keyboard", "sshkeys"})


def is_sensitive(key: str) -> bool:
    return bool(SENSITIVE_KEY.search(key)) and key.lower() not in KEEP_KEYS


def redact(value: Any) -> Any:
    """A copy of `value` with every sensitive key removed from every dict, however deeply nested."""
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items() if not (isinstance(k, str) and is_sensitive(k))}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


# ---- NET-01: /etc/network/interfaces, as text ----

CUT = "<redacted>"
HUNK = re.compile(r"@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")
# Lines whose value is a name, a number or an address, never a secret: an interface may be called "keybr0".
PLAIN_LINE = re.compile(r"\s*(?:iface|auto|allow-[\w-]+|no-auto-down|no-scripts|source|source-directory|address|netmask|broadcast|gateway|mtu|hwaddress|slaves|"
                        r"bridge[-_][\w-]+|bond[-_][\w-]+|vlan[-_][\w-]+|ovs_(?!options|extra)\w+)(?:\s|\Z)", re.IGNORECASE)
SECRET_WORD = re.compile(r"[\w-]*(?:passw|passphrase|pwd|secret|token|key|psk|credential|authorization|bearer)[\w-]*|(?<![\w-])(?:[\w-]*[_-])?(?:pass|pw)(?![\w-])", re.IGNORECASE)
# In a comment a word like "key" is often no secret, so only what follows "=" or ":" is cut; after "password", and after a name with a hyphen or an underscore, as an
# option that is switched off has it ("wpa-psk"), everything is.
IN_COMMENT = re.compile(rf"(?<![\w-])(?=[^\W_]+[_-]\w)(?:{SECRET_WORD.pattern})|(?:{SECRET_WORD.pattern})\s*[:=]|[\w-]*(?:passw|passphrase)[\w-]*", re.IGNORECASE)
IN_URL = re.compile(r"(://)\S+@")
# A line that runs a command, also one that is commented out. No list of words finds every secret in a command, so only its name is shown.
# "#up" and "#down" may also be words ("#Up since May"): there it is a command when it has an option or a sign that commands have.
COMMAND = re.compile(r"(\s*(?:(?:pre-|post-)?(?:up|down)|#[#\s]*(?:pre|post)-(?:up|down)|#[#\s]*(?:up|down)(?=.*(?:\s-|[:@=/]|\\\s*\Z)))(?:\s+|(?=\\\s*\Z)))(\S+)(.*)",
                     re.IGNORECASE | re.DOTALL)
# What a line of a paragraph begins with. The first line of a piece of a diff may be the rest of a command that began above it.
OPTION = re.compile(r"\s*(?:#|\Z|(?:up|down|metric|scope|media|hostname|client|clientid|leasetime|vendor|provider|accept_ra|autoconf|privext|dad-[a-z]+|[a-z]+[_-][\w-]+)\s+\S)", re.IGNORECASE)


def redact_text(text: str) -> str:
    """The lines of an interfaces file or of a diff of it, one for one. Of a line that runs a command only the command's name is left, and not even that when
    it has "=", ":" or "@" in it; nothing of a line on which it goes on. Elsewhere what follows a word that looks like a credential is cut to the end of the line,
    and so is a user and password in an address. In a comment only what follows "=" or ":" after such a word, or anything after "password" or after such a word
    with a hyphen: "Key uplink" stays."""
    out = []
    goes_on = {"-": False, "+": False}  # on each side: does this line belong to a command, or to a value that was cut, on the line before?
    begins = {"-": False, "+": False}  # on each side: is this the first line of a piece?
    for line in text.split("\n"):
        if HUNK.match(line):
            goes_on, begins = dict.fromkeys(goes_on, False), dict.fromkeys(begins, True)
            out.append(line)
            continue
        mark, body = (line[:1], line[1:]) if line[:1] in ("+", "-", " ") else ("", line)
        sides = mark if mark in ("+", "-") and mark else "-+"
        shown = _line(body)
        rest = any(begins[s] for s in sides) and not (PLAIN_LINE.match(body) or OPTION.match(body))
        if (rest or any(goes_on[s] for s in sides)) and body.strip():
            shown = f"{re.match(r'\s*#*\s*', body)[0]}{CUT}"
        for s in sides:
            goes_on[s] = (shown != body or bool(COMMAND.fullmatch(body))) and body.rstrip().endswith("\\")
            begins[s] = False
        out.append(mark + shown)
    return "\n".join(out)


def _line(body: str) -> str:
    if m := COMMAND.fullmatch(body):
        name = CUT if re.search(r"[=:@]", m[2]) else m[2]
        return f"{m[1]}{name}{f' {CUT}' if m[3].strip() and name != CUT else ''}"
    if not PLAIN_LINE.match(body):
        m = (IN_COMMENT if body.lstrip().startswith("#") else SECRET_WORD).search(body)
        if m and body[m.end():].strip():
            gap = re.match(r"[\s:=\"']*", body[m.end():])[0]
            body = f"{body[:m.end()]}{gap or ('' if body[m.end() - 1] in ':=' else ' ')}{CUT}"
    return IN_URL.sub(rf"\1{CUT}@", body)
