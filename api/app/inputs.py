# SPDX-License-Identifier: AGPL-3.0-or-later
"""The one set of rules for input strings, SSH public keys and cloud-init values (PROV-01 review M1, VM-01 review M2,
merged in PROV-01's L2). Every route that takes these uses the functions here; src/lib/inputs.js is the twin for the
forms, and src/lib/text.cases.json is checked against both.

**Characters.** Refused in every request string: every Unicode control character (Cc: C0, DEL and C1 such as NEL
U+0085), format character (Cf: zero-width, bidi overrides, BOM, soft hyphen), surrogate (Cs), line or paragraph
separator (Zl U+2028, Zp U+2029) and every space separator other than the plain space U+0020 (Zs: no-break space,
ideographic space, ...). YAML (cloud-init user-data) treats NEL, LS and PS as line breaks, and the others hide what a
value really holds in the form, the plan and the audit line. A multi-line field (a VM's notes) may also hold tab,
newline and carriage return; nothing else. `CONTROL_RE` / `CONTROL_BUT_LINES_RE` are the Cc + Zl + Zp core of that rule
(VM-01's sets, pinned by tests/test_review_fixes.py; join_props uses them); `text_problem` is the whole rule.

**SSH public keys** (deploy, saved keys, a VM's cloud-init): an allowed type, base64 that decodes to a blob naming that
same type (PROV-01), and an optional comment of printable ASCII only (VM-01 review M2), at most 200 characters.

**Cloud-init values**: the user is a Linux user name (lower case); DNS servers are 1 to 3 IP addresses, no IPv6 scope
ID; search domains are 1 to 6 DNS names.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
import struct
import unicodedata

# ---- characters ----

REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp", "Zs"})
LINE_CHARS = frozenset("\t\n\r")
CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")  # the core: Cc + Zl + Zp
CONTROL_BUT_LINES_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]")  # the same, except \t \n \r


def _bad(ch: str, multiline: bool) -> bool:
    if ch == " ":
        return False
    if multiline and ch in LINE_CHARS:
        return False
    return unicodedata.category(ch) in REFUSED_CATEGORIES


def char_name(ch: str) -> str:
    """'U+2028 (LINE SEPARATOR)', or 'U+0007' when Unicode gives it no name."""
    name = unicodedata.name(ch, "")
    return f"U+{ord(ch):04X}" + (f" ({name})" if name else "")


def text_problem(value: str, *, multiline: bool = False) -> str | None:
    """None when the string is fine; else a plain sentence naming the first refused character."""
    for ch in value:
        if _bad(ch, multiline):
            what = "control or separator characters" if multiline else "control, separator or line-break characters"
            return f"{char_name(ch)} is not allowed: no {what}" + ("" if multiline else " (one line; plain spaces only)")
    return None


def check_text(value: str, *, multiline: bool = False) -> str:
    """The value, or ValueError with text_problem's sentence."""
    p = text_problem(value, multiline=multiline)
    if p:
        raise ValueError(p)
    return value


# ---- names (pve-common formats) ----

DNS_LABEL = r"(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9-]*[A-Za-z0-9])"
DNS_NAME_RE = re.compile(rf"^(?:{DNS_LABEL}\.)*{DNS_LABEL}\Z")  # dns-name: a VM name, a search domain

# ---- SSH public keys ----

SSH_KEY_TYPES = frozenset({
    "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
})
SSH_LINE_RE = re.compile(r"^([a-z0-9@.-]{7,40}) ([A-Za-z0-9+/]{40,8000}={0,3})(?: ([\x20-\x7e]{0,200}))?\Z")
MAX_SSH_KEYS = 8


def parse_ssh_key(line: str) -> tuple[str, str, str]:
    """One OpenSSH public key line → (type, base64 blob, comment). Raises ValueError with a plain sentence.

    The blob must decode, and the key type written inside it must be the one in front of it (so a pasted private key,
    a fingerprint or two keys on one line are refused). The comment is printable ASCII: it goes unquoted into the
    clones' cloud-init YAML, where NEL, LS and PS are line breaks."""
    if not isinstance(line, str):
        raise ValueError("an SSH public key is one line of text")
    p = text_problem(line)
    if p:
        raise ValueError(f"the key line holds a character that is not allowed: {p}")
    m = SSH_LINE_RE.fullmatch(line.strip(" "))
    if not m:
        if re.fullmatch(r"\S+ \S+ .*", line.strip(" ")) and not line.isascii():
            raise ValueError("the key's comment must be plain ASCII (letters, digits, spaces and symbols)")
        raise ValueError("not an OpenSSH public key line (type, base64, optional comment)")
    kind, b64, comment = m[1], m[2], m[3] or ""
    if kind not in SSH_KEY_TYPES:
        raise ValueError(f"key type {kind} is not accepted (ed25519, ecdsa, rsa, or their -sk forms)")
    try:
        blob = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("the key's base64 does not decode") from None
    if len(blob) < 4:
        raise ValueError("the key is too short")
    (n,) = struct.unpack(">I", blob[:4])
    if blob[4:4 + n] != kind.encode():
        raise ValueError("the key's type does not match its contents")
    return kind, b64, comment


def check_ssh_keys(keys: list[str]) -> list[str]:
    """A list of key lines: each one parse_ssh_key's, at most MAX_SSH_KEYS, none twice."""
    if len(keys) > MAX_SSH_KEYS:
        raise ValueError(f"at most {MAX_SSH_KEYS} SSH keys")
    seen = set()
    for k in keys:
        _kind, b64, _c = parse_ssh_key(k)
        if b64 in seen:
            raise ValueError("the same key is listed twice")
        seen.add(b64)
    return keys


def fingerprint(b64: str) -> str:
    """OpenSSH's SHA256 fingerprint of a public key blob."""
    digest = hashlib.sha256(base64.b64decode(b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


# ---- cloud-init values ----

CIUSER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")  # a Linux user name (useradd's default NAME_REGEX)
MAX_NAMESERVERS = 3  # resolv.conf reads three
MAX_SEARCHDOMAINS = 6


def check_ciuser(v: str) -> str:
    if not CIUSER_RE.fullmatch(v):
        raise ValueError("a Linux user name: lower case letters, digits, _ and -, starting with a letter or _")
    return v


def check_nameservers(addresses: list[str]) -> list[str]:
    if not 1 <= len(addresses) <= MAX_NAMESERVERS:
        raise ValueError(f"one to {MAX_NAMESERVERS} DNS server addresses")
    for a in addresses:
        if not isinstance(a, str) or "%" in a:  # ip_address accepts an IPv6 scope ID (fe80::1%eth0): not here
            raise ValueError("DNS servers are IP addresses (no scope ID)")
        try:
            ipaddress.ip_address(a)
        except ValueError:
            raise ValueError("DNS servers are IP addresses") from None  # never the value: it may be anything
    return addresses


def check_searchdomains(domains: list[str]) -> list[str]:
    if not 1 <= len(domains) <= MAX_SEARCHDOMAINS:
        raise ValueError(f"one to {MAX_SEARCHDOMAINS} search domains")
    for d in domains:
        if not isinstance(d, str) or len(d) > 253 or not DNS_NAME_RE.fullmatch(d):
            raise ValueError("search domains are DNS names")
    return domains
