# SPDX-License-Identifier: AGPL-3.0-or-later
"""NET-01: what is staged on a node, and what runs. Pure: Proxmox's answer in, facts out, no I/O.

While somebody has staged a change of a node's network, Proxmox's `data` shows **the staged state** and `changes` is the unified diff of
/etc/network/interfaces against interfaces.new. `read` takes the running state back out of that diff.

A diff shows three lines around each change, so the line that names the interface may not be in it. Such a piece is assigned to an interface only when what it
shows fits exactly one of `data`, or when its place says which of them it is: Proxmox's `priority` is the order of the staged file (seen), so it is the one right before
the paragraph that follows in the piece, or the last one when the piece ends with the file. If it fits several still, or none, each that it may be is `changed`, the values that
the piece touches are unknown there, and `complete` is False. **A staged value is never given as the running one.**
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from .redact import CUT

UNKNOWN = "unknown"
HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
AROUND = 3  # lines that the diff shows around a change
METHOD, COMMENT = "%method", "%comment"  # no option of the file can be called so
# option in the file (with _ for -) → the fields of the answer that come from it
FIELDS = {"address": "addresses", "netmask": "addresses", "gateway": "gateway", "mtu": "mtu", "ovs_mtu": "mtu", "bridge_ports": "members", "slaves": "members",
          "bond_slaves": "members", "ovs_ports": "members", "ovs_bonds": "members", "bridge_vlan_aware": "vlan_aware", "bridge_vids": "vids",
          "vlan_id": "vlan", "vlan_raw_device": "vlan", "ovs_tag": "vlan", "ovs_bridge": "on", "bond_master": "on", "bond_mode": "bond", "bond_xmit_hash_policy": "bond",
          "bond_primary": "bond", "ovs_type": "type", COMMENT: "comment"}
ALIASES = {"bond_slaves": "slaves", "ovs_mtu": "mtu"}  # what Proxmox's answer calls them
TYPED = ("ovs_type", "bridge_ports", "slaves", "bond_mode", "vlan_id", "vlan_raw_device")  # what `kind` goes by
PORTS = {"ovs_bridge": ("ovs_ports", "ovs_bonds"), "bond_master": ("slaves",)}  # what a port says itself → where its bridge or bond may list it as well
FAMILY = ("address", "netmask", "gateway", "broadcast")  # one per family: the answer has them again with a 6
FLAGS = {"1": True, "yes": True, "on": True, "true": True, "0": False, "no": False, "off": False, "false": False}


@dataclass
class Piece:
    """The options of one `iface` paragraph as far as the diff shows them, on both sides."""
    old: dict[str, list[str]] = field(default_factory=dict)
    new: dict[str, list[str]] = field(default_factory=dict)
    hidden: set[str] = field(default_factory=set)  # options that are changed in what was cut out of the text as a secret
    cut: bool = False  # the paragraph goes on where the diff ends, and not in the same way on both sides
    follows: str | None = None  # of a piece without a name: the interface whose paragraph comes next in the staged file; "": it cannot be told
    last: bool = False  # and none comes, for the file ends there

    @property
    def touched(self) -> set[str]:
        return self.hidden | {o for o in self.old.keys() | self.new.keys() if self.old.get(o) != self.new.get(o)}


@dataclass
class Staged:
    running: list[dict]  # the rows of `data` as they would be without the staged change
    state: dict[str, str]  # interface → new | changed | removed: the ones whose own paragraph is touched
    unknown: dict[str, set[str]]  # interface → fields whose running value the diff does not tell
    complete: bool


def plain(row: dict) -> dict:
    """A row with one spelling of its keys: Proxmox has bridge_vids and vlan-id. `bond-master` is a key too: Proxmox has it among the `options`."""
    out = {str(k).replace("-", "_"): v for k, v in row.items()}
    for k in ("options", "options6"):
        for option, value in map(option_of, (x for x in row.get(k) or () if isinstance(x, str)) if isinstance(row.get(k), list) else ()):
            if option == "bond_master":
                out.setdefault(option, value)
    return out


def hidden(raw: str, cut: str) -> list[int]:
    """The lines, counted from 0, that look like another one on the other side only because a secret was cut out of both. `raw`: the text before that."""
    out: list[int] = []
    piece: dict[str, dict[str, list[tuple[int, str]]]] = {}

    def close() -> None:
        for sides in piece.values():
            old, new = sides["-"], sides["+"]
            if old and new and sorted(x for _, x in old) != sorted(x for _, x in new):
                same = {x for _, x in old} & {x for _, x in new}
                out.extend(i for i, x in (*old, *new) if x not in same)
        piece.clear()
    for i, (was, line) in enumerate(zip(raw.split("\n"), cut.split("\n"))):
        if HUNK_RE.match(line):
            close()
        elif line[:1] in ("-", "+") and CUT in line:
            # a text that came in cut already does not tell what was there: then the two sides count as different
            piece.setdefault(line[1:], {"-": [], "+": []})[line[0]].append((i, was[1:] if was != line else line))
    close()
    return sorted(out)


def option_of(line: str) -> tuple[str, str]:
    words = line.split()
    name = words[0].lower().replace("-", "_") if words else ""
    return ALIASES.get(name, name), " ".join(words[1:])


def parse(text: str) -> tuple[dict[tuple[str, str], Piece], list[Piece], dict[str, list[bool]], bool]:
    """(paragraphs by (interface, family), pieces without a name, interface → [an `auto` line taken away, one added], was all of it understood?)"""
    named: dict[tuple[str, str], Piece] = {}
    nameless: list[Piece] = []
    auto: dict[str, list[bool]] = {}
    ok = True
    lines = text.split("\n")
    i, hunks = 0, 0
    while i < len(lines):
        m = HUNK_RE.match(lines[i])
        if not m:
            ok = ok and (hunks == 0 or lines[i] == "" or lines[i].startswith("\\"))  # before the first piece: the names of the files
            i += 1
            continue
        hunks += 1
        i += 1
        left_old, left_new = int(m[1] or 1), int(m[2] or 1)
        lead = Piece()
        here: list[Piece | None] = [lead, lead]  # the paragraph we are in, in the old and in the new file
        last = " "
        leading, trailing = 0, 0  # lines without a change at both ends of the piece
        while (left_old > 0 or left_new > 0) and i < len(lines):
            mark, body = lines[i][:1] or " ", lines[i][1:]
            i += 1
            if mark == "\\":
                continue
            if mark not in " +-":
                ok = False
                break
            last = mark
            trailing = trailing + 1 if mark == " " else 0
            leading = trailing if trailing == leading + 1 else leading
            sides = {" ": (0, 1), "-": (0,), "+": (1,)}[mark]
            left_old -= 0 in sides
            left_new -= 1 in sides
            words = body.split()
            ok = ok and not body.endswith("\\")  # a line that goes on in the next one: Proxmox writes none
            if not words:
                for s in sides:
                    here[s] = None if mark != "-" else here[s]  # the staged file is Proxmox's own writing: an empty line ends a paragraph
                continue
            if words[0] == "iface" and len(words) >= 2:
                family = "inet6" if words[2:3] == ["inet6"] else "inet"
                if 1 in sides and lead.follows is None:
                    lead.follows = words[1] if family == "inet" else ""  # else it may be the second paragraph of the same interface
                piece = named.setdefault((words[1], family), Piece())
                for s in sides:
                    here[s] = piece
                    (piece.old, piece.new)[s][METHOD] = [" ".join(words[3:])]
                continue
            if words[0] in ("auto", "source", "source-directory", "mapping", "no-auto-down", "no-scripts") or words[0].startswith("allow-"):
                for s in sides:
                    here[s] = None
                if words[0] == "auto" and 1 in sides and lead.follows is None:
                    lead.follows = words[1] if len(words) == 2 else ""
                if words[0] in ("auto", "allow-auto") and mark != " ":
                    for name in words[1:]:
                        auto.setdefault(name, [False, False])[sides[0]] = True
                continue
            option, value = (COMMENT, body.strip()[1:]) if words[0].startswith("#") else option_of(body)
            for s in sides:
                piece = here[s]
                if piece is not None and mark != " " and CUT in value:
                    piece.hidden.add(option)
                if piece is not None:
                    (piece.old, piece.new)[s].setdefault(option, []).append(value)
                elif option != COMMENT:  # an option outside of a paragraph: not a file as Proxmox writes it
                    ok = False
        ok = ok and left_old == left_new == 0
        if here[0] is not here[1] and last == " ":  # else the file ends here
            for piece in here:
                if piece is not None:
                    piece.cut = True
        lead.last = lead.follows is None and leading == AROUND and trailing < AROUND
        if lead.old or lead.new:
            nameless.append(lead)
    return named, nameless, auto, ok and hunks > 0


def _flag(v: Any) -> bool | None:
    return bool(v) if isinstance(v, (bool, int)) else FLAGS.get(str(v).strip().lower())


def _comment(row: dict, six: bool) -> str:
    v = row.get("comments6" if six else "comments")
    return v.rstrip("\n") if isinstance(v, str) else ""


def _agrees(row: dict, option: str, values: list[str]) -> bool | None:
    """Does this row of `data` have the option like this? None: the row cannot say."""
    if len(values) != 1 and option != COMMENT:
        return None
    if option == COMMENT:
        text = "\n".join(values)
        return any(text in _comment(row, six) for six in (False, True))
    if option == "ovs_type":
        return row.get("type") == values[0]
    v, tail = values[0], ""
    if option in FAMILY:
        if option == "netmask":
            return None
        tail = "6" if ":" in v else ""
        if option == "address" and "/" in v:
            return row.get("cidr" + tail) == v
    key = option + tail
    if key not in row:
        listed = [x for k in ("options", "options6") if isinstance(row.get(k), list) for x in row[k] if isinstance(x, str)]
        if any(option_of(x) == (option, v) for x in listed):
            return True
        return False if option in FIELDS else None
    have = row[key]
    if option == "bridge_vlan_aware":
        return _flag(have) == _flag(v)
    if option in ("bridge_ports", "ovs_ports", "slaves", "ovs_bonds"):
        return ("" if v == "none" else v).split() == str(have or "").split()
    return str(have).strip() == v


def fits(row: dict, piece: Piece) -> bool:
    got = [_agrees(row, o, v) for o, v in piece.new.items()]
    return False not in got and True in got


def places(rows: list[dict], piece: Piece) -> list[str]:
    """The interfaces that a piece without a name may be about. Several: neither what it shows nor its place says which one."""
    rows = [r for r in rows if r.get("type") not in ("vnet", "fabric")]  # SDN's own stand in another file, without a priority (seen)
    found = [r["iface"] for r in rows if fits(r, piece)]
    order = {r.get("priority"): r["iface"] for r in rows if type(r.get("priority")) is int}
    if len(found) < 2 or len(order) != len(rows):
        return found
    names = [order[i] for i in sorted(order)]
    at = len(names) if piece.last else names.index(piece.follows) if piece.follows in names else 0
    return [names[at - 1]] if at and names[at - 1] in found else found


def _undo(row: dict, piece: Piece, family: str | None) -> set[str]:
    """Puts the running values of one paragraph into the row. Returns the fields that cannot be told."""
    unknown: set[str] = set()
    touched = piece.touched
    before = kind(row["iface"], row)
    for option in touched - {"address", "netmask"}:
        old = piece.old.get(option)
        if option == COMMENT:
            if family is None:
                unknown.add("comment")
            elif old is None:
                row.pop("comments6" if family == "inet6" else "comments", None)
            else:
                row["comments6" if family == "inet6" else "comments"] = "\n".join(old)
            continue
        if old is not None and len(old) != 1:
            if option in FIELDS:
                unknown.add(FIELDS[option])
            continue
        if option == METHOD:
            key = "method6" if family == "inet6" else "method"
            row[key] = old[0] if old else "manual"
            continue
        value = old[0] if old else None
        any_value = value if value is not None else (piece.new.get(option) or [""])[0]
        key = option + ("6" if option in FAMILY and (family == "inet6" or ":" in any_value) else "")
        if value is None:
            row.pop(key, None)
        else:
            row[key] = "" if option in ("bridge_ports", "ovs_ports") and value == "none" else value
    if touched & {"address", "netmask"}:
        shown = (piece.old.get("address") or [""])[0] or (piece.new.get("address") or [""])[0]
        tail = "6" if family == "inet6" or ":" in shown else ""
        address, mask = piece.old.get("address"), piece.old.get("netmask")
        if "address" not in touched and address is None:
            address = [str(row.get("cidr" + tail) or row.get("address" + tail) or "").split("/")[0]]
        if address is None:
            for k in ("cidr", "address", "netmask"):
                row.pop(k + tail, None)
        elif len(address) != 1 or (mask is not None and len(mask) != 1):
            unknown.add("addresses")
        else:
            bits = "" if "/" in address[0] else mask[0] if mask else "" if "netmask" in touched else str(row.get("netmask" + tail) or "")
            text = f"{address[0]}/{bits}" if bits else address[0]
            try:
                if "/" not in text:
                    raise ValueError("no mask")
                row["cidr" + tail] = str(ipaddress.ip_interface(text)) if tail == "" else text
                row["address" + tail] = text.split("/")[0]
            except ValueError:
                unknown.add("addresses")
    if touched & set(TYPED):
        was = kind(row["iface"], row)
        if "ovs_type" in touched or UNKNOWN not in (before, was) and before != was:
            row["type"] = was
    return unknown


def kind(name: str, row: dict) -> str:
    """The type of an interface that `data` does not have any more, or has as another one, from its paragraph."""
    if row.get("ovs_type"):
        return str(row["ovs_type"])
    if "bridge_ports" in row:
        return "bridge"
    if "slaves" in row or "bond_mode" in row:
        return "bond"
    if "vlan_raw_device" in row or "vlan_id" in row or re.fullmatch(r"\S+\.\d+|vlan\d+", name):
        return "vlan"
    if ":" in name:
        return "alias"
    return "eth" if re.fullmatch(r"(?:eth\d+|en\S+|ib\S+)", name) or _flag(row.get("exists") or 0) else UNKNOWN  # only a card has `exists`


def read(rows: list[dict], text: str) -> Staged:
    """rows: `data` with `plain` keys. text: `changes`."""
    named, nameless, auto, understood = parse(text)
    complete = understood
    data = {r["iface"]: r for r in rows}
    out = {n: dict(r) for n, r in data.items()}
    state: dict[str, str] = {}
    unknown: dict[str, set[str]] = {}
    every = {*FIELDS.values(), "autostart"}

    for piece in nameless:
        if not piece.touched and not piece.cut:
            continue
        found = places(rows, piece)
        if len(found) == 1 and not piece.cut:
            family = "inet"
            if "method6" in data[found[0]] and data[found[0]].get("families") != ["inet"]:
                family = None  # two paragraphs: which of them, only an address tells
            lost = _undo(out[found[0]], piece, family)
            state[found[0]] = "changed"
            if lost:
                unknown.setdefault(found[0], set()).update(lost)
                complete = False
            continue
        complete = False
        lost = set(every) if piece.cut else {FIELDS[o] for o in piece.touched if o in FIELDS}
        for n in found or data:
            state[n] = "changed"
            unknown.setdefault(n, set()).update(lost)

    names = {n for n, _ in named} | set(auto)
    for name in sorted(names - {"lo"}):
        pieces = {f: p for (n, f), p in named.items() if n == name}
        # the same line taken away in one place and added in another has only moved
        was, will = auto.get(name, [False, False])
        moved = was == will
        if not any(p.touched or p.cut for p in pieces.values()) and moved:
            continue
        row = data.get(name)
        had = any(METHOD in p.old for p in pieces.values())
        has = any(METHOD in p.new for p in pieces.values())
        cut = any(p.cut for p in pieces.values())
        if row is None:
            if not pieces:
                continue  # an `auto` line for an interface that is not there
            if has or not had:  # the staged file has it, and `data` does not: the two do not belong together
                complete = False
                continue
            row = out[name] = {"iface": name, "active": UNKNOWN}  # `data` does not have it, so nobody says whether it is up
            state[name] = "removed"
        else:
            families = row.get("families") if isinstance(row.get("families"), list) else ["inet"]
            added = has and not had and all(f in pieces for f in families)
            exists = _flag(row.get("exists") or 0) or _flag(row.get("active") or 0) or row.get("type") == "eth"
            state[name] = "new" if added and not exists else "changed"
        for family, p in pieces.items():
            lost = _undo(out[name], p, family)
            if lost:
                unknown.setdefault(name, set()).update(lost)
                complete = False
        if state[name] == "removed":
            out[name]["type"] = kind(name, out[name])
            out[name]["autostart"] = 1 if was or not moved or auto_context(text, name) else 0
        elif not moved:
            if was:
                out[name]["autostart"] = 1
            else:
                out[name].pop("autostart", None)
        if cut:
            complete = False
            unknown.setdefault(name, set()).update(every)
        if state[name] == "new":
            del out[name]
            unknown.pop(name, None)
    for name in names - {"lo"}:
        for p in (p for (n, _), p in named.items() if n == name):
            for option, lists in PORTS.items():
                above = data.get((p.new.get(option) or [""])[0])
                if above and p.new.get(option) != p.old.get(option) and any(name in str(above.get(k) or "").split() for k in lists) \
                        and not any(q.touched & set(lists) for (n, _), q in named.items() if n == above["iface"]):
                    # its bridge lists it, and no line of the bridge says since when: Proxmox may have filled the list from this very line
                    unknown.setdefault(above["iface"], set()).add("members")
                    complete = False
    if not understood:  # some line of it was not: then nothing that it alters is certain
        for name in data:
            if state.setdefault(name, "changed") == "changed":
                unknown[name] = set(every)
    return Staged(list(out.values()), state, unknown, complete)


def auto_context(text: str, name: str) -> bool:
    """Is there an `auto` line for it that is not touched?"""
    return any(line[:1] == " " and line[1:].split()[:1] == ["auto"] and name in line.split()[1:] for line in text.split("\n"))
