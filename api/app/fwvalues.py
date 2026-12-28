# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: one value of Proxmox's firewall answers. Pure. app/fwload.py and app/fwstate.py both read rows with it."""

from __future__ import annotations

from typing import Any

IPTABLES, NFTABLES = "iptables", "nftables"


def flag(v: Any) -> bool | None:
    """A Proxmox boolean: true/false, a number (any but 0 is on), or one of its words. None: not one of these."""
    if isinstance(v, (bool, int)):
        return bool(v)
    if isinstance(v, str):
        w = v.strip().lower()
        if w.isascii() and w.isdigit():
            return int(w) != 0
        return {"on": True, "yes": True, "true": True, "off": False, "no": False, "false": False}.get(w)
    return None


def text(v: Any) -> str | None:
    """Text or a number as text; None for nothing."""
    if isinstance(v, bool) or not isinstance(v, (str, int, float)) or v == "":
        return None
    return str(v)


def number(v: Any) -> int | None:
    t = text(v)
    return int(t) if t and t.isascii() and t.isdigit() else None


def error_texts(v: Any) -> dict[str, str] | None:
    """What Proxmox found wrong with a rule or an IP set entry: parameter → text. None: nothing."""
    return {str(k): str(t).strip() for k, t in v.items()} if isinstance(v, dict) and v else None
