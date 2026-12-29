# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01: what the API answers about one container. Pure functions.

`answer` builds `GET /vms/{node}/{vmid}`: Proxmox's config, status and snapshots after the usual redaction, plus `ct`, the
config read into fields and the policy's verdict. The values of `env` and of raw `lxc.*` entries can hold secrets and
everyone who is signed in can read a config, so they are taken out here, before the answer is cached: only names leave. The
same holds for the value of an option that the policy has no name for: nobody can say what it is. `log_line` does it for every
text of a task (log lines, status, exit status), where Proxmox prints the raw entries that a restore skips and whole config
lines that it cannot read.
"""

from __future__ import annotations

import re
from typing import Any

from . import lxcpolicy
from .hardware import sanitize_pending
from .lxcpolicy import NAME, NET_KEY, UNUSED_KEY, VOLID, number, properties, switch
from .redact import redact

SIZE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)([KMGT]?)\Z")
UNIT = {"": 1, "K": 2**10, "M": 2**20, "G": 2**30, "T": 2**40}
# rows of …/pending that are not settings: the config's checksum, its read-only history and the snapshot it comes from
NOT_SETTINGS = frozenset({"digest", "meta", "parent"})
DIGEST = re.compile(r"^[0-9a-fA-F]{40}\Z")
ENV_NAME = re.compile(r"^\w+\Z", re.ASCII)
# What a text of a task shows up to the end of the first group; everything after it can hold a value (rule 10):
# - "lxc.<name>: <value>" or "= <value>", and "env" with ":" or "=", anywhere. Not a file or host whose name only contains it
#   (/etc/lxc/lxc.conf:); a colour code may stand directly before it.
# - "unable to parse config: <line>" and "unable to parse value of '<key>' - <error>" (pve-container 6.1.30, Config.pm:1214-1237).
LOG_VALUE = re.compile(r"""((?:^|[^\w/]|\x1b\[[0-9;]*m)(?:lxc\.[^\s:=]*|env["']?)\s*[:=]"""
                       r"""|unable to parse (?:config\s*:|value of '.*?'\s*-)).*""", re.IGNORECASE | re.DOTALL)
HIDDEN = "(value hidden)"
# - "tunnel command '{…}' failed": a move to another cluster that fails writes the VM's whole config there, with its password's hash, its notes and its SSH keys.
#   Up to the last "}' failed" of the text, because a value can hold a "}'"; a text that was cut off has none, then all of it.
TUNNEL = re.compile(r"""(tunnel command\s*['"]?)\{(?:.*\}(?=['"]\s*failed\b)|.*)""", re.IGNORECASE | re.DOTALL)
# - an API token's secret, after "user@realm!name=" or "PVEAPIToken=", also URL-encoded; and a ticket. A user begins where a word does: tried from every letter,
#   a long word would take time with the square of its length.
TOKEN = re.compile(r"""((?<![\w.+-])[\w.+-]+(?:@|%40)[\w.-]+(?:!|%21)[\w.-]+(?:=|%3D)|(?:PVE)?APIToken\s*(?:[=:]|%3D)\s*(?![\w.+-]+(?:@|%40))|\bPVE[A-Z]*:[^\s:]+:(?=[0-9A-F]{8}:))[^\s,;&'"]+""", re.IGNORECASE)


def log_line(text: Any) -> Any:
    """A text of a task as it may be shown (rule 10): its log line, status or exit status up to the first value, without a
    config that a move to another cluster wrote into it, and without the secret of a token."""
    return LOG_VALUE.sub(rf"\1 {HIDDEN}", TOKEN.sub(rf"\1{HIDDEN}", TUNNEL.sub(r"\1{…}", text))) if isinstance(text, str) else text


def _secret(key: str) -> bool:
    """A key whose value never leaves the API (rule 10), in any letter case: the policy blocks `ENV`, and its value stays here too."""
    return key.lower() in ("env", "lxc") or lxcpolicy.is_raw(key)


def _config(running: dict) -> dict:
    """The config without the secret entries. An option that the policy has no name for stays with the value null, so that the page can
    say it is there. One whose name cannot be read is left out: the name could hold a value. The policy's reason tells of it."""
    return {k: v if lxcpolicy.known(k) else None for k, v in running.items()
            if not _secret(k) and (lxcpolicy.known(k) or NAME.fullmatch(k))}


def size_bytes(text: str | None) -> int | None:
    m = SIZE.fullmatch(text or "")
    return int(float(m[1]) * UNIT[m[2]]) if m else None


def _number(text: str | None, kind: type) -> Any:
    try:
        return kind(text) if text is not None else None
    except ValueError:
        return None


def _place(volume: str) -> tuple[str | None, str]:
    """(storage, the rest) of a volume ID; a path has no storage."""
    m = VOLID.fullmatch(volume)
    return (m[1], m[2]) if m else (None, volume)


def _volume(key: str, value: Any) -> dict:
    p = properties(value, "volume")
    source = p.pop("volume", "")
    kind = lxcpolicy.classify(source)
    storage, volume = _place(source)
    # vzdump: always the root disk, a mount point only with backup=1, never a bind or device mount
    backup = switch(p.pop("backup", "0")) is True
    row = {"key": key, "kind": kind, "storage": storage, "volume": volume, "mp": p.pop("mp", None) or ("/" if key == "rootfs" else None),
           "size": size_bytes(p.pop("size", None)), "backup": kind == "volume" and (key == "rootfs" or backup),
           "ro": switch(p.pop("ro", "0")) is True, "idmap": bool(p.pop("idmap", None))}
    mount = [o for o in p.pop("mountoptions", "").split(";") if o]
    return {**row, "options": mount + [f"{k}={v}" for k, v in p.items()]}


def _net(key: str, value: Any) -> dict:
    p = properties(value, "name")
    return {"key": key, **{k: p.get(k) for k in ("name", "bridge", "hwaddr", "ip", "gw", "ip6", "gw6")},
            "tag": _number(p.get("tag"), int), "firewall": switch(p.get("firewall", "0")) is True, "mtu": _number(p.get("mtu"), int),
            "rate": _number(p.get("rate"), float), "link_down": switch(p.get("link_down", "0")) is True}


def env_names(value: Any) -> list[str]:
    """The names in `env`, a NUL-separated list of NAME=value. A part without a proper name is left out: it could be a value."""
    names = [part.split("=", 1)[0] for part in str(value or "").split("\0") if "=" in part]
    return [n for n in names if ENV_NAME.fullmatch(n)]


def block(running: dict, pending: dict | None = None) -> dict:
    """The `ct` block, from the running config; `pending`, the one with the pending changes, counts for the policy only."""
    reasons = lxcpolicy.blocks(running, pending)
    on = lxcpolicy.features(running)
    unused = [(k, *_place(properties(running[k], "volume").get("volume", "")))
              for k in sorted((k for k in running if UNUSED_KEY.fullmatch(k)), key=number)]
    return {
        "managed": not reasons, "blocks": reasons, "unprivileged": switch(running.get("unprivileged", 0)) is True,
        "nesting": lxcpolicy.ALLOWED_FEATURE in on, "features": [f for f in on if f != lxcpolicy.ALLOWED_FEATURE],
        "volumes": [_volume(k, running[k]) for k in lxcpolicy.volume_keys(running)],
        "unused": [{"key": k, "storage": storage, "volume": volume} for k, storage, volume in unused],
        "nets": [_net(k, running[k]) for k in sorted((k for k in running if NET_KEY.fullmatch(k)), key=number)],
        "env_names": env_names(running.get("env")), "lxc_keys": lxcpolicy.raw_keys(running),
    }


def answer(running: dict | None, pending: dict | None, status: Any, snapshots: list | None, *, status_read: bool = True,
           held_by: dict | None = None) -> dict:
    """`running`: the config read with current=1. `pending`: read without it, i.e. with the pending changes applied. What Proxmox left open is
    in `unanswered`, which is there only then: the snapshots (None, not an empty list) and the container's own status (`status_read`). Next to
    it `held_by`, the running task that holds the container, when the cluster's task list knows one."""
    running = running or {}
    unanswered = [what for what, there in (("snapshots", snapshots is not None), ("status", status_read)) if not there]
    # `ct` is added after the redaction: its rows have a field `key`, which the rule would drop
    return {**redact({"config": _config(running), "status": status or {}, "snapshots": snapshots}), "ct": block(running, pending or {}),
            **({"unanswered": unanswered} if unanswered else {}), **({"held_by": held_by} if unanswered and held_by else {})}


LIVE_VALUES = ("cpu", "mem", "disk", "diskread", "diskwrite", "netin", "netout", "swap", "uptime")


def status_without(row: dict, lock: Any) -> dict:
    """`status` for a container whose own did not answer: Proxmox leaves that read open as long as a task such as a rollback holds the
    container. What the cluster's list (`row`) says, the lock, and null for every live value."""
    ha = {"ha": {"managed": 1, "state": row["hastate"]}} if row.get("hastate") else {}
    return {"status": row.get("status"), "vmid": row.get("vmid"), "name": row.get("name"), "type": "lxc", "cpus": row.get("maxcpu"),
            "maxmem": row.get("maxmem"), "maxdisk": row.get("maxdisk"), **({"lock": lock} if lock else {}), **ha, **dict.fromkeys(LIVE_VALUES)}


def pending_rows(rows: Any) -> list[dict]:
    """GET lxc/{vmid}/pending → the rows of the VM answer; `env`, `lxc` and an option that the policy has no name for
    only say that a value is set or pending. Left out: the rows that are no settings, and a name that cannot be read."""
    out = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and r.get("key") in NOT_SETTINGS:
            continue
        key = r.get("key") if isinstance(r, dict) else None
        if isinstance(key, str) and (_secret(key) or not lxcpolicy.known(key)):
            if not (NAME.fullmatch(key) or lxcpolicy.RAW_KEY.fullmatch(key)):
                continue
            out.append({"key": r["key"], "set": "value" in r, **({"pending_set": True} if "pending" in r else {}),
                        **({"delete": r["delete"]} if r.get("delete") else {})})
        else:
            out += sanitize_pending([r])
    return out


def pending_digest(rows: Any) -> str | None:
    """The digest of the config that this pending list was made from: the value of Proxmox's row `digest`. None: no such row, or not a digest."""
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and r.get("key") == "digest":
            value = r.get("value")
            return value if isinstance(value, str) and DIGEST.fullmatch(value) else None
    return None
