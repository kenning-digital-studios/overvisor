# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01: which containers Overvisor manages. One rule, for every read and every write.

A container is managed when it is unprivileged and has no hook script, no passed-through device, no raw `lxc.*` line, no
feature but `nesting`, and when its root disk and every mount point are volumes on a storage. Anything else is shown in
full with its reasons and is not changed. Proxmox does not stop our write token from making such containers (it may create
privileged ones, and a restore or a clone copies what the source carries), so this module does.

The rule reads a config as `GET nodes/{node}/lxc/{vmid}/config` answers it: a flat dict, with `lxc` as a list of
[key, value] pairs. It is applied to the running config and to the one with the pending changes, because a pending value
becomes real at the next start. Reasons name keys, paths and volume IDs, never the value of an `env` or a raw `lxc.*` entry.

The rule is fail closed: what it cannot read counts as forbidden.
- The root disk must be there and be a volume. A hook script and a `dev[n]` count when the key is there, whatever its value, and so
  does the feature `mount`. The other features Proxmox knows are off with the plain value 0, as Proxmox stores it (`keyctl=0`), and
  count with any other value. `nesting` must be a plain boolean. A property given twice counts. `lxc` must be a list.
- The options are an allowlist: KNOWN and NUMBERED are what Proxmox VE 9.3.1 can answer, and only those are passed over. A key
  that is not among them is a reason, whatever its name and value, because we cannot say that it carries nothing forbidden (a new
  way to pass a device, say). It also is one when it differs from a known key only in upper and lower case. The same holds for the
  properties of a root disk or mount point (VOLUME_PROPERTIES, MOUNT_OPTIONS), of a network (NET_PROPERTIES, type `veth` only) and
  of an unused volume. The cost: when a new Proxmox version adds a harmless option, the containers that use it are not managed
  until it is added here. test_lxc01_policy.py compares the lists with the API reference.
- The contract has seven codes and none for "unknown". An unknown option and a network that cannot be read are a `raw_lxc` reason
  (something set in the config that Overvisor does not model), one that resembles a known option has that option's code, and a root
  disk, mount point or unused volume that cannot be read is a `bind_mount`. The text says what it really is.

Phase 2 adds two things. `parse_config` and `names_only` apply the same rule to the config inside a backup, whose text must not leave
the API: the parser drops the values that can be secret, and the reasons hold names only. `check_call` is the last check before a
request goes to Proxmox (app/pve_ops.py): the calls about containers, with the parameters each may have, are a fixed list.

Phase 3 changes a container (app/lxcedit.py). `after` is the config as it would be then, for the same rule; `EDITABLE` are the options that may be
sent at all, and `check_call` reads their values once more. Proxmox does not stop our token from setting `env`, `entrypoint`, `ostype`, `arch` or
`lock` (tried), so that list is the only gate for them.

Phase 4 creates one (app/lxccreate.py). Proxmox makes a privileged container for our token when it is told to (tried), so `check_call` is the
gate for that too: a create call has `unprivileged=1`, `start=0`, no name that is not in CREATABLE, and values that cannot bring anything else along.
"""

from __future__ import annotations

import re
from typing import Any

from .inputs import parse_ssh_key

ALLOWED_FEATURE = "nesting"
SWITCHES = frozenset({"force_rw_sys", "fuse", "keyctl", "mknod"})  # the other features that are a boolean; `mount` is a list
CODES = ("privileged", "feature", "hookscript", "device", "raw_lxc", "bind_mount", "device_mount")

# The options that carry nothing forbidden, or whose value _reasons reads. `parent` and `snaptime` are not in the API reference:
# a container with snapshots has the first, a snapshot's own config both (section 1b of the order).
KNOWN = frozenset({
    "arch", "cmode", "console", "cores", "cpulimit", "cpuunits", "debug", "description", "digest", "entrypoint", "env", "features", "hookscript",
    "hostname", "lock", "lxc", "memory", "meta", "nameserver", "onboot", "ostype", "parent", "protection", "rootfs", "searchdomain", "snaptime",
    "startup", "swap", "tags", "template", "timezone", "tty", "unprivileged"})
NUMBERED = re.compile(r"^(?:dev|mp|net|unused)[0-9]+\Z")
# `quota` too, although Overvisor never sets it (app/lxcedit.py): a container that has it cannot start, and has to be managed to be repaired.
VOLUME_PROPERTIES = frozenset({"volume", "mp", "acl", "backup", "idmap", "keepattrs", "mountoptions", "quota", "replicate", "ro", "shared", "size"})
MOUNT_OPTIONS = frozenset({"discard", "lazytime", "noatime", "nodev", "noexec", "nosuid"})
NET_PROPERTIES = frozenset({"bridge", "firewall", "gw", "gw6", "host-managed", "hwaddr", "ip", "ip6", "link_down", "mtu", "name", "rate", "tag",
                            "trunks", "type"})
NET_TYPE = "veth"

DEV_KEY = re.compile(r"^dev[0-9]*\Z")  # also without its number, which Proxmox does not write: closed
MP_KEY = re.compile(r"^mp[0-9]+\Z")
NET_KEY = re.compile(r"^net[0-9]+\Z")
UNUSED_KEY = re.compile(r"^unused[0-9]+\Z")
RAW_KEY = re.compile(r"^lxc\.[A-Za-z0-9_.-]+\Z", re.IGNORECASE)
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
# <storage>:<volume>, as Proxmox writes a volume ID
VOLID = re.compile(r"^([A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9]):([^\s,]+)\Z")
PENDING_NOTE = " This is a pending change: it takes effect at the next start."


def switch(value: Any) -> bool | None:
    """Proxmox's boolean (1/on/yes/true, 0/off/no/false); None when it is neither."""
    text = str(value).lower()
    return True if text in ("1", "on", "yes", "true") else False if text in ("0", "off", "no", "false") else None


def properties(value: Any, default: str) -> dict[str, str]:
    """A Proxmox property string ("local-lvm:vm-100-disk-0,mp=/srv,size=8G") as a dict. A part without "=" is the
    value of the `default` property. Proxmox refuses a property given twice; here both values are kept, joined by a
    comma, which is neither a boolean nor a volume ID, so the policy refuses it too."""
    out: dict[str, str] = {}
    for part in filter(None, str(value).split(",")):
        name, eq, val = part.partition("=")
        if not eq or not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            name, val = default, part
        out[name] = f"{out[name]},{val}" if name in out else val
    return out


def twice(props: dict[str, str]) -> bool:
    """A property was given more than once: only `properties` puts a comma into a value."""
    return any("," in v for v in props.values())


def known(key: str) -> bool:
    """The policy has a name for this option, in Proxmox's own letters. The value of any other never leaves the API (rule 10)."""
    return key in KNOWN or bool(NUMBERED.fullmatch(key))


def number(key: str) -> int:
    return int(re.sub(r"\D", "", key)[:9] or 0)  # for the order only; Python refuses to read thousands of digits


def volume_keys(config: dict) -> list[str]:
    """rootfs and the mount points, in Proxmox's order."""
    return [k for k in ("rootfs",) if k in config] + sorted((k for k in config if MP_KEY.fullmatch(k)), key=number)


def classify(volume: str) -> str:
    """volume, bind or device, as pve-container's classify_mountpoint does: a path is a device under /dev/, else a bind."""
    if volume.startswith("/"):
        return "device" if volume.startswith("/dev/") else "bind"
    return "volume"


def features(config: dict) -> list[str]:
    """The features that are on. One with a value that is not a boolean is on, and so is `mount` with any value: it is a list of
    file system types, so `mount=no` allows one called "no"."""
    return [k for k, v in _features(config).items() if k == "mount" or switch(v) is not False]


def _features(config: dict) -> dict[str, str]:
    return properties(config.get("features", ""), "?")


def is_raw(key: str) -> bool:
    """A raw `lxc.*` entry as a key of its own, in any letter case; `lxc` itself is Proxmox's list of them."""
    return key.lower().startswith("lxc.") or (key != "lxc" and key.lower() == "lxc")


def raw_keys(config: dict) -> list[str]:
    """The names of the raw `lxc.*` entries, each once. An entry that cannot be read is called `lxc`."""
    raw = config.get("lxc", [])
    entries = raw if isinstance(raw, list) else [raw]
    names = [str(e[0]) if isinstance(e, (list, tuple)) and e else "" for e in entries]
    names += [k for k in config if is_raw(k)]
    return list(dict.fromkeys(n if RAW_KEY.fullmatch(n) else "lxc" for n in names))


def _strange(key: str) -> tuple[str, str | None, str] | None:
    """(code, key, text) of an option that is not one of Proxmox's; None for one that is, or that another check names."""
    low = key.lower()
    if known(key) or DEV_KEY.fullmatch(key) or is_raw(key):
        return None
    where = "Change it on the node, in /etc/pve/lxc/<id>.conf."
    if known(low) or DEV_KEY.fullmatch(low):
        code = {"unprivileged": "privileged", "features": "feature", "hookscript": "hookscript", "rootfs": "bind_mount"}.get(
            low, "device" if DEV_KEY.fullmatch(low) else "bind_mount" if MP_KEY.fullmatch(low) else "raw_lxc")
        return code, key, f"{key} is not how Proxmox writes the option {low}, so Overvisor cannot rely on it. {where}"
    if not NAME.fullmatch(key):
        return "raw_lxc", None, f"There is an option whose name cannot be read. {where}"
    return "raw_lxc", key, f"This version of Overvisor does not know the option {key}, so it cannot say what it allows. {where}"


def _volume_reason(config: dict, key: str) -> tuple[str, str] | None:
    """(code, text) when the root disk or a mount point is not a volume on a storage that can be read completely."""
    if key not in config:
        return "bind_mount", f"The config has no {key}, so it is not known where the container's files are. Look at it in Proxmox: Resources."
    props = properties(config[key], "volume")
    volume = props.get("volume", "")
    kind = classify(volume)
    where = "Change it in Proxmox: Resources."
    if kind == "bind":
        return "bind_mount", f"{key} is the node's directory {volume}. {where}"
    if kind == "device":
        return "device_mount", f"{key} is the node's device {volume}. {where}"
    if not VOLID.fullmatch(volume):
        return "bind_mount", f"{key} is not a volume on a storage. {where}"
    if twice(props):
        return "bind_mount", f"{key} has a property twice, so it cannot be read. {where}"
    if unknown := [p for p in props if p not in VOLUME_PROPERTIES]:
        return "bind_mount", f"{key} has the property {unknown[0]}, which this version of Overvisor does not know. {where}"
    if "mountoptions" in props and not MOUNT_OPTIONS.issuperset(props["mountoptions"].split(";")):
        return "bind_mount", f"{key} has a mount option that this version of Overvisor does not know. {where}"
    return None


def _net_reason(key: str, value: Any) -> str | None:
    """Why a network is not a plain one that can be read completely. It has no default property: every part has its name."""
    props = properties(value, "?")
    where = "Change it in Proxmox: Network."
    if "?" in props or "name" not in props:
        return f"{key} cannot be read. {where}"
    if twice(props):
        return f"{key} has a property twice, so it cannot be read. {where}"
    if unknown := [p for p in props if p not in NET_PROPERTIES]:
        return f"{key} has the property {unknown[0]}, which this version of Overvisor does not know. {where}"
    if props.get("type", NET_TYPE) != NET_TYPE:
        return f"{key} is not of the type {NET_TYPE}, the only one that Overvisor knows. {where}"
    return None


def _unused_reason(key: str, value: Any) -> tuple[str, str] | None:
    """(code, text) when an unused volume is not exactly one volume on a storage."""
    props = properties(value, "volume")
    volume = props.get("volume", "")
    if set(props) == {"volume"} and VOLID.fullmatch(volume):
        return None
    code = "device_mount" if classify(volume) == "device" else "bind_mount"
    return code, f"{key} is not a volume on a storage. Change it in Proxmox: Resources."


def _reasons(config: dict) -> dict[tuple[str, str | None, str], str]:
    """(code, key, item) → text. `item` tells two reasons on one key apart: the features."""
    out: dict[tuple[str, str | None, str], str] = {}
    if switch(config.get("unprivileged", 0)) is not True:
        out["privileged", "unprivileged", ""] = ("The container is privileged. Proxmox can change that only with a restore of its backup as "
                                                 "an unprivileged container.")
    on = set(features(config))
    for name, value in _features(config).items():
        if name == ALLOWED_FEATURE:
            if switch(value) is not None:
                continue
            fact = f"The feature {name} has a value that is neither on nor off"
        elif name == "?":
            fact = "A feature that cannot be read is on"
        elif name in SWITCHES and value == "0":
            continue  # named and off: Proxmox stores it so
        elif name in on:
            fact = f"The feature {name} is on"
        elif name in SWITCHES:
            fact = f"The feature {name} is not set to a plain 0, which is how Proxmox stores one that is off"
        else:
            fact = f"This version of Overvisor does not know the feature {name}"
        out["feature", "features", name] = f"{fact}. Change it in Proxmox: Options, Features."
    if "hookscript" in config:
        script = config["hookscript"]
        fact = f"The hook script {script} runs on the node" if isinstance(script, str) and script else "A hook script is set that cannot be read"
        out["hookscript", "hookscript", ""] = f"{fact}. Change it in Proxmox with pct set <id> --delete hookscript."
    for key in sorted((k for k in config if DEV_KEY.fullmatch(k)), key=number):
        # without a number it is not Proxmox's option, and its value is not shown (rule 10)
        path = properties(config[key], "path").get("path", "") if known(key) else "(not shown)"
        out["device", key, ""] = f"{key} passes the node's device {path} through. Change it in Proxmox: Resources."
    for name in raw_keys(config):
        out["raw_lxc", name, ""] = f"The raw LXC option {name} is set. Change it on the node, in /etc/pve/lxc/<id>.conf."
    for key in dict.fromkeys(["rootfs", *volume_keys(config)]):
        if found := _volume_reason(config, key):
            out[found[0], key, ""] = found[1]
    for key in sorted((k for k in config if NET_KEY.fullmatch(k)), key=number):
        if text := _net_reason(key, config[key]):
            out["raw_lxc", key, ""] = text
    for key in sorted((k for k in config if UNUSED_KEY.fullmatch(k)), key=number):
        if found := _unused_reason(key, config[key]):
            out[found[0], key, ""] = found[1]
    for name in config:
        if strange := _strange(name):
            out[strange[0], strange[1], "?"] = strange[2]
    return out


def blocks(running: dict, pending: dict | None = None) -> list[dict]:
    """Every reason why the container is not managed: [{code, key, text, pending}]; empty when it is. `pending` is the
    config with the pending changes applied. A reason that only that one has says `pending: true`."""
    now = _reasons(running)
    later = _reasons(pending) if pending is not None else {}
    found = [(r, text, False) for r, text in now.items()] + [(r, text + PENDING_NOTE, True) for r, text in later.items() if r not in now]
    found.sort(key=lambda f: CODES.index(f[0][0]))  # stable: Proxmox's order within a code
    return [{"code": code, "key": key, "text": text, "pending": new} for (code, key, _), text, new in found]


# ---- the config inside a backup (a restore copies what it carries) ----

MAX_CONFIG = 256 * 1024  # bytes of the whole text; Proxmox's own configs have a few
MAX_LINE = 16 * 1024  # bytes of one option
CONFIG_LINE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*):[ \t]*(\S.*)")  # for a line without spaces at its end: no pattern here may backtrack
RAW_LINE = re.compile(r"^(lxc\.[A-Za-z0-9_.-]+)\s*[:=]", re.IGNORECASE)


def too_large(text: str, limit: int = MAX_CONFIG) -> bool:
    return len(text) > limit or len(text.encode("utf-8", "replace")) > limit


def parse_config(text: str) -> dict:
    """The text that `vzdump/extractconfig` answers, as the dict that `blocks` reads. The values of `env` and of raw entries are left out
    here already. Closed: a line that is not `<option>: <value>`, an option that the policy does not know (its "name" can be a piece of
    something else), one that is given twice, one over MAX_LINE, a section and a line with a control character are raw entries without a name.
    Lines end with a newline only: another separator inside a value must not make a "name" out of what follows it. A text over MAX_CONFIG
    is for the caller to refuse (`too_large`)."""
    config: dict[str, Any] = {}
    raw: list[list[str]] = []
    for line in text.split("\n"):
        if not line.strip() or line.startswith("#"):  # "#": the description
            continue
        if too_large(line, MAX_LINE):
            raw.append(["", ""])
        elif m := RAW_LINE.match(line):
            raw.append([m[1], ""])
        elif line.isprintable() and (m := CONFIG_LINE.fullmatch(line.rstrip())) and known(m[1]) and m[1] not in config:
            config[m[1]] = "" if m[1].lower() == "env" else m[2]
        else:
            raw.append(["", ""])
    return {**config, "lxc": raw} if raw else config


def names_only(config: dict) -> list[dict]:
    """The reasons of `blocks` for a config whose text must not be shown: keys and the names of features, never a value or a path."""
    def text(code: str, key: str | None, item: str) -> str:
        if code == "privileged":
            return "It is of a privileged container."
        if code == "feature":
            return f"The feature {item} is set." if item in SWITCHES or item == "mount" else "A feature is set that Overvisor does not know."
        if code == "hookscript":
            return "A hook script is set."
        if code == "device":
            return f"{key} passes a device of the node through."
        if code == "raw_lxc":
            if key is None or key == "lxc":
                return "A line of its config cannot be read."
            return f"The raw LXC option {key} is set." if is_raw(key) else f"{key} is not an option that Overvisor knows and can read."
        return f"{key} is a device of the node." if code == "device_mount" else f"{key} is not a volume on a storage that can be read."
    found = sorted(_reasons(config), key=lambda r: CODES.index(r[0]))
    out = {(code, key, text(code, key, item)): None for code, key, item in found}  # each once: features without a name have the same text
    return [{"code": code, "key": key, "text": words, "pending": False} for code, key, words in out]


def guest_uid(config: dict) -> str | None:
    """Proxmox VE 9.3's identity of a guest: `uid` in the read-only option `meta`."""
    return properties(config.get("meta", ""), "?").get("uid") or None


# ---- the last check before a call (rule 4 of the order) ----

# What may be sent about a container: method, path below nodes/{node}/lxc, parameters. Everything else is refused, so none of these can
# leave the API whatever a route does: online, skiplock, allow-identity-mismatch, ignore-unpack-errors, a hook script, a device, a raw
# option, entrypoint, env, cmode, ostype, arch, lock, target-vmid, bwlimit, suspend, resume, exec.
_ID = r"/[1-9][0-9]{2,8}"
_FW = rf"{_ID}/firewall"
_FW_NAME = r"[A-Za-z][A-Za-z0-9_-]{1,63}"
_FW_RULE = ("type", "action", "enable", "macro", "proto", "source", "dest", "sport", "dport", "iface", "log", "comment")
_SNAP = r"/snapshot/[A-Za-z][A-Za-z0-9_-]{1,39}"
# `cmode` is shown and never set: "shell" makes the console a root shell without sign-in.
# What a change of the config may set, and what it may take away (Proxmox's default comes back, or the device goes).
VOLUMES = frozenset({"rootfs", *(f"mp{n}" for n in range(256))})  # apidoc: the enum of `disk` in …/resize
UNUSED = frozenset(f"unused{n}" for n in range(256))
NETS = frozenset(f"net{n}" for n in range(32))  # pve-container's MAX_LXC_NETWORKS; apidoc gives no range
EDITABLE = frozenset({"hostname", "tags", "description", "onboot", "startup", "protection", "cores", "cpulimit", "cpuunits", "memory", "swap",
                      "nameserver", "searchdomain", "timezone", "tty", "console", "features"}) | NETS | VOLUMES
REMOVABLE = frozenset({"tags", "description", "startup", "cpulimit", "cpuunits", "nameserver", "searchdomain", "timezone"}) | NETS | UNUSED | (
    VOLUMES - {"rootfs"})
# What a create may hold. Proxmox takes much more from our token, among it `unprivileged=0`, `entrypoint`, `env`, `cmode`, `lock` and `force`.
CREATABLE = frozenset({"vmid", "hostname", "ostemplate", "rootfs", "cores", "memory", "swap", "net0", "nameserver", "searchdomain", "ssh-public-keys",
                       "password", "features", "onboot", "tags", "pool", "unprivileged", "start"})
TEMPLATE_FILE = r"[A-Za-z0-9][A-Za-z0-9._+-]{0,250}\.(?:tar\.gz|tar\.xz|tar\.zst|tgz)"  # as FILE_RE["vztmpl"] in app/content.py
OSTEMPLATE = re.compile(rf"^[A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9]:vztmpl/{TEMPLATE_FILE}\Z")
NEW_ROOTFS = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9]:[1-9][0-9]{0,5}\Z")  # a storage and GiB, no option
PASSWORD_HASH = re.compile(r"^\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}\Z")  # app/shacrypt.py's, which Proxmox takes for a hash
CALLS: tuple[tuple[str, re.Pattern, frozenset], ...] = tuple((m, re.compile(rf"^{path}\Z"), frozenset(params)) for m, path, params in (
    ("POST", rf"{_ID}/status/(?:start|stop)", ()),
    ("POST", rf"{_ID}/status/(?:shutdown|reboot)", ("timeout",)),
    ("POST", rf"{_ID}/snapshot", ("snapname", "description")),
    ("POST", rf"{_ID}{_SNAP}/rollback", ("start",)),
    ("DELETE", rf"{_ID}{_SNAP}", ()),
    ("GET", rf"{_ID}/migrate", ("target",)),
    ("POST", rf"{_ID}/migrate", ("target", "restart", "timeout")),
    ("POST", rf"{_ID}/clone", ("newid", "hostname", "full", "snapname", "storage", "description")),
    ("DELETE", _ID, ("purge", "destroy-unreferenced-disks")),
    ("POST", rf"{_ID}/vncproxy", ("websocket",)),
    ("POST", "", ("restore", "ostemplate", "vmid", "storage", "unprivileged", "force")),
    ("POST", "", CREATABLE),
    ("POST", rf"{_ID}/template", ()),
    ("PUT", rf"{_ID}/config", (*EDITABLE, "delete", "revert", "digest")),
    ("PUT", rf"{_ID}/resize", ("disk", "size", "digest")),
    ("POST", rf"{_ID}/move_volume", ("volume", "storage", "delete", "digest")),
    # FW-01: the container's firewall (the fw_* functions of app/pve_ops.py). Never `force`, `pos`, `log_ratelimit`, `icmp-type`, `ipfilter`,
    # nor one of these as a value of `delete` (_FW_REMOVABLE).
    ("PUT", rf"{_FW}/options", ("enable", "policy_in", "policy_out", "dhcp", "macfilter", "ndp", "radv", "delete", "digest")),
    ("POST", rf"{_FW}/rules", _FW_RULE),
    ("PUT", rf"{_FW}/rules/[0-9]{{1,5}}", (*_FW_RULE, "delete", "digest")),
    ("PUT", rf"{_FW}/rules/[0-9]{{1,5}}", ("moveto", "digest")),
    ("DELETE", rf"{_FW}/rules/[0-9]{{1,5}}", ("digest",)),
    ("POST", rf"{_FW}/aliases", ("name", "cidr", "comment")),
    ("PUT", rf"{_FW}/aliases/{_FW_NAME}", ("cidr", "comment", "rename", "digest")),
    ("DELETE", rf"{_FW}/aliases/{_FW_NAME}", ("digest",)),
    ("POST", rf"{_FW}/ipset", ("name", "comment", "rename", "digest")),
    ("DELETE", rf"{_FW}/ipset/{_FW_NAME}", ()),
    ("POST", rf"{_FW}/ipset/{_FW_NAME}", ("cidr", "nomatch", "comment")),
    ("PUT", rf"{_FW}/ipset/{_FW_NAME}/[^/]{{1,200}}", ("nomatch", "comment", "digest")),
    ("DELETE", rf"{_FW}/ipset/{_FW_NAME}/[^/]{{1,200}}", ("digest",)),
))
APPLIANCE = frozenset({"storage", "template"})  # POST nodes/{node}/aplinfo, the one call about containers that is not below lxc


def after(running: dict, pending: dict, params: dict[str, Any]) -> tuple[dict, dict]:
    """(running, pending) as they would be after `PUT …/config` with these parameters, as if everything applied at once: whether a change waits
    is Proxmox's to say, and `blocks` has to pass in both cases."""
    gone, back = ([k for k in str(params.get(p) or "").split(",") if k] for p in ("delete", "revert"))
    new = {k: v for k, v in params.items() if k not in ("delete", "revert", "digest")}
    out = tuple({**{k: v for k, v in config.items() if k not in gone}, **new} for config in (running, pending))
    for key in back:
        out[1].pop(key, None)
        if key in running:
            out[1][key] = running[key]
    return out


def _value_problem(key: str, value: str) -> str | None:
    """Why this value may not be sent for `key`, whoever built it: it would make the container one that Overvisor does not manage."""
    if key in VOLUMES:
        return "not a volume" if _volume_reason({key: value}, key) or "idmap" in properties(value, "volume") else None
    if key in NETS:
        return "not a network" if _net_reason(key, value) else None
    if key == "features":
        ok = all(v in ("0", "1") if k == ALLOWED_FEATURE else k in SWITCHES and v == "0" for k, v in properties(value, "?").items())
        return None if value and ok else "a feature"
    return None


def _change_problem(what: str, params: dict[str, str]) -> str | None:
    """The same for a whole call that changes a container; `what`: config, resize or move_volume. Each needs the digest of the config that was
    checked: without it Proxmox would change whatever is there by now."""
    if not params.get("digest"):
        return "no digest"
    if what == "config":
        if not set(params) - {"digest"}:
            return "nothing to change"
        if not REMOVABLE.issuperset(params.get("delete", "tags").split(",")) or not (EDITABLE | UNUSED).issuperset(params.get("revert", "tags").split(",")):
            return "not an option that may be taken away"
        return next((p for k, v in params.items() if (p := _value_problem(k, v))), None)
    if what == "resize":
        return None if params.get("disk") in VOLUMES and re.fullmatch(r"\+[1-9][0-9]*G", params.get("size", "")) else "not a growth of a volume"
    return None if params.get("volume") in VOLUMES and {"storage", "delete"} <= set(params) else "not a move of a volume"


# What a change of the container's firewall may take away, by the last part of its path: what the fw_* functions of app/pve_ops.py take away.
_FW_REMOVABLE = {"options": frozenset({"enable", "policy_in", "policy_out", "dhcp", "macfilter", "ndp", "radv"}),
                 "rules": frozenset(_FW_RULE) - {"type", "action", "enable"}}


def _create_problem(params: dict[str, str]) -> str | None:
    """The same for a create. The texts never hold a value: one of them is the password's hash."""
    if missing := {"vmid", "ostemplate", "rootfs", "unprivileged", "start"} - set(params):
        return f"no {sorted(missing)[0]}"
    if params["unprivileged"] != "1":
        return "not an unprivileged container"
    if params["start"] != "0":
        return "it would start before its config was checked"
    if "features" in params and params["features"] != f"{ALLOWED_FEATURE}=1":
        return "a feature"
    if not OSTEMPLATE.fullmatch(params["ostemplate"]):
        return "not a template"
    if not NEW_ROOTFS.fullmatch(params["rootfs"]):
        return "not a new root disk"
    if "password" in params and not PASSWORD_HASH.fullmatch(params["password"]):
        return "not the hash of a password"
    if "net0" in params and (problem := _value_problem("net0", params["net0"])):
        return problem
    try:
        for line in params["ssh-public-keys"].split("\n") if "ssh-public-keys" in params else ():
            parse_ssh_key(line)
    except ValueError:
        return "not SSH public keys"
    return None


def check_call(method: str, path: str, params: dict[str, str]) -> None:
    """ValueError when a call about a container is not one of CALLS, or would make a container without `unprivileged=1`. Also for any path
    with a segment that is empty, `.` or `..`: httpx takes those out, so the path that is checked would not be the one that is sent."""
    first, *parts = path.split("/")
    if first or not parts or {"", ".", ".."} & set(parts):
        raise ValueError("unsafe path")
    if parts[:1] == ["nodes"] and parts[2:3] == ["aplinfo"]:
        if method != "POST" or parts[3:] or set(params) != APPLIANCE or not re.fullmatch(TEMPLATE_FILE, params["template"]):
            raise ValueError("not a download of a container template")
        return
    if parts[:1] != ["nodes"] or parts[2:3] != ["lxc"]:
        return
    rest = "".join(f"/{p}" for p in parts[3:])
    if not any(m == method and pattern.fullmatch(rest) and names.issuperset(params) for m, pattern, names in CALLS):
        raise ValueError("not a call that Overvisor makes for a container")
    if parts[4:] in (["config"], ["resize"], ["move_volume"]) and (problem := _change_problem(parts[4], params)):
        raise ValueError(f"not a change that Overvisor makes to a container: {problem}")
    if parts[4:5] == ["firewall"] and "delete" in params and not _FW_REMOVABLE.get(parts[5], frozenset()).issuperset(params["delete"].split(",")):
        raise ValueError("not a change that Overvisor makes to a container's firewall: not an option that may be taken away")
    if not rest and "restore" in params:
        if (params.get("unprivileged"), params["restore"]) != ("1", "1"):
            raise ValueError("a container is only ever restored as an unprivileged one")
    elif not rest and (problem := _create_problem(params)):
        raise ValueError(f"not a container that Overvisor creates: {problem}")
