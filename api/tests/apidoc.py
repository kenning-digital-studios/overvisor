# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Proxmox VE 9.3.1 API schema of this cluster (docs/reference/pve-9.3.1-apidoc.js.gz), for checking that every
call the API sends uses parameters, enums and types that Proxmox defines (OPS-01)."""
from __future__ import annotations

import functools
import gzip
import json
import re
from pathlib import Path

GZ = Path(__file__).resolve().parents[2] / "docs" / "reference" / "pve-9.3.1-apidoc.js.gz"


@functools.cache
def index() -> dict[str, dict]:
    src = gzip.open(GZ, "rt").read()
    start = src.index("[", src.index("apiSchema"))
    depth, i, instr, esc = 0, start, False, False
    while True:
        c = src[i]
        if instr:
            esc = (not esc and c == "\\")
            if c == '"' and not esc and src[i - 1] != "\\":
                instr = False
        elif c == '"':
            instr = True
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                break
        i += 1
    out: dict[str, dict] = {}

    def walk(n):
        out[n["path"]] = n
        for ch in n.get("children", []):
            walk(ch)
    for n in json.loads(src[start:i + 1]):
        walk(n)
    return out


def template_of(path: str) -> str:
    """The apidoc path for a concrete one (/nodes/node2/qemu/218/vncproxy → /nodes/{node}/qemu/{vmid}/vncproxy)."""
    segs = path.strip("/").split("/")
    for tpl in index():
        t = tpl.strip("/").split("/")
        if len(t) == len(segs) and all(a == b or (a.startswith("{") and a.endswith("}")) for a, b in zip(t, segs)):
            return tpl
    raise KeyError(path)


def properties(tpl: str, method: str, instance: str | None = None) -> tuple[dict, set[str]]:
    """(properties, required names) of a method, flattening allOf and choosing the oneOf branch for `instance`."""
    params = index()[tpl]["info"][method].get("parameters", {})
    props: dict = {}
    required: set[str] = set()

    def add(schema):
        for part in schema.get("allOf", []):
            add(part)
        if "oneOf" in schema:
            branches = schema["oneOf"]
            chosen = [b for b in branches if b.get("instance-type") == instance] or branches
            for b in chosen[:1] if instance else chosen:
                add(b)
            tp = schema.get("type-property")
            if tp:
                props[tp] = schema.get("type-property-schema", {"type": "string"})
        for k, v in schema.get("properties", {}).items():
            props[k] = v
            if not v.get("optional"):
                required.add(k)
    add(params)
    return props, required


def check_call(method: str, path: str, params: dict[str, str], instance: str | None = None) -> list[str]:
    """Problems with one call: unknown parameter, value not in the enum, not a boolean/integer, too long, a required
    parameter missing. Path parameters ({node}, {vmid}, …) are taken from the path."""
    tpl = template_of(path)
    props, required = properties(tpl, method, instance)
    in_path = set(re.findall(r"\{([^}]+)\}", tpl))
    problems = []
    for k, v in params.items():
        p = props.get(k)
        if p is None or k in in_path:
            problems.append(f"{method} {tpl}: unknown parameter {k}")
            continue
        if p.get("enum") and v not in p["enum"]:
            problems.append(f"{method} {tpl}: {k}={v!r} not in {p['enum']}")
        if p.get("type") == "boolean" and v not in ("0", "1"):
            problems.append(f"{method} {tpl}: {k}={v!r} is not 0/1")
        if p.get("type") == "integer":
            if not re.fullmatch(r"-?[0-9]+", v):
                problems.append(f"{method} {tpl}: {k}={v!r} is not an integer")
            else:
                if "minimum" in p and int(v) < int(p["minimum"]) or "maximum" in p and int(v) > int(p["maximum"]):
                    problems.append(f"{method} {tpl}: {k}={v} out of range")
        if "maxLength" in p and len(v) > p["maxLength"]:
            problems.append(f"{method} {tpl}: {k} longer than {p['maxLength']}")
        if "pattern" in p and not re.fullmatch(p["pattern"].strip("^$").replace("(?^", "(?"), v):
            problems.append(f"{method} {tpl}: {k}={v!r} does not match {p['pattern']}")
    for k in required - in_path - set(params):
        problems.append(f"{method} {tpl}: required parameter {k} missing")
    return problems
