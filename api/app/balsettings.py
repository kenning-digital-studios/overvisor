# SPDX-License-Identifier: AGPL-3.0-or-later
"""BAL-01: the Proxmox CRS balancing controls.

1. Proxmox CRS (cluster-wide, the only one that moves guests): datacenter.cfg's `crs` property string, read from
   `GET /cluster/options` (the read token; Sys.Audit on `/`) and written with `PUT /cluster/options crs=…` (the ops
   token; apidoc 9.3.1: `["perm", "/", ["Sys.Modify"]]`, which OvervisorCluster grants on `/`; docs/PVE-PRIVILEGES.md).
   The new value is always the CURRENT value read just before the write plus the form's changes: a sub-option the form
   does not know, or that Proxmox adds later, is kept as it is. Proxmox has no digest for /cluster/options, so the
   compare-and-set is ours: the form carries the digest of the value it was built from; the API reads the value again
   and refuses (409 `changed`) when it differs. Writes are serialised per cluster (a lock), so two Overvisor editors
   cannot interleave; a change made in the Proxmox GUI between our read and our write (milliseconds) is the remaining
   window, which Proxmox's own API does not let anyone close.
2. (N1-01 §D) Overvisor's rating parameters were removed with the rating itself: the Balance panel
   shows Proxmox's balancer state only. A `balance-<cid>.json` left in the state dir by BAL-01 is not read, written or
   deleted.

Routes (per cluster, so also `/api/v1/clusters/{cid}/…`):

    GET  /api/v1/cluster/balance/settings   the CRS values, schema, digest, live imbalance
    PUT  /api/v1/cluster/balance/crs        CRS changes + digest (admin, ops token, audited)

Per-guest automatic rebalancing (`auto-rebalance` of an HA resource) is written through the HA route of OPS-01
(app/ha.py `auto_rebalance`), not here.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
from dataclasses import dataclass
from typing import Any, Callable, Literal

from fastapi import Depends, FastAPI, Request
from pydantic import Field, field_validator, model_validator

from . import balancestate as bst
from .auth import Identity
from .pve import PveError
from .writes import Strict, WriteRefused

log = logging.getLogger("overvisor.pve")

# ---- 1. Proxmox CRS ----

HA_ROUND_S = 10  # pve-ha-manager: one CRM round ≈ 10 s (chapter-ha-manager, 9.3.1)
HOLD_MAX = 360  # ours: an hour of rounds; apidoc gives a minimum (0) and no maximum
# apidoc 9.3.1 `crs` format (docs/reference/pve-9.3.1-apidoc.js.gz; tests/test_balsettings.py compares every field).
CRS_SCHEMA: dict[str, dict] = {
    "ha": {"type": "enum", "enum": ("basic", "static", "dynamic"), "default": "basic"},
    "ha-auto-rebalance": {"type": "boolean", "default": False},
    "ha-auto-rebalance-threshold": {"type": "number", "minimum": 0, "maximum": 100, "default": 30,
                                    "requires": "ha-auto-rebalance"},
    "ha-auto-rebalance-margin": {"type": "number", "minimum": 0, "maximum": 100, "default": 10,
                                 "requires": "ha-auto-rebalance"},
    "ha-auto-rebalance-hold-duration": {"type": "number", "minimum": 0, "maximum": None, "default": 3,
                                        "requires": "ha-auto-rebalance"},
    "ha-auto-rebalance-method": {"type": "enum", "enum": ("bruteforce", "topsis"), "default": "bruteforce",
                                 "requires": "ha-auto-rebalance"},
    "ha-rebalance-on-start": {"type": "boolean", "default": False},
}
CRS_KEYS = tuple(CRS_SCHEMA)
# body field → crs key
FIELDS = {"mode": "ha", "auto_rebalance": "ha-auto-rebalance", "threshold": "ha-auto-rebalance-threshold",
          "margin": "ha-auto-rebalance-margin", "hold_duration": "ha-auto-rebalance-hold-duration",
          "method": "ha-auto-rebalance-method", "rebalance_on_start": "ha-rebalance-on-start"}
DIGEST64_RE = re.compile(r"^[0-9a-f]{64}\Z")


def _str(v: Any) -> str:
    """A value as property-string text. Numbers are exact (review F3: `{:g}` kept 6 significant digits, so an
    untouched 33.3333333 was written back as 33.3333): a whole float as an integer (15.0 → "15", the same text and
    digest as the string form's "15"; -0.0 → "0"), any other float as its shortest exact repr."""
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return str(int(v)) if v.is_integer() else repr(v)
    return str(v)


def _split_crs(text: str) -> list[str]:
    """The parts of a property string, split on commas outside double quotes (review F7: `note="a,b"` is one part;
    a backslash escapes the next character inside quotes, as in Proxmox's parser). Each part keeps its text as it is,
    quotes included, so it is written back verbatim."""
    parts, cur, quoted, esc = [], [], False, False
    for ch in text:
        if esc:
            esc = False
        elif quoted and ch == "\\":
            esc = True
        elif ch == '"':
            quoted = not quoted
        elif ch == "," and not quoted:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur))
    return parts


def parse_crs(value: Any) -> dict[str, str]:
    """`crs` as Proxmox returns it, as an ordered {key: text} map. The API returns it as an object (pvesh shows the
    same); older answers and datacenter.cfg have the property string `ha=dynamic,ha-auto-rebalance=1`. A part without
    `=` is kept under its own text with an empty value marker, so nothing is lost on the way back."""
    out: dict[str, str] = {}
    if isinstance(value, dict):
        for k, v in value.items():
            if v is not None:
                out[str(k)] = _str(v)
    elif isinstance(value, str):
        for part in _split_crs(value):
            part = part.strip()
            if not part:
                continue
            k, eq, v = part.partition("=")
            out[k.strip()] = v.strip() if eq else "\0"
    return out


def serialize_crs(raw: dict[str, str]) -> str:
    """The property string: known keys in schema order, then any other key in the order Proxmox gave it."""
    keys = [k for k in CRS_KEYS if k in raw] + [k for k in raw if k not in CRS_SCHEMA]
    return ",".join(k if raw[k] == "\0" else f"{k}={raw[k]}" for k in keys)


def crs_digest(raw: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(sorted(raw.items()), separators=(",", ":")).encode()).hexdigest()


def _typed(key: str, text: str | None) -> Any:
    """A crs value as its type, or None (not set, or not a value of that type)."""
    if text is None:
        return None
    t = CRS_SCHEMA[key]["type"]
    if t == "boolean":
        return {"1": True, "0": False, "true": True, "false": False, "yes": True, "no": False,
                "on": True, "off": False}.get(text.lower())
    if t == "number":
        try:
            x = float(text)
        except ValueError:
            return None
        return x if math.isfinite(x) else None
    return text if text in CRS_SCHEMA[key]["enum"] else None


def crs_values(raw: dict[str, str]) -> dict:
    """{key: {set, value, effective}}: set = present in the string, value its typed value, effective what Proxmox
    uses (the value, else the default)."""
    out = {}
    for k, sch in CRS_SCHEMA.items():
        v = _typed(k, raw.get(k))
        out[k] = {"set": k in raw, "value": v, "effective": sch["default"] if v is None else v,
                  "text": None if raw.get(k) == "\0" else raw.get(k)}
    return out


def crs_notes(raw: dict[str, str]) -> list[dict]:
    """What the form shows inline (there are no tooltips): {level, code, text}."""
    v = {k: x["effective"] for k, x in crs_values(raw).items()}
    notes = []
    on = bool(v["ha-auto-rebalance"])
    if v["ha"] == "basic" and on:
        notes.append({"level": "warn", "code": "basic_no_balancer",
                      "text": "Basic mode has no balancer: automatic rebalancing needs static or dynamic mode, so it "
                              "does nothing while the mode is basic."})
    if on and float(v["ha-auto-rebalance-threshold"]) == 0 and float(v["ha-auto-rebalance-margin"]) == 0:
        notes.append({"level": "warn", "code": "zero_threshold_margin",
                      "text": "Threshold and margin are both 0: Proxmox issues no rebalancing move at all and logs a "
                              "warning."})
    if not on and any(k in raw for k in CRS_KEYS if CRS_SCHEMA[k].get("requires")):
        notes.append({"level": "info", "code": "kept_while_off",
                      "text": "Automatic rebalancing is off: its threshold, margin, hold duration and method are kept "
                              "and apply when it is turned on."})
    bad = [k for k in CRS_KEYS if k in raw and _typed(k, raw[k]) is None]
    if bad:
        notes.append({"level": "warn", "code": "unreadable",
                      "text": f"Proxmox holds a value Overvisor cannot read for {', '.join(bad)}; it is kept as it is "
                              "unless you change it."})
    return notes


def hold_text(rounds: float) -> str:
    s = rounds * HA_ROUND_S
    return f"≈ {s:g} s" if s < 60 else f"≈ {s / 60:.1f} min".replace(".0 min", " min")


def crs_public(raw: dict[str, str]) -> dict:
    return {"string": serialize_crs(raw), "values": crs_values(raw), "digest": crs_digest(raw), "notes": crs_notes(raw),
            "unknown": {k: (None if v == "\0" else v) for k, v in raw.items() if k not in CRS_SCHEMA}}


def crs_schema_public() -> dict:
    return {k: {kk: (list(vv) if isinstance(vv, tuple) else vv) for kk, vv in s.items()}
            | ({"maximum": HOLD_MAX, "maximum_is_ours": True} if k == "ha-auto-rebalance-hold-duration" else {})
            for k, s in CRS_SCHEMA.items()}


class CrsChange(Strict):
    """The form's changes; any field left out keeps Proxmox's current value. method "default" removes the key (Proxmox
    then uses bruteforce). Ranges: apidoc's (threshold and margin 0–100 %, hold duration ≥ 0 rounds; 360 is ours)."""
    digest: str = Field(min_length=64, max_length=64)
    mode: Literal["basic", "static", "dynamic"] | None = None
    auto_rebalance: bool | None = None
    threshold: float | None = Field(default=None, ge=0, le=100)
    margin: float | None = Field(default=None, ge=0, le=100)
    hold_duration: int | None = Field(default=None, ge=0, le=HOLD_MAX)
    method: Literal["bruteforce", "topsis", "default"] | None = None
    rebalance_on_start: bool | None = None

    @field_validator("digest")
    @classmethod
    def _digest(cls, v):
        if not DIGEST64_RE.fullmatch(v):
            raise ValueError("digest is 64 hex characters")
        return v

    @field_validator("threshold", "margin")
    @classmethod
    def _finite(cls, v):
        if v is not None and (not math.isfinite(v) or round(v, 1) != v):
            raise ValueError("a percentage with at most one decimal")
        return None if v is None else v + 0.0  # -0.0 → 0.0 (review nit: it was written as "-0")

    @model_validator(mode="after")
    def _something(self):
        if not (self.model_fields_set - {"digest"}) or all(getattr(self, f) is None for f in FIELDS):
            raise ValueError("nothing to change")
        return self


def merge_crs(raw: dict[str, str], change: CrsChange) -> tuple[dict[str, str], list[str]]:
    """The current map plus the changes. Unknown keys and keys the form left alone stay as they are. When a key that
    `requires` ha-auto-rebalance ends up set without it, ha-auto-rebalance is written explicitly with its current
    effective value (apidoc: such a key needs it present). Returns (new map, notes on what was added)."""
    new = dict(raw)
    for f, key in FIELDS.items():
        v = getattr(change, f)
        if v is None:
            continue
        if f == "method" and v == "default":
            new.pop(key, None)
            continue
        new[key] = _str(v)
    added = []
    for k in CRS_KEYS:
        req = CRS_SCHEMA[k].get("requires")
        if req and k in new and req not in new:
            new[req] = _str(crs_values(raw)[req]["effective"])
            added.append(f"{req}={new[req]} written explicitly ({k} requires it)")
    return new, added


# ---- routes ----

@dataclass
class Kit:
    cid: str
    client: Any  # the read token
    helpers: Any  # writes.WriteHelpers: write_gate (CSRF, admin, ops token, rate limit), audited, identity
    settings: Any
    clock: Callable[[], float]
    cache: Any


def register(app: FastAPI, k: Kit):
    s = k.settings
    lock = asyncio.Lock()
    def writes_reason() -> str:
        """As writes.register's: why this cluster takes no Proxmox changes."""
        r = k.helpers.ctx.ops_reason
        return r if r and r.startswith("Read-only") else "Writes not configured: the ops token is not installed"

    async def read_crs() -> dict[str, str]:
        options = await k.client.get("/cluster/options") or {}
        return parse_crs(options.get("crs") if isinstance(options, dict) else None)

    @app.get("/api/v1/cluster/balance/settings")
    async def balance_settings(request: Request):
        who = k.helpers.identity(request)
        crs, crs_error = None, None
        try:
            crs = crs_public(await read_crs())
        except PveError as e:
            crs_error = type(e).__name__
        ha_status = manager = None
        try:
            ha_status = await k.client.get("/cluster/ha/status/current")
        except PveError:
            pass
        try:
            manager = await k.client.get("/cluster/ha/status/manager_status")
        except PveError:
            pass
        ops = k.helpers.ctx.ops is not None
        return {"data": {
            "crs": crs, "crs_error": crs_error, "schema": crs_schema_public(), "round_s": HA_ROUND_S,
            "imbalance": {"pct": bst.imbalance_pct(ha_status, manager)},
            "can_edit_crs": who.is_admin and ops,
            "why_not": None if who.is_admin and ops else ("Needs overvisor-admins" if not who.is_admin else
                                                          writes_reason()),
        }}

    @app.put("/api/v1/cluster/balance/crs")
    async def crs_put(request: Request, body: CrsChange, who: Identity = Depends(k.helpers.write_gate)):
        async with lock:
            before = await read_crs()
            stale = crs_digest(before) != body.digest
            after, added = merge_crs(before, body)
            if not stale and after == before:
                return {"ok": True, "unchanged": True, "crs": crs_public(before)}
            params = {"changes": body.model_dump(exclude_none=True, exclude={"digest"}),
                      "before": serialize_crs(before), "after": serialize_crs(after)}

            async def run(rec):
                # Review F4: both refusals are inside the audit record, so a stale digest leaves an attempt and a
                # result line like every other failed write.
                if stale:
                    raise WriteRefused(409, "changed", "The CRS settings changed since you opened them (in Overvisor "
                                                       "or Proxmox). Nothing was saved: look at the current values and "
                                                       "try again.", current=crs_public(before))
                again = await read_crs()  # re-read inside the audit record: the compare-and-set itself
                if crs_digest(again) != body.digest:
                    raise WriteRefused(409, "changed", "The CRS settings changed while saving; nothing was saved.",
                                       current=crs_public(again))
                text = serialize_crs(after)
                await k.helpers.ctx.ops.call(rec, "PUT", "/cluster/options",
                                             {"crs": text} if text else {"delete": "crs"})
                return 200, {"ok": True, "before": params["before"], "after": params["after"], "added": added,
                             "crs": crs_public(after)}
            out = await k.helpers.audited(request, who, {"cluster_options": "crs"}, params, run)
        k.cache.invalidate(lambda key: key in ("view:options", "view:overview", "view:summary"))
        return out

    return k
