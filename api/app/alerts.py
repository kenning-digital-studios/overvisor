# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 §7: firing alerts from an Alertmanager, read only.

    GET /api/v1/alerts   {data: [alert], configured, error?, fetched_at, stale}

One fixed upstream URL per cluster (OVERVISOR_ALERTS_URL or site.json's alerts_url; clusters.json can override it), no
credentials. Empty or not set: alerts off. Only Alertmanager's v2 shape is understood:
    [{annotations, endsAt, fingerprint, generatorURL, labels, receivers, startsAt, status:{state, silencedBy,
      inhibitedBy}, updatedAt}]
Labels used: alertgroup, alertname, severity; vulnerability alerts (alertgroup "vulns", digest "vuln", unit
"image <ref>", sometimes fix_version, tier); Watchdog; host alerts with instance and job. N1-01: ClusterNPlusOneNotMet
is one alert per guest (labels failed_node, guest, vmid, tier, reason, class, site); a rule without those labels sends
it once. Both are kept.

Kept: state "active", not silenced or inhibited. Dropped: Watchdog (always firing by design). Vulnerability alerts
(alertgroup "vulns" or digest "vuln") get `vuln: true` and no target: the page shows them as a count and a list, not as
per-guest badges. Every other alert is matched by its `instance` label only, the one label that names a host: the host
part (no scheme, port or domain) against the cluster's guest names, then its node names. No match: `target: null`, a
cluster-level alert listed in the header.

Not configured (empty URL): `configured: false` and an empty list. Alertmanager unreachable: an empty list with `error`, so a
monitoring outage never breaks a page. Results are cached for 15 s.
The guests and nodes could not be read: `unmatched: true`, because then no alert has a target, and those that need one are left out.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request

from .pve import PveError, PveUnreachable

log = logging.getLogger("overvisor.pve")
ALERTS_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?/api/v2/alerts\Z")
TTL = 15
KEEP_LABELS = ("alertname", "alertgroup", "severity", "instance", "job", "unit", "fix_version", "tier",
               # N1-01: the per-guest ClusterNPlusOneNotMet (alertgroup "rightsize")
               "failed_node", "guest", "vmid", "reason", "class", "site")
NAMING = ("failed_node", "guest", "vmid")  # labels that name a node or a guest, whatever host the alert comes from
NOT_UNDERSTOOD = "Alertmanager's answer is not understood"
IGNORED = frozenset({"Watchdog"})
SEVERITY_ORDER = {"critical": 0, "page": 0, "error": 1, "warning": 2, "warn": 2, "info": 3, "none": 4}


class AlertsUnavailable(Exception):
    pass


def check_alerts_url(url: str) -> str:
    """The deploy setting: http(s)://host[:port][/prefix]/api/v2/alerts (Alertmanager). No user name, password, query
    or fragment. Empty: alerts off."""
    if url and not ALERTS_URL_RE.fullmatch(url):
        raise ValueError("OVERVISOR_ALERTS_URL must be Alertmanager's http(s)://host[:port][/prefix]/api/v2/alerts, "
                         "with no credentials or query (empty turns alerts off)")
    return url


def _str(v: Any, n: int = 500) -> str | None:
    if not isinstance(v, str):
        return None
    return "".join(ch for ch in v if ch.isprintable())[:n]


def is_vuln(labels: dict) -> bool:
    return labels.get("alertgroup") == "vulns" or labels.get("digest") == "vuln"


def parse(body: Any) -> list[dict]:
    """The firing alerts in Alertmanager's answer, in one shape:
    {name, severity, state, since, summary, description, size_gib, vuln, labels}. An answer of another form is an error, not "no alerts"."""
    alerts = []
    if not isinstance(body, list):
        raise AlertsUnavailable(NOT_UNDERSTOOD)
    for a in body:
        st = a.get("status") if isinstance(a, dict) else None
        if not isinstance(st, dict) or not isinstance(st.get("state"), str):
            raise AlertsUnavailable(NOT_UNDERSTOOD)
        if st["state"] != "active" or st.get("silencedBy") or st.get("inhibitedBy"):
            continue
        labels = a.get("labels") if isinstance(a.get("labels"), dict) else {}
        if labels.get("alertname") in IGNORED:
            continue
        ann = a.get("annotations") if isinstance(a.get("annotations"), dict) else {}
        alerts.append({
            "name": _str(labels.get("alertname"), 200) or "alert",
            "severity": (_str(labels.get("severity"), 40) or "none").lower(),
            "state": "firing",
            "since": _str(a.get("startsAt"), 40),
            "summary": _str(ann.get("summary"), 500),
            "description": _str(ann.get("description"), 2000),
            # N1-01 review Q5: ClusterNPlusOneNotMet carries the guest's memory as an annotation
            "size_gib": _str(ann.get("size_gib"), 20),
            "vuln": is_vuln(labels),
            "labels": {k: _str(labels[k], 200) for k in KEEP_LABELS if isinstance(labels.get(k), str)},
        })
    return alerts


def host_of(v: str | None) -> str | None:
    """'jobs1', 'jobs1:9100', 'http://node2.acme.example:9100/metrics' → the short host name, lower case."""
    if not v:
        return None
    host = v.split("//")[-1].split("/")[0]
    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return host.split(".")[0].lower() or None


def match(alerts: list[dict], resources: list[dict]) -> list[dict]:
    """Gives each alert its `target`, and `elsewhere: true` to one whose NAMING labels name a node or a guest that is not in `resources`."""
    guests_by_name: dict[str, dict] = {}
    guests: set[tuple[str, str]] = set()
    nodes: dict[str, str] = {}
    for r in resources:
        if r.get("type") in ("qemu", "lxc") and isinstance(r.get("vmid"), int) and isinstance(r.get("name"), str):
            guests_by_name.setdefault(r["name"].lower(), r)
            guests.add((str(r["vmid"]), r["name"]))
        elif r.get("type") == "node" and isinstance(r.get("node"), str):
            nodes[r["node"].lower()] = r["node"]
    for a in alerts:
        target = None
        h = None if a["vuln"] else host_of(a["labels"].get("instance"))
        if h and h in guests_by_name:
            g = guests_by_name[h]
            target = {"kind": "guest", "vmid": g["vmid"], "node": g.get("node"), "name": g.get("name")}
        elif h and h in nodes:
            target = {"kind": "node", "node": nodes[h]}
        a["target"] = target
        node, guest, vmid = (a["labels"].get(x) for x in NAMING)
        if (node and node.lower() not in nodes) or ((guest or vmid) and not any(vmid in (None, "", v) and guest in (None, "", n) for v, n in guests)):
            a["elsewhere"] = True
    alerts.sort(key=lambda a: (a["vuln"], SEVERITY_ORDER.get(a["severity"], 5), a["name"], a["labels"].get("unit") or "",
                               str(a.get("since"))))
    return alerts


def for_person(answer: dict, sees_all: bool) -> dict:
    """An alert that matches no guest and no node can be about any cluster: only who sees all of them gets it. One that comes from a host here
    but names a node or a guest that is not here is given to the others without its texts and those names."""
    def cut(a: dict) -> dict:
        return a if not a.get("elsewhere") else {**a, "summary": None, "description": None, "size_gib": None,
                                                 "labels": {k: v for k, v in a["labels"].items() if k not in (*NAMING, "reason")}}
    return answer if sees_all else {**answer, "data": [cut(a) for a in answer["data"] if a.get("target")], "hidden": True}


def register(app: FastAPI, o) -> None:
    url = o.settings.alerts_url
    http = httpx.AsyncClient(timeout=httpx.Timeout(3.0), follow_redirects=False, trust_env=False,
                             headers={"Accept": "application/json", "User-Agent": "overvisor-api"})
    o.extra["alerts_http"] = http

    async def fetch_alerts() -> list[dict]:
        try:
            resp = await http.get(url)
        except httpx.HTTPError as e:
            log.warning("alerts: %s unreachable: %s", urlsplit(url).netloc, type(e).__name__)
            raise PveUnreachable("Alertmanager unreachable") from None
        if resp.status_code != 200:
            log.warning("alerts: %s answered %s", urlsplit(url).netloc, resp.status_code)
            raise AlertsUnavailable(f"Alertmanager answered {resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            raise AlertsUnavailable("Alertmanager's answer is not JSON") from None
        return parse(body)

    async def current() -> dict:
        """For the API itself: what a person may see of it is `for_person`."""
        out = await _alerts()
        if o.extra.get("only_matched"):
            # CLU-01: one Alertmanager watches every cluster's hosts; a cluster other than the default shows only the alerts
            # that match its own nodes and guests (the unmatched, cluster-level ones belong to the default cluster).
            out = {**out, "data": [a for a in out["data"] if a.get("target")]}
        return out

    o.extra["alerts_current"] = current

    @app.get("/api/v1/alerts")
    async def alerts(request: Request):
        out = for_person(await current(), o.ctx.roles.sees_all(o.kit.identity(request)))
        return {**out, "data": [{k: v for k, v in a.items() if k != "elsewhere"} for a in out["data"]]}  # that mark is for the API itself

    async def _alerts():
        if not url:
            return {"data": [], "configured": False, "fetched_at": o.ctx.wall(), "stale": False}
        try:
            r = await o.cache.get("alerts", TTL, fetch_alerts)
        except (PveUnreachable, AlertsUnavailable) as e:
            return {"data": [], "configured": True, "error": str(e), "fetched_at": o.ctx.wall(), "stale": True}
        try:
            res = (await o.cached("resources", 5, lambda: o.client.get("/cluster/resources"))).value or []
        except PveError:
            res = None  # alerts without targets beat no alerts
        data = match([dict(a, labels=dict(a["labels"])) for a in r.value], res or [])
        return {"data": data, "configured": True, "fetched_at": r.fetched_at, "stale": r.stale, **({"unmatched": True} if res is None else {})}
