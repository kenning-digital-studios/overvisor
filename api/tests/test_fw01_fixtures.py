# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01: fixtures/acme-lab/firewall*.json (scripts/fixtures/firewall.py): what Proxmox answers has the shapes of apidoc and holds
every case that the page shows; what the script prints as the API's answers is what the API's own routes say."""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import certifi
import httpx
import pytest
from fastapi.testclient import TestClient

from app.clusters import ClusterEntry
from app.main import create_app
from tests import apidoc, lab2mock, pvemock
from tests.conftest import APP_IP, TOKEN_ID
from tests.pvemock import load

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "fixtures" / "firewall.py"
_spec = importlib.util.spec_from_file_location("fixtures_firewall", SCRIPT)
fixtures_firewall = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fixtures_firewall)
LAB2 = load("firewall-lab2")
ANSWERS, LAB2_ANSWERS = fixtures_firewall.lab_answers("acme-lab"), fixtures_firewall.lab_answers("lab2")
UNREAD = 291  # license1: the mock refuses it (pvemock.FW_UNREADABLE)


def data(resp):
    assert resp.status_code == 200, resp.text
    return resp.json()["data"]


def problems(value, schema, at=""):
    """Where a value does not fit apidoc's `returns`. `digest` and `errors` of a rule: only the source has them."""
    if schema["type"] == "array":
        return [p for i, v in enumerate(value) for p in problems(v, schema["items"], f"{at}[{i}]")]
    out = []
    props = schema["properties"]
    for k, v in value.items():
        if k not in props:
            out += [] if k in ("digest", "errors", "ipversion") else [f"{at}.{k}: not in apidoc"]
            continue
        kind = props[k]["type"]
        if not isinstance(v, {"string": str, "integer": int, "boolean": int}[kind]) or (kind == "boolean" and v not in (0, 1)):
            out.append(f"{at}.{k}: {v!r} is no {kind}")
        if props[k].get("enum") and v not in props[k]["enum"]:
            out.append(f"{at}.{k}: {v!r} not in the enum")
    return out + [f"{at}.{k}: missing" for k, p in props.items() if not p.get("optional") and k not in value]


@pytest.mark.parametrize("raw", [load("firewall"), LAB2], ids=["acme-lab", "lab2"])
def test_the_shapes_are_apidocs(raw):
    for path, value in raw["paths"].items():
        assert problems(value, apidoc.index()[apidoc.template_of(path)]["info"]["GET"]["returns"], path) == []


def test_the_answers_are_the_apis(make):
    c = make()
    got = data(c.get("/api/v1/firewall"))
    # the guest that the mock refuses: a group is not called unused while it was not read
    assert [(e["scope"], e["vmid"], e["error"]) for e in got["errors"]] == [
        ("guest.options", UNREAD, "not_permitted"), ("guest.rules", UNREAD, "not_permitted")]
    want = ANSWERS["firewall"]
    assert {k: got[k] for k in ("cluster", "nodes", "aliases", "ipsets")} == {k: want[k] for k in ("cluster", "nodes", "aliases", "ipsets")}
    by, want_by = ({g["group"]: g for g in d["groups"]} for d in (got, want))
    assert {**by["webservers"], "used_by_partial": False} == want_by["webservers"] and by["webservers"]["used_by_partial"]
    assert by["backup-clients"]["rules"][0]["why"] == ["unknown"] and want_by["backup-clients"]["rules"][0]["why"] == ["group_unused"]
    rows, want_rows = ({g["vmid"]: g for g in d["guests"]} for d in (data(c.get("/api/v1/firewall/guests")), ANSWERS["guests"]))
    assert rows.pop(UNREAD)["state"] == "unknown" and want_rows.pop(UNREAD)["state"] == "off"
    assert rows == want_rows
    for r in pvemock.RESOURCES:
        if r["type"] in ("qemu", "lxc") and r["vmid"] != UNREAD:
            assert data(c.get(f"/api/v1/vms/{r['node']}/{r['vmid']}/firewall")) == ANSWERS["vms"][str(r["vmid"])], r["vmid"]


def test_the_script_prints_the_answers():
    r = subprocess.run([sys.executable, str(SCRIPT), "lab2"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and json.loads(r.stdout) == LAB2_ANSWERS
    assert {(r["vmid"], r["node"]) for r in lab2mock.RESOURCES if r["type"] == "qemu"} == {
        (g["vmid"], g["node"]) for g in LAB2_ANSWERS["guests"]["guests"]}


def test_nothing_was_unread_in_the_printed_answers():
    for a in (ANSWERS, LAB2_ANSWERS):
        assert a["firewall"]["errors"] == a["guests"]["errors"] == [] and all(v["errors"] == [] for v in a["vms"].values())


def test_acme_lab_holds_every_case():
    d, guests = ANSWERS["firewall"], {g["vmid"]: g for g in ANSWERS["guests"]["guests"]}
    assert d["cluster"]["enabled"]
    nodes = {n["node"]: n for n in d["nodes"]}
    assert (nodes["node5"]["host_enabled"], nodes["node5"]["state"], nodes["node2"]["backend"]) == (False, "off", "nftables")
    forward = next(r for r in d["cluster"]["rules"] if r["type"] == "forward")
    # node2 cannot apply its files: until phase 3 this said that the rule filters there
    assert [(a["node"], a["why"]) for a in forward["applies"] if "needs_nftables" not in a["why"]] == [("node2", ["unknown"])]
    assert nodes["node2"]["state"] == "unknown" and "rule 4 of the cluster has an error" in nodes["node2"]["state_detail"]
    assert [n for n, x in nodes.items() if "state_detail" in x] == ["node2"]
    assert [r["why"] for r in d["cluster"]["rules"] if not r["active"]] == [["unknown"], ["rule_off"], ["rule_error"]]
    used = {g["group"]: [u["vmid"] for u in g["used_by"]] for g in d["groups"]}
    assert used == {"webservers": [251, 252], "backup-clients": []}
    assert any(e["nomatch"] for s in d["ipsets"] if s["name"] == "management" for e in s["entries"]) and d["aliases"]
    assert [e["cidr"] for s in d["ipsets"] if s["name"] == "management" for e in s["entries"] if e["errors"]] == ["dc/old-office"]
    assert [(g["group"], g["used_by_partial"]) for g in d["groups"]] == [("backup-clients", False), ("webservers", False)]
    assert guests[251]["state"] == guests[252]["state"] == "active" and guests[252]["node"] == "node5"
    assert guests[205]["state"] == "nic_off" and guests[205]["enabled"]
    assert guests[236]["state"] == "off" and guests[236]["nics"][0]["firewall"]
    assert guests[265]["rules"] == 2 and guests[265]["rules_on"] == 0 and guests[265]["state"] == "active"
    assert guests[227]["state"] == "unknown" and guests[227]["state_detail"] == nodes["node2"]["state_detail"] and not guests[227]["verified"]
    assert [r["why"] for r in ANSWERS["vms"]["224"]["rules"]] == [[], ["nic_off"]]
    assert [r["why"] for r in ANSWERS["vms"]["248"]["rules"]] == [["group_missing"], []] and guests[248]["state"] == "active"
    assert not set(ANSWERS["vms"]["248"]["groups"]) & set(used)


def test_lab2_has_rules_and_its_firewall_is_off(settings, clock, jwks, upstream, tmp_path):
    lab = lab2mock.Lab2()

    def handler(request):
        path = request.url.path[len("/api2/json"):]
        if path in LAB2["paths"]:
            return httpx.Response(200, json={"data": LAB2["paths"][path]})
        parts = path.split("/")
        if parts[-2] == "firewall" and "qemu" in parts:
            return httpx.Response(200, json={"data": LAB2["no_file"][parts[-1]]})
        if parts[-1] == "config":
            return httpx.Response(200, json={"data": LAB2["nets"][parts[-2]]})
        return lab.handler(request)
    upstream.router.route(host__regex=lab2mock.LAB2_HOST_RE, port=8006).mock(side_effect=handler)
    token = tmp_path / "lab2-token"
    token.write_text(lab2mock.LAB2_SECRET)
    clusters = [ClusterEntry(id="acme-lab", name="acme-lab", site="Head office", endpoints=settings.endpoints, ca=certifi.where(),
                             read_token_id=TOKEN_ID, read_token_file=settings.token_file),
                ClusterEntry(id="lab2", name="lab2", site="Lab rack", endpoints=lab2mock.LAB2_ENDPOINTS, ca=certifi.where(),
                             read_token_id=lab2mock.LAB2_TOKEN_ID, read_token_file=str(token))]
    app = create_app(settings, clusters=clusters, jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
    with TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000") as c:
        c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), role='viewer')}"
        base = "/api/v1/clusters/lab2"
        assert data(c.get(f"{base}/firewall")) == LAB2_ANSWERS["firewall"]
        assert data(c.get(f"{base}/firewall/guests")) == LAB2_ANSWERS["guests"]
        assert data(c.get(f"{base}/vms/lab-a/201/firewall")) == LAB2_ANSWERS["vms"]["201"]
    d = LAB2_ANSWERS["firewall"]
    rules = d["cluster"]["rules"] + [r for n in d["nodes"] for r in n["rules"]] + [r for g in d["groups"] for r in g["rules"]] + LAB2_ANSWERS["vms"]["201"]["rules"]
    assert not d["cluster"]["enabled"] and len(rules) == 4 and all(r["why"] == ["cluster_off"] for r in rules)
    assert {n["state"] for n in d["nodes"]} | {g["state"] for g in LAB2_ANSWERS["guests"]["guests"]} == {"cluster_off"}
