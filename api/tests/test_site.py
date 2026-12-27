# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01: site.json (app/site.py), the settings that have no default, and node names that are never guessed."""
import json
from pathlib import Path

import pytest

from app.clusters import load_registry, parse_registry
from app.config import ConfigError, load_settings
from app.site import SiteError, load_site, parse_site
from tests.conftest import ENDPOINTS, SITE_FILE, TOKEN_ID

EXAMPLES = Path(SITE_FILE).parent
MIN = {"source_url": "https://git.example.com/p", "tags": {"pinned": None, "critical": None, "template": None}}
ENV = {"OVERVISOR_SITE_FILE": SITE_FILE, "OVERVISOR_CLUSTERS_FILE": "/dev/null", "PVE_ENDPOINTS": ",".join(ENDPOINTS),
       "PVE_TOKEN_ID": TOKEN_ID, "OVERVISOR_CLUSTER_ID": "acme-lab"}


def test_the_shipped_examples_are_valid():
    s = load_settings(ENV)
    assert s.origin == "https://overvisor.acme.example" and s.tenant_id == "00000000-0000-0000-0000-000000000000"
    assert (s.site.tags.pinned, s.site.tags.critical, s.site.tags.template) == ("pinned", "critical", "template")
    got = parse_registry((EXAMPLES / "clusters.json").read_text())
    assert [c.id for c in got] == ["acme-lab"]


def test_with_a_registry_the_pve_lines_are_not_needed():
    env = {k: v for k, v in ENV.items() if not k.startswith("PVE_") and k != "OVERVISOR_CLUSTER_ID"}
    env["OVERVISOR_CLUSTERS_FILE"] = str(EXAMPLES / "clusters.json")
    s = load_settings(env)
    assert load_registry(s, env)[0][0].endpoints[0] == "https://10.20.0.21:8006"


@pytest.mark.parametrize("change,why", [
    ({"OVERVISOR_SITE_FILE": "/nonexistent/site.json"}, "site.json is required"),
    ({"OVERVISOR_SITE_FILE": "/dev/null"}, "site.json is required"),
    ({"OVERVISOR_TENANT_ID": "00000000-0000-0000-0000-00000000000f"}, "differ: set it in one place"),
    ({"OVERVISOR_ORIGIN": "https://other.acme.example"}, "differ: set it in one place"),
])
def test_a_missing_or_contradicting_setting_stops_the_process(change, why):
    with pytest.raises(ConfigError) as e:
        load_settings({**ENV, **change})
    assert why in str(e.value)


def test_the_one_clusters_id_has_no_default():
    env = {k: v for k, v in ENV.items() if k != "OVERVISOR_CLUSTER_ID"}
    with pytest.raises(ConfigError) as e:
        load_registry(load_settings(env), env)
    assert "OVERVISOR_CLUSTER_ID must be set" in str(e.value)
    env = {**ENV, "OVERVISOR_CLUSTER_NAME": "Acme lab", "OVERVISOR_SITE": "Head office"}
    c = load_registry(load_settings(env), env)[0][0]
    assert (c.id, c.name, c.site) == ("acme-lab", "Acme lab", "Head office")


@pytest.mark.parametrize("bad,why", [
    ("{", "not valid JSON"),
    ([], "must be an object"),
    ({**MIN, "tag": {}}, "unknown key(s) tag"),
    ({"source_url": MIN["source_url"]}, "missing tags"),
    ({**MIN, "tags": {"pinned": "x"}}, "missing critical, template"),
    ({**MIN, "tags": {**MIN["tags"], "pinned": "a", "critical": "A"}}, "two meanings"),
    ({**MIN, "tags": {**MIN["tags"], "pinned": "a b"}}, "tags.pinned"),
    ({**MIN, "tags": {**MIN["tags"], "colors": {"prod": "pink"}}}, "tags.colors"),
    ({"tags": MIN["tags"]}, "source_url is required"),
    ({**MIN, "source_url": "javascript:alert(1)"}, "source_url is required"),
    ({**MIN, "source_url": "https://git.example.com/{sha}"}, "source_url is required"),
    ({**MIN, "timezone": "Mars/Olympus"}, "IANA"),
    ({**MIN, "timezone": "../etc/passwd"}, "IANA"),
    ({**MIN, "sign_in": {"tenant": "x"}}, "unknown key(s) tenant"),
    ({**MIN, "primary_ip": {"skip_ranges": ["nope"]}}, "skip_ranges"),
    ({**MIN, "backup_locations": [{"name": "a", "storages": ["s1"]}, {"name": "b", "storages": ["s1"]}]}, "one location only"),
    ({**MIN, "deploy": {"default_template": "901"}}, "default_template"),
])
def test_site_json_is_refused_with_the_key(bad, why):
    with pytest.raises(SiteError) as e:
        parse_site(bad if isinstance(bad, str) else json.dumps(bad))
    assert why in str(e.value)


def test_source_url_names_the_running_build():
    s = parse_site(json.dumps({**MIN, "source_url": "https://git.example.com/p/tree/{ref}"}))
    assert s.source("2026.12.24-1", "a" * 40) == "https://git.example.com/p/tree/" + "a" * 40
    assert s.source() == "https://git.example.com/p/tree/"  # an unstamped build


def test_the_browser_gets_the_policy_but_no_sign_in_ids_or_alerts_url(make):
    r = make().get("/api/v1/site")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"name", "source_url", "timezone", "tags", "primary_ip", "deploy", "default_cluster"}
    assert "00000000-0000" not in r.text and "9093" not in r.text
    assert body["source_url"].endswith("0" * 40)
    assert make().get("/api/v1/meta").json()["source_url"] == body["source_url"]


def test_site_needs_a_sign_in_like_every_other_route(make):
    assert make(role=None).get("/api/v1/site").status_code == 401


def test_node_names_come_from_the_cluster_only(make, upstream):
    """GEN-01: no naming pattern. Unread: the list is fetched first; unknown: 400; unreadable: 503, nothing sent."""
    c = make(nodes_known=False)
    assert c.get("/api/v1/nodes/pve77/storage").status_code == 400
    assert not [x for x in upstream.calls if "pve77" in x.url.path]
    upstream.calls.clear()
    c2 = make(nodes_known=False)
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    r = c2.get("/api/v1/nodes/node2/storage")
    assert r.status_code == 503 and r.json()["error"] == "cluster_unreachable"
    assert not [x for x in upstream.calls if "/nodes/" in x.url.path]


def test_named_backup_locations_join_pbs_storages_only():
    from app.content import backup_locations
    sts = [{"storage": "a", "type": "pbs", "server": "pbs.acme.example", "datastore": "vault"},
           {"storage": "b", "type": "pbs", "server": "10.20.0.34", "datastore": "vault"},
           {"storage": "c", "type": "dir"}]
    assert [x["storages"] for x in backup_locations(sts)] == [["a"], ["b"], ["c"]]
    assert [x["storages"] for x in backup_locations(sts, (("Vault", ("a", "b", "c")),))] == [["a", "b"], ["c"]]


def test_load_site_reads_the_file(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(MIN))
    assert load_site(str(p)).timezone == "Etc/UTC"
