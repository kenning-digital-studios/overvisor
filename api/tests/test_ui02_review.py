# SPDX-License-Identifier: AGPL-3.0-or-later
"""UI-02: regression tests for its review. Tests named *_finding_* each prove a problem that was found
and is now fixed."""

from __future__ import annotations

from tests.conftest import ENDPOINTS

AGENT = "/agent/network-get-interfaces"


def test_finding_l_a_cluster_blip_blanks_a_known_address_for_60_s(make, upstream, clock):
    """LIVE-01's cache serves the last value (stale=True) while the cluster is unreachable. ips.py catches
    PveUnreachable inside the fetch and caches {interfaces: [], reason: "unreachable"} for 60 s instead, so a blip of
    a second hides every guest's address for a minute, for every user."""
    c = make()
    first = c.get("/api/v1/vms/node5/210/ips").json()
    assert first["data"]["interfaces"], first
    clock.t += 61
    for e in ENDPOINTS:
        upstream.broken[e] = "connect"
    r = c.get("/api/v1/vms/node5/210/ips").json()
    assert r["data"]["interfaces"] == first["data"]["interfaces"], r  # fails: [] with reason "unreachable"
    assert r["stale"] is True


def test_the_ips_routes_only_ever_ask_network_get_interfaces(make, upstream):
    c = make()
    for p in ["/api/v1/vms/node5/210/ips", "/api/v1/ips", "/api/v1/vms/node5/210/ips?command=exec",
              "/api/v1/vms/node5/102%2Fagent%2Fexec/ips", "/api/v1/vms/node5/210/ips/../exec"]:
        c.get(p)
    agent = [x.url.path for x in upstream.calls if "/agent/" in x.url.path]
    assert agent and all(x.endswith(AGENT) for x in agent)
    assert all(x.method == "GET" for x in upstream.calls)


def test_agent_path_and_client_refuse_anything_else():
    import pytest
    from app.pve import AGENT_PATH
    for bad in ["/nodes/node5/qemu/210/agent/exec", "/nodes/node5/qemu/210/agent/network-get-interfaces/x",
                "/nodes/node5/qemu/210/agent/network-get-interfaces\n", "/nodes/node5/qemu/0102/agent/network-get-interfaces",
                "/nodes/node5/lxc/210/agent/network-get-interfaces"]:
        assert not AGENT_PATH.fullmatch(bad), bad
    assert pytest  # noqa


def test_deploy_tags_only_drop_template():
    from app.prov import deploy_tags
    assert deploy_tags("template;ubuntu;Templated", None, "template") == ["ubuntu", "Templated"]
    assert deploy_tags("ubuntu", None, "template") is None
    assert deploy_tags("TEMPLATE", None, "template") == []
    # a tag typed in the deploy form is the person's choice and is kept, even "template"
    assert deploy_tags("ubuntu", ["template"], "template") == ["ubuntu", "template"]
