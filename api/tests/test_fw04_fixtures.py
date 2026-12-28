# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 4: what scripts/fixtures/firewall.py prints of the doors to the nodes, for the example data and the browser tests, is what the route says."""
import pytest

from tests.fwlab4 import make_doors  # noqa: F401  (a fixture)
from tests.test_fw01_fixtures import fixtures_firewall
from tests.test_fw02_write import make_lab  # noqa: F401
from tests.test_fw03_fixtures import as_in_the_example, plain


@pytest.fixture
def lab(make_doors):  # noqa: F811
    lab = make_doors()
    lab.up.cluster.resources[:] = [r for r in lab.up.cluster.resources if r.get("vmid") != 250]  # a container of the tests only
    as_in_the_example(lab)
    return lab


def test_the_doors_of_the_cluster_that_can_be_changed(lab):
    want = fixtures_firewall.lab_answers("shared")["doors"]
    got = lab.fire(tail="/doors")
    want["live"], want["on"] = ([{**r, "link": r.get("link")} for r in want[k]] for k in ("live", "on"))
    assert plain({**got, "starts": None}) == plain({**want, "starts": None}) and want["writable"]
    assert got["starts"]["guests"] == want["starts"]["guests"]
    assert {r["verdict"] for r in want["live"]} == {"pass"}
    lab.dc["options"]["enable"] = 0
    got = lab.fire(tail="/doors")
    assert got["on"] == want["on"] and got["enabled"] is False


def test_who_accepts_nothing_new_once_it_is_on(lab):
    lab.dc["options"]["enable"] = 0
    assert lab.fire(tail="/doors")["starts"]["closes"] == [{"vmid": 265, "node": "node1", "name": "queue1"}]


def test_the_example_whose_guard_is_not_set():
    for name in ("acme-lab", "lab2", "held"):
        d = fixtures_firewall.lab_answers(name)["doors"]
        assert not d["writable"] and "blocked" not in {r["verdict"] for r in d["live"] + d["on"]} and "unknown" in {r["verdict"] for r in d["on"] if r["check"] == "console"}
