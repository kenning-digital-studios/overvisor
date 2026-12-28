# SPDX-License-Identifier: AGPL-3.0-or-later
"""FW-01 phase 3: what scripts/fixtures/firewall.py prints of the cluster's objects, for the example data and the browser tests, is what the routes say."""
import json
from pathlib import Path

import pytest

from tests.fwlab import make_dc  # noqa: F401  (a fixture)
from tests.test_fw01_fixtures import fixtures_firewall
from tests.test_fw02_write import make_lab  # noqa: F401

FILES = Path(__file__).resolve().parents[2] / "fixtures" / "clu-01-synthetic"


def plain(value):
    """Without the digests: the test cluster works them out of the rows, the example data has invented ones. Whether there is one stays."""
    if isinstance(value, dict):
        return {k: (v is not None) if k in ("digest", "entries_digest") else plain(v) for k, v in value.items()}
    return [plain(v) for v in value] if isinstance(value, list) else value


def as_in_the_example(lab):
    """The containers of the example data have no firewall options; the test cluster gives every guest it is asked for a firewall that is on."""
    for r in lab.up.cluster.resources:
        if r.get("type") == "lxc" and r["vmid"] != 250:
            lab.fw.state(r["node"], "lxc", r["vmid"])["options"].pop("enable", None)


@pytest.fixture
def lab(make_dc):  # noqa: F811
    lab = make_dc(admin_sources=("10.20.9.0/28",))  # phase 4: without it what reaches a node cannot be changed
    lab.up.cluster.resources[:] = [r for r in lab.up.cluster.resources if r.get("vmid") != 250]  # a container of the tests only
    as_in_the_example(lab)
    return lab


def test_the_cluster_whose_objects_can_be_changed(lab):
    want = fixtures_firewall.lab_answers("shared")
    assert plain(lab.fire()) == plain(want["firewall"])
    assert plain(lab.fire(tail="/objects")) == plain(want["objects"]) and want["objects"]["writable"]
    assert plain(lab.fire(tail="/guests")) == plain(want["guests"])
    for guest in ("node1/251", "node5/252", "node2/227", "node3/205"):
        if guest.split("/")[1] in want["vms"]:
            assert plain({**lab.fire(guest), "writable": False, "write_blocked": None}) == plain({**want["vms"][guest.split("/")[1]], "write_blocked": None}), guest


def test_the_example_whose_guard_is_not_set(make_dc):  # noqa: F811
    want = fixtures_firewall.lab_answers("acme-lab")["objects"]
    assert plain(make_dc(sources=()).fire(tail="/objects"))["write_blocked"] == want["write_blocked"] and not want["writable"]
    assert {o["write_blocked"] for k in ("groups", "aliases", "ipsets") for o in want[k]} == {None}


@pytest.mark.parametrize("name, file", [("acme-lab", "firewall-acme-lab"), ("lab2", "firewall-lab2"), ("shared", "firewall-shared"), ("held", "firewall-held")])
def test_the_files_are_the_scripts(name, file):
    assert json.loads((FILES / f"{file}.json").read_text()) == fixtures_firewall.lab_answers(name)
