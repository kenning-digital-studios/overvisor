# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01: verification of the re-review fixes. Tests named FINDING_* each prove one problem that was found and is now fixed.
The others pin down behaviour that is right."""
from tests.conftest import ENDPOINTS
from tests.test_clu01 import lab2, two  # noqa: F401  (fixtures)


def test_FINDING_an_earlier_cluster_down_since_start_blocks_a_healthy_later_one_for_ever(two, upstream, lab2, clock):
    """CLU-01.md §1: "Unreachable clusters are listed as unreachable; they never block the others." R3's gating makes
    every non-default cluster wait until every EARLIER entry has been identified once. acme-lab (the default, entry 1)
    is down while the API starts and stays down (or its read token is revoked: any /cluster/status failure). lab2 is a
    different, healthy Proxmox cluster with its own cluster-id, yet every request to it answers 503
    identity_not_checked, minutes later and after every IDENTIFY_RETRY, for as long as acme-lab is down."""
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    c = two()
    statuses = []
    for _ in range(4):
        clock.t += 31  # past IDENTIFY_RETRY each time: acme-lab is tried again and fails again
        statuses.append(c.get("/api/v1/clusters/lab2/cluster/resources").status_code)
    assert c.app.state.clusters["lab2"].identity_checked  # lab2's own identity is known and unique
    assert statuses == [200] * 4, statuses


def test_the_default_is_never_refused_while_a_later_entry_is_unchecked(two, upstream, lab2):
    lab2.broken = True
    c = two()
    assert c.get("/api/v1/cluster/resources").status_code == 200
    assert c.get("/api/v1/clusters/acme-lab/cluster/resources").status_code == 200


def test_a_later_cluster_recovers_from_503_once_the_earlier_entry_answers(two, upstream, lab2, clock):
    """Not stuck when the earlier entry comes back: the next retry identifies it and lab2 is served."""
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"
    c = two()
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 503
    upstream.broken.clear()
    clock.t += 61  # past IDENTIFY_RETRY and the client's endpoint penalty
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 200
