# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01, V1: each registry entry's
last-read Proxmox cluster-id is kept in <state dir>/cluster-ids.json, and an earlier entry that is unreachable never
blocks a healthy later one for longer than IDENTITY_DEADLINE. Mocks only."""
import json
import logging
import os
import stat

from app.main import IDENTITY_DEADLINE, _setup_logging
from app.state import CLUSTER_IDS_FILE, entry_fingerprint, read_cluster_ids, write_cluster_ids
from tests.conftest import ENDPOINTS
from tests.test_clu01 import CA, LAB2_ENDPOINTS, lab2, two  # noqa: F401  (fixtures)

ACME_PVE_ID = "bgsbcjzdkmhxuqz2phu6"
LAB2_PVE_ID = "lab2clusterid00000001"


def fingerprints(settings):
    """The two() fixture's entries, as the API fingerprints them (W2)."""
    return {"acme-lab": entry_fingerprint(settings.endpoints, CA), "lab2": entry_fingerprint(LAB2_ENDPOINTS, CA)}


def persist(state_dir, settings, ids):
    write_cluster_ids(str(state_dir), ids, fingerprints(settings))


def persisted_ids(state_dir):
    return {k: v["id"] for k, v in json.loads((state_dir / CLUSTER_IDS_FILE).read_text()).items()}


def acme_lab_down(upstream):
    for ep in ENDPOINTS:
        upstream.broken[ep] = "connect"


def rows(c):
    return {x["id"]: x for x in c.get("/api/v1/clusters").json()["data"]}


def test_last_read_cluster_ids_are_persisted_atomically_0640(two, state_dir):
    old = os.umask(0o022)
    try:
        two()
    finally:
        os.umask(old)
    f = state_dir / CLUSTER_IDS_FILE
    assert persisted_ids(state_dir) == {"acme-lab": ACME_PVE_ID, "lab2": LAB2_PVE_ID}
    assert stat.S_IMODE(f.stat().st_mode) == 0o640
    assert not [p for p in state_dir.iterdir() if p.name.endswith(".tmp")]


def test_an_unreachable_earlier_entry_is_compared_by_its_persisted_id(two, upstream, lab2, state_dir, settings):
    """acme-lab was read in an earlier run; now it is down from start-up. lab2 (a different cluster) is served at
    once, and /clusters says it was compared with acme-lab's last-read cluster-id."""
    persist(state_dir, settings, {"acme-lab": ACME_PVE_ID})
    acme_lab_down(upstream)
    c = two()
    assert not c.app.state.clusters["acme-lab"].identity_checked
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 200
    lab = rows(c)["lab2"]
    assert lab["duplicate_check"] == "done" and lab["duplicate_check_blocks"] is False
    assert "last-read cluster-id of acme-lab" in lab["duplicate_check_detail"]
    # lab2's own id was added to the file; acme-lab's last-read one is kept
    assert persisted_ids(state_dir) == {"acme-lab": ACME_PVE_ID, "lab2": LAB2_PVE_ID}


def test_a_later_entry_matching_the_persisted_id_is_refused_as_duplicate(two, upstream, lab2, state_dir, settings, caplog):
    """lab2 is acme-lab's Proxmox cluster, and acme-lab is down: lab2 is compared with acme-lab's persisted id → 409."""
    persist(state_dir, settings, {"acme-lab": ACME_PVE_ID})
    lab2.cluster_id = ACME_PVE_ID
    acme_lab_down(upstream)
    with caplog.at_level(logging.ERROR, logger="overvisor.clusters"):
        c = two()
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 409 and r.json()["error"] == "duplicate_cluster"
    assert "compared with its last-read cluster-id" in r.json()["detail"]
    assert rows(c)["lab2"]["state"] == "duplicate"
    assert "lab2 is the same Proxmox cluster as acme-lab" in caplog.text
    # the default is never refused
    assert c.get("/api/v1/clusters/acme-lab/cluster/resources").json().get("error") != "identity_not_checked"


def test_a_never_read_earlier_entry_blocks_only_until_the_deadline(two, upstream, lab2, clock):
    acme_lab_down(upstream)
    c = two()
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 503 and r.json()["error"] == "identity_not_checked"
    lab = rows(c)["lab2"]
    assert lab["duplicate_check"] == "pending" and lab["duplicate_check_blocks"] is True
    clock.t += IDENTITY_DEADLINE
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 200
    lab = rows(c)["lab2"]
    assert lab["duplicate_check"] == "pending" and lab["duplicate_check_blocks"] is False
    assert "acme-lab" in lab["duplicate_check_detail"] and "is served" in lab["duplicate_check_detail"]
    # acme-lab answers later: the check runs and is done
    upstream.broken.clear()
    clock.t += 61
    assert c.get("/api/v1/clusters/lab2/cluster/resources").status_code == 200
    assert rows(c)["lab2"]["duplicate_check"] == "done"


def test_a_duplicate_found_after_the_deadline_is_refused_from_then_on(two, upstream, lab2, clock):
    lab2.cluster_id = ACME_PVE_ID
    acme_lab_down(upstream)
    c = two()
    clock.t += IDENTITY_DEADLINE
    assert c.get("/api/v1/clusters/lab2/me").status_code == 200  # served, check pending (nothing to compare with)
    upstream.broken.clear()
    clock.t += 61
    rows(c)  # /clusters starts acme-lab's re-check
    assert c.get("/api/v1/clusters/lab2/me").status_code == 409


def test_a_stale_persisted_id_is_undone_when_the_earlier_entry_answers(two, upstream, lab2, state_dir, settings, clock):
    """acme-lab's persisted id is (wrongly, e.g. the cluster was rebuilt) lab2's: lab2 is refused while acme-lab is
    down, and served again as soon as acme-lab's real cluster-id is read."""
    persist(state_dir, settings, {"acme-lab": LAB2_PVE_ID})
    acme_lab_down(upstream)
    c = two()
    assert c.get("/api/v1/clusters/lab2/me").status_code == 409
    upstream.broken.clear()
    clock.t += 61
    rows(c)
    assert c.get("/api/v1/clusters/lab2/me").status_code == 200
    assert persisted_ids(state_dir)["acme-lab"] == ACME_PVE_ID


def test_read_cluster_ids_ignores_unknown_ids_bad_values_and_old_or_changed_entries(tmp_path, caplog):
    fp = {"acme-lab": "a" * 64, "lab2": "b" * 64, "site-b": "c" * 64}
    (tmp_path / CLUSTER_IDS_FILE).write_text(json.dumps({
        "acme-lab": {"id": ACME_PVE_ID, "entry": "a" * 64},
        "gone": {"id": "x1", "entry": "a" * 64},
        "lab2": {"id": "bad value!", "entry": "b" * 64},
        "site-b": "lab3id",  # the V1 format: no fingerprint
    }))
    with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
        assert read_cluster_ids(str(tmp_path), fp) == {"acme-lab": ACME_PVE_ID}
    assert caplog.text.count("ignored") == 3 and "written before W2" in caplog.text
    (tmp_path / CLUSTER_IDS_FILE).write_text("[1, 2]")
    assert read_cluster_ids(str(tmp_path), fp) == {}
    assert read_cluster_ids(str(tmp_path / "missing"), fp) == {}


def test_an_unwritable_state_dir_warns_and_goes_on(tmp_path, caplog):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
            assert write_cluster_ids(str(ro), {"acme-lab": ACME_PVE_ID}, {"acme-lab": "a" * 64}) is False
        assert "cannot be written" in caplog.text and not list(ro.iterdir())
    finally:
        ro.chmod(0o700)


# ---- verification W2: a persisted id counts only for the configuration it was read through ----

def test_entry_fingerprint_changes_with_endpoints_or_ca_but_not_their_order(tmp_path):
    a, b = tmp_path / "a.pem", tmp_path / "b.pem"
    a.write_text("CA one")
    b.write_text("CA two")
    eps = ("https://10.0.0.1:8006", "https://10.0.0.2:8006")
    base = entry_fingerprint(eps, str(a))
    assert entry_fingerprint(tuple(reversed(eps)), str(a)) == base
    assert entry_fingerprint(eps[:1], str(a)) != base
    assert entry_fingerprint(eps, str(b)) != base
    a.write_text("CA one, replaced")
    assert entry_fingerprint(eps, str(a)) != base


def test_a_persisted_id_from_an_earlier_configuration_of_the_entry_is_ignored(two, upstream, lab2, state_dir,
                                                                             settings, clock, caplog, request):
    """acme-lab's entry once pointed at lab2's nodes (persisted id = lab2's, fingerprint of THAT entry); it was
    corrected and is down at the next start: its old id is ignored, lab2 is served (after the deadline, with the
    check pending, as for an entry never read)."""
    # As in test_clu01_fix2.py: the app's first start turns off `propagate` on its loggers, and pytest listens only to those that had it off
    # before the test. Without these lines the warning was seen or not depending on whether an earlier test had started the app.
    _setup_logging()
    log = logging.getLogger("overvisor.clusters")
    log.addHandler(caplog.handler)
    request.addfinalizer(lambda: log.removeHandler(caplog.handler))
    write_cluster_ids(str(state_dir), {"acme-lab": LAB2_PVE_ID}, {"acme-lab": entry_fingerprint(LAB2_ENDPOINTS, CA)})
    acme_lab_down(upstream)
    with caplog.at_level(logging.WARNING, logger="overvisor.clusters"):
        c = two()
    assert "acme-lab ignored: its endpoints or CA changed" in caplog.text
    assert c.app.state.clusters["acme-lab"].persisted_cluster_id is None
    clock.t += IDENTITY_DEADLINE
    assert [c.get("/api/v1/clusters/lab2/cluster/resources").status_code for _ in range(3)] == [200] * 3
    assert rows(c)["lab2"]["duplicate_check"] == "pending"
