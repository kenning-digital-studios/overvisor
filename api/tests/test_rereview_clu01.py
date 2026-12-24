# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLU-01 re-review. Tests named FINDING_* each prove one problem that was found and is now fixed.
The others pin down behaviour that is right (the env fallback)."""
import json

import pytest

from app.clusters import ConfigError, parse_registry
from tests.conftest import ENDPOINTS
from tests.test_clu01 import entry, lab2, two  # noqa: F401  (fixtures)

G = 2**30
ACME_PVE_ID = "bgsbcjzdkmhxuqz2phu6"


# ---- H1: db1_check was the monitoring's rule ----
# N1-01: the monitoring's tier-blind weekly rule (vm_rightsize_n1_failures) was retired. The tests of the old rule are gone with it.


# ---- H2: what is left of duplicate detection ----

def test_FINDING_duplicate_is_served_while_its_own_identity_recheck_waits(two, upstream, lab2):
    """lab2's entry is the same Proxmox cluster as acme-lab. lab2 is unreachable while the API starts, so its
    identity check fails and sets identify_after = now + IDENTIFY_RETRY (30 s). lab2 answers again 1 s later: until
    the 30 s are up, ClusterRoute neither re-checks lab2's cluster-id nor refuses it, and hands every request
    (writes included) to lab2's app. The fix's own comment says a non-default cluster is served only once its
    cluster-id has been compared."""
    lab2.cluster_id = ACME_PVE_ID
    lab2.broken = True
    c = two()
    rt = c.app.state.clusters["lab2"]
    assert not rt.identity_checked and rt.identify_after > 0
    lab2.broken = False
    r = c.get("/api/v1/clusters/lab2/cluster/resources")
    assert r.status_code == 409, (r.status_code, "lab2 (a duplicate of acme-lab) was served before its identity check")


# ---- L1: the env fallback still loads ----

def test_env_fallback_is_not_held_to_the_ip_rule(settings):
    """The IP-only rule is in parse_registry; the env fallback (no clusters.json) does not go through it."""
    import dataclasses

    from app.clusters import from_settings
    s = dataclasses.replace(settings, endpoints=["https://node2.home.arpa:8006", *ENDPOINTS[1:]])
    got = from_settings(s)
    assert got.id == "acme-lab" and got.endpoints[0] == "https://node2.home.arpa:8006"


def test_registry_ip_rule_error_text():
    with pytest.raises(ConfigError) as e:
        parse_registry(json.dumps([entry(endpoints=["https://lab2-a.example:8006"])]))
    assert "must name the node by IP address" in str(e.value) and "lab2" in str(e.value)


# ---- new: suggestions still check memory in use; N+1 now counts configured memory + reserve ----


# ---- L4: <state dir>/legacy-cluster ----

def test_legacy_file_is_0640_written_once_and_a_read_only_dir_falls_back(tmp_path):
    import os
    import stat

    from app.audit import LEGACY_FILE, legacy_cluster
    old = os.umask(0o022)
    try:
        assert legacy_cluster(str(tmp_path), "acme-lab") == "acme-lab"
    finally:
        os.umask(old)
    f = tmp_path / LEGACY_FILE
    assert stat.S_IMODE(f.stat().st_mode) == 0o640 and f.read_text() == "acme-lab\n"
    assert legacy_cluster(str(tmp_path), "lab2") == "acme-lab" and f.read_text() == "acme-lab\n"
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        assert legacy_cluster(str(ro), "lab2") == "lab2" and not (ro / LEGACY_FILE).exists()
    finally:
        ro.chmod(0o700)
