# SPDX-License-Identifier: AGPL-3.0-or-later
"""Review L4: audit lines written before CLU-01 stay with the cluster that was the default when CLU-01 first ran."""
from app.audit import LEGACY_FILE, Auditor, legacy_cluster


def test_first_start_records_the_default(tmp_path):
    assert legacy_cluster(str(tmp_path), "acme-lab") == "acme-lab"
    assert (tmp_path / LEGACY_FILE).read_text().strip() == "acme-lab"


def test_reordering_clusters_keeps_old_lines_with_their_cluster(tmp_path):
    legacy_cluster(str(tmp_path), "acme-lab")
    assert legacy_cluster(str(tmp_path), "lab2") == "acme-lab"  # lab2 moved to the top of clusters.json later
    lab2 = Auditor(str(tmp_path), cluster="lab2", default_cluster="acme-lab")
    home = Auditor(str(tmp_path), cluster="acme-lab", default_cluster="acme-lab")
    old = {"id": "x", "phase": "attempt"}  # no cluster field
    assert home.owns(old) and not lab2.owns(old)


def test_unwritable_directory_falls_back_to_the_default(tmp_path):
    missing = tmp_path / "nope"
    assert legacy_cluster(str(missing), "acme-lab") == "acme-lab"
