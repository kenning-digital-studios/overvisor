# SPDX-License-Identifier: AGPL-3.0-or-later
"""scripts/deploy.sh --rollback and the keys of clusters.json and site.json (stubs only, tests/deployharness.py). The version
to go back to refuses a key it does not know and does not start, so the rollback stops before it changes anything. Which
keys it knows is read from its own code."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from tests.deployharness import Rig, git
from tests.test_deploy01_review import edit_state, tree_digest
from tests.test_deploy_pbs import setup

pytestmark = pytest.mark.skipif(shutil.which("flock") is None, reason="deploy.sh needs flock (util-linux)")
APP = Path(__file__).resolve().parents[1] / "app"
NEW = {name: (APP / name).read_text() for name in ("clusters.py", "site.py")}
BASE = ["id", "name", "site", "endpoints", "ca", "read_token_id", "read_token_file", "ops_token_id", "ops_token_file"]
SITE_KEYS = 'KEYS = {"name", "source_url", "timezone", "tags", "backup_servers"}\n'


def reader(keys, guard=None):
    """An older clusters.py. It raises when run: the check only reads it."""
    text = f"KEYS = {{{', '.join(map(repr, keys))}}}\nraise RuntimeError('the older code was run')\n"
    if guard is not None:
        text += f"def _firewall_guard(v, cid):\n    names = {tuple(guard)!r}\n"
    return text


OLD = reader(BASE)


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def entry(cid="acme-lab", **more):
    return {"id": cid, "endpoints": ["https://10.20.0.21:8006"], "ca": "/run/secrets/pve/ca.pem",
            "read_token_id": "overvisor@pve!console", "read_token_file": "/run/secrets/pve/token"} | more


def deployed(rig, clusters=OLD, site=SITE_KEYS):
    """The working tree's version was deployed over one with these readers (None: it has none). Returns the two files."""
    was = rig.running
    app = rig.opt / "api/app"
    app.mkdir(parents=True)

    def commit(files, msg, day):
        for name, text in files.items():
            (app / name).unlink(missing_ok=True)
            if text is not None:
                (app / name).write_text(text)
        git(rig.opt, "add", "-A")
        git(rig.opt, "commit", "-q", "--allow-empty", "-m", msg, env={"GIT_COMMITTER_DATE": f"2026-12-{day}T18:00:00Z"})
        return git(rig.opt, "rev-parse", "HEAD")

    rig.running = commit({"clusters.py": clusters, "site.py": site, "other.py": ""}, "running release", 14)
    rig.target = commit(NEW, "new release", 15)
    git(rig.opt, "push", "-q", "-f", "origin", "HEAD:main")
    git(rig.opt, "checkout", "-q", "--detach", rig.running)
    (rig.opt / ".env").write_text((rig.opt / ".env").read_text().replace(was, rig.running))

    def relabel(st):
        for iid in ("sha256:app-old", "sha256:api-old"):
            st["store"][iid]["labels"]["org.opencontainers.image.revision"] = rig.running
    edit_state(rig, relabel)
    site_file = setup(rig, None, env=None, stat={})
    registry = rig.tmp / "clusters.json"
    registry.write_text(json.dumps([entry()]))
    env = rig.opt / ".env"
    env.write_text(env.read_text() + f"OVERVISOR_CLUSTERS_FILE={registry}\n")
    rig.scenario["stat"][str(registry)] = "regular file|0:0|644"
    rig.save_scenario()
    res = rig.deploy("main")
    assert res.last.startswith("DEPLOY_OK") and res.last.endswith(rig.target), res.out[-3000:]
    return registry, site_file


def stops(rig, *phrases):
    before, state = tree_digest(rig.opt, rig.host, rig.home), rig.state()
    res = rig.deploy("--rollback")
    assert res.rc != 0 and res.last == "ROLLBACK_FAILED rollback", res.out[-3000:]
    assert len(re.findall(r"^STOP \(rollback\):.*nothing has been changed", res.out, re.M)) == 1, res.out[-3000:]
    for p in phrases:
        assert p in res.out, (p, res.out[-3000:])
    assert tree_digest(rig.opt, rig.host, rig.home) == before and rig.state() == state
    assert res.mutations() == []
    return res


def goes_back(rig):
    res = rig.deploy("--rollback")
    assert res.rc == 0 and res.last.startswith("ROLLBACK_OK ") and res.last.endswith(rig.running), res.out[-3000:]
    assert git(rig.opt, "rev-parse", "HEAD") == rig.running
    return res


@pytest.mark.parametrize("key, value", [("access", {"view": ["g1"], "admin": []}), ("alerts_url", ""), ("firewall_guard", {}),
                                        ("node_config", True), ("sdn_config", False), ("incoming_token_id", "a@pve!b"),
                                        ("incoming_token_file", "/run/secrets/pve/in"), ("a_later_key", None)])
def test_each_new_key_stops_it_naming_cluster_and_key(rig, key, value):
    registry, _ = deployed(rig)
    registry.write_text(json.dumps([entry("acme-one"), entry("acme-two", **{key: value})]))
    res = stops(rig, str(registry), f'cluster "acme-two": the key "{key}"')
    assert 'cluster "acme-one"' not in res.out
    assert ("lets every viewer see that cluster" in res.out) == (key == "access")
    assert "10.20.0.21" not in res.out and "overvisor@pve" not in res.out, "shows what is in the file"


def test_it_goes_on_once_the_key_is_gone_and_names_no_access_then(rig):
    registry, _ = deployed(rig)
    registry.write_text(json.dumps([entry(access={"view": ["g1"], "admin": []})]))
    stops(rig, '"access"')
    registry.write_text(json.dumps([entry()]))
    assert "does not know" not in goes_back(rig).out


def test_every_key_of_both_files_is_named_in_one_stop(rig):
    registry, site = deployed(rig)
    registry.write_text(json.dumps([entry("acme-one", access={}), entry("acme-two", sdn_config=True, access={})]))
    site.write_text(json.dumps({"name": "x", "sign_in": {}, "backup_servers": []}))
    res = stops(rig, str(registry), str(site), 'the key "sign_in"', 'cluster "acme-one": the key "access"',
                'cluster "acme-two": the key "access"', 'cluster "acme-two": the key "sdn_config"')
    assert 'the key "backup_servers"' not in res.out


def test_the_keys_are_those_of_the_older_code(rig):
    """A key that only the older version knows is fine: nothing is compared with a list of the script's own."""
    registry, site = deployed(rig, reader(BASE + ["access", "only_the_old_one"]), 'KEYS = {"name", "old_only"}\n')
    registry.write_text(json.dumps([entry(access={"view": ["g1"], "admin": []}, only_the_old_one=1)]))
    site.write_text(json.dumps({"old_only": 1}))
    assert "does not know" not in goes_back(rig).out


def test_the_real_code_of_this_tree_as_the_older_one(rig):
    registry, site = deployed(rig, NEW["clusters.py"], NEW["site.py"])
    registry.write_text(json.dumps([entry(sdn_config=False, firewall_guard={"console_sources": ["10.20.0.50"], "console_guest": "outside"})]))
    site.write_text(json.dumps({"name": "x", "tags": {}, "backup_servers": []}))
    goes_back(rig)


def test_a_key_inside_firewall_guard(rig):
    registry, _ = deployed(rig, reader(BASE + ["firewall_guard"], guard=("console_sources", "admin_sources")))
    registry.write_text(json.dumps([entry(firewall_guard={"console_sources": [], "console_guest": "outside"})]))
    stops(rig, 'the key "firewall_guard.console_guest"')


@pytest.mark.parametrize("which", ["clusters", "site"])
@pytest.mark.parametrize("how", ["missing", "forbidden"])
def test_a_file_that_cannot_be_read_stops_it(rig, which, how):
    files = dict(zip(("clusters", "site"), deployed(rig)))
    files["site"].write_text('{"name": "x"}')
    target = files[which]
    target.unlink() if how == "missing" else target.chmod(0)
    stops(rig, "cannot read", str(target))


@pytest.mark.parametrize("text", ['[{"id": "acme-lab"},\n]', "{}", '["acme-lab"]'], ids=["comma left over", "no list", "no objects"])
def test_a_clusters_file_that_no_version_can_read_stops_it(rig, text):
    registry, _ = deployed(rig)
    registry.write_text(text)
    stops(rig, str(registry), "is not a JSON list of clusters")


def test_an_empty_clusters_file_is_no_file(rig):
    registry, site = deployed(rig)
    registry.write_text("\n")
    site.write_text('{"name": "x"}')
    goes_back(rig)


@pytest.mark.parametrize("old", ["KEYS = set(BASE)\n", "def nothing():\n    pass\n", "KEYS = {\n"],
                         ids=["not written out", "no list", "not Python"])
def test_keys_that_cannot_be_told_stop_it(rig, old):
    deployed(rig, old)
    stops(rig, "to go back to")


def test_an_older_version_without_a_cluster_reader_knows_none_of_the_keys(rig):
    registry, site = deployed(rig, None)
    site.write_text('{"name": "x"}')
    registry.write_text(json.dumps([entry(access={})]))
    stops(rig, 'the key "access"')


def test_without_a_clusters_file_there_is_nothing_to_look_at(rig):
    registry, site = deployed(rig)
    registry.write_text(json.dumps([entry(access={})]))
    site.write_text('{"name": "x"}')
    env = rig.opt / ".env"
    env.write_text(env.read_text().replace(f"OVERVISOR_CLUSTERS_FILE={registry}", "OVERVISOR_CLUSTERS_FILE=/dev/null"))
    goes_back(rig)


def test_the_names_of_groups_stop_it_for_a_version_that_does_not_know_them(rig):
    _, site = deployed(rig)
    site.write_text(json.dumps({"name": "x", "group_names": {"g1": "Night shift"}}))
    assert "Night shift" not in stops(rig, str(site), 'the key "group_names"').out
    site.write_text(json.dumps({"name": "x"}))
    goes_back(rig)
