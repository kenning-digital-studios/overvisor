# SPDX-License-Identifier: AGPL-3.0-or-later
"""SDN-01: the browser mock (e2e/mock-api.mjs) answers what the API answers: status and body, for both clusters, every recorded case and every node, the
failing and the refused reads."""
import json
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest

from tests.pvemock import ROOT
from tests.test_net01_contract import lab2  # noqa: F401  (a fixture)
from tests.test_routecheck import node
from tests.test_sdn01_contract import LAB2, acme, sdn2  # noqa: F401  (sdn2 is a fixture)
from tests.test_sdn01_ui_cases import CASES, DRY

pytestmark = pytest.mark.skipif(node() is None, reason="node is not installed (source scripts/pw-env.sh)")
NODES = {"acme-lab": [*(f"node{i}" for i in range(1, 6)), "node9"], "lab2": ["lab-a", "lab-b", "node1"]}


@pytest.fixture(scope="module")
def mock():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    p = subprocess.Popen([node(), "e2e/mock-api.mjs", "dist-pve", str(port)], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())  # not httpx: respx stands before it

    def get(path):
        try:
            with opener.open(f"http://127.0.0.1:{port}{path}", timeout=10) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)
    try:
        for _ in range(100):
            try:
                assert get("/__mock/session?role=viewer")[0] == 200
                break
            except urllib.error.URLError:
                time.sleep(0.1)
        assert get("/__mock/clusters?set=two")[0] == 200
        yield get
    finally:
        p.terminate()
        p.wait(10)


def without(answer):
    """Phase 2 adds `edit`, and `id` to a subnet: the digest is of the process, so the two never agree about it. test_net01_contract.without_sdn_edit looks at its shape."""
    if not isinstance(answer, dict) or "vnets" not in answer:
        return
    subnets = [s for v in answer["vnets"] or [] for s in v["subnets"] or []]
    for o in [answer, *(answer["zones"] or []), *(answer["vnets"] or []), *subnets]:
        o.pop("edit", None)
    for s in subnets:
        s.pop("id", None)


def same(real, mocked):
    a, (status, b) = real.json(), mocked
    for x in (a, b):
        x.pop("fetched_at", None)
        without(x.get("data"))
    assert (status, b) == (real.status_code, a), str(real.url)


def tails(cid):
    return ["/sdn", *(f"/sdn/dry-run/{n}" for n in NODES[cid])]


def test_acme_lab(mock, make, upstream):
    acme(upstream)
    c = make(role="viewer")
    for tail in tails("acme-lab"):
        same(c.get(f"/api/v1/network{tail}"), mock(f"/api/v1/network{tail}"))
        same(c.get(f"/api/v1/network{tail}"), mock(f"/api/v1/clusters/acme-lab/network{tail}"))


@pytest.mark.parametrize("case", [None, *CASES])
def test_lab2(mock, sdn2, case):  # noqa: F811
    paths, rows = CASES[case] if case else (LAB2["paths"], ())
    assert mock("/__mock/sdn" + (f"?case={urllib.parse.quote(case)}" if case else ""))[0] == 200
    for tail in tails("lab2"):
        same(sdn2({DRY: {"interfaces-diff": None, "frr-diff": None}, **paths}, rows, tail), mock(f"/api/v1/clusters/lab2/network{tail}"))
