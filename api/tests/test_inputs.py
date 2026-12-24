# SPDX-License-Identifier: AGPL-3.0-or-later
"""The shared input rules (app/inputs.py): characters against src/lib/inputs.cases.json, which vitest checks against
src/lib/inputs.js; SSH keys and cloud-init values, the same on PROV-01's deploy and VM-01's cloud-init edit (PROV-01
review M1, VM-01 review M2, merged for PROV-01's L2)."""
import json
from pathlib import Path

import pytest

from app.state import parse_ssh_key
from app.inputs import text_problem
from tests.conftest import WRITE_HEADERS
from tests.test_hardware import D218, HW218, sent
from tests.test_prov import CI, DEPLOY, fake_key, writes_sent

CASES = json.loads((Path(__file__).resolve().parents[2] / "src/lib/inputs.cases.json").read_text())["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_the_shared_cases(case):
    p = text_problem("".join(map(chr, case["cps"])), multiline=case["multiline"])
    if case["refused"] is None:
        assert p is None
    else:
        assert p and p.startswith(f"U+{case['refused']:04X}")


def test_the_message_names_the_character():
    assert text_problem("a\u2028b").startswith("U+2028 (LINE SEPARATOR) is not allowed")


@pytest.mark.parametrize("field,value", [
    ("user", "ubuntu\u2028"), ("searchdomain", "lab.example\u0085"), ("nameserver", "1.1.1.1\u00a0"),
])
def test_every_cloudinit_string_is_held_to_it(make, upstream, field, value):
    r = make(role="admin").post("/api/v1/templates/node4/901/deploy/plan", headers=WRITE_HEADERS,
                                json={**DEPLOY, "cloudinit": {**CI, field: value}})
    assert r.status_code == 400, r.text
    assert writes_sent(upstream) == []


@pytest.mark.parametrize("comment", ["laptop\u200b", "a\u202eb", "x\u00a0y", "x\u3000y"])
def test_key_comments_with_hidden_characters_are_refused(comment):
    with pytest.raises(ValueError, match="not allowed"):
        parse_ssh_key(fake_key(3, comment=comment))


def test_a_key_comment_is_printable_ascii():
    # VM-01 review M2's rule, the stricter of the two: letters outside ASCII are refused too.
    assert parse_ssh_key(fake_key(3, comment="admin@build1 (laptop) #1"))[2] == "admin@build1 (laptop) #1"
    with pytest.raises(ValueError, match="plain ASCII"):
        parse_ssh_key(fake_key(3, comment="José's laptop"))


# ---- one rule on both routes: PROV-01's deploy and VM-01's cloud-init edit ----

def _deploy(make, ci):
    return make(role="admin").post("/api/v1/templates/node4/901/deploy/plan", headers=WRITE_HEADERS,
                                   json={**DEPLOY, "cloudinit": {**CI, **ci}})


def _edit(make, changes):
    return make(role="admin").put(HW218, headers=WRITE_HEADERS, json={"changes": changes, "digest": D218})


@pytest.mark.parametrize("deploy,edit", [
    ({"sshkeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFake0001"]},
     {"sshkeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFake0001"]}),  # no decode
    ({"sshkeys": [fake_key(9, kind="ssh-rsa").replace("ssh-rsa", "ssh-ed25519", 1)]},
     {"sshkeys": [fake_key(9, kind="ssh-rsa").replace("ssh-rsa", "ssh-ed25519", 1)]}),  # type ≠ blob's
    ({"sshkeys": [fake_key(i) for i in range(10, 19)]}, {"sshkeys": [fake_key(i) for i in range(10, 19)]}),  # 9 keys
    ({"sshkeys": [fake_key(3, comment="caf\u00e9")]}, {"sshkeys": [fake_key(3, comment="caf\u00e9")]}),
    ({"user": "Administrator"}, {"ciuser": "Administrator"}),
    ({"nameserver": "fe80::1%eth0"}, {"nameserver": ["fe80::1%eth0"]}),
    ({"nameserver": "1.1.1.1 8.8.8.8 9.9.9.9 1.0.0.1"}, {"nameserver": ["1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1"]}),
    ({"searchdomain": "a b c d e f g"}, {"searchdomain": list("abcdefg")}),
], ids=["no-decode", "type-mismatch", "nine-keys", "non-ascii-comment", "upper-case-user", "scope-id", "four-dns",
        "seven-domains"])
def test_the_same_values_are_refused_on_both_routes(make, upstream, deploy, edit):
    r = _deploy(make, deploy)
    assert r.status_code == 400, r.text
    r = _edit(make, edit)
    assert r.status_code == 400, r.text
    assert sent(upstream) == [] and writes_sent(upstream) == []


def test_the_same_values_are_accepted_on_both_routes(make, upstream):
    keys = [fake_key(1), fake_key(2, kind="ssh-rsa", comment="admin@build1 (laptop) #1")]
    assert _deploy(make, {"user": "deploy", "sshkeys": keys, "nameserver": "10.20.0.60 10.20.0.61",
                          "searchdomain": "acme.example"}).status_code == 200
    r = _edit(make, {"ciuser": "deploy", "sshkeys": keys, "nameserver": ["10.20.0.60", "10.20.0.61"],
                     "searchdomain": ["acme.example"]})
    assert r.status_code in (200, 202), r.text


def test_a_key_saved_before_the_rule_is_listed_unusable_and_can_be_deleted(make, state_dir):
    c = make(role="admin")
    good = c.post("/api/v1/me/sshkeys", headers=WRITE_HEADERS, json={"label": "laptop", "sshkey": fake_key(4)})
    assert good.status_code == 201, good.text
    # simulate a file written by the earlier build: a comment holding LS
    f = next(Path(state_dir).glob("sshkeys-*.json"))
    rows = json.loads(f.read_text())
    rows.append({**rows[0], "id": "0123456789ab", "label": "old", "sshkey": fake_key(5, comment="x\u2028runcmd:"),
                 "sha256": "SHA256:old"})
    f.write_text(json.dumps(rows))
    listed = {k["id"]: k for k in c.get("/api/v1/me/sshkeys").json()["data"]}
    assert "problem" not in listed[good.json()["id"]]
    assert listed["0123456789ab"]["problem"].startswith("Can't be used: the key line holds a character that is not allowed: U+2028")
    assert c.request("DELETE", "/api/v1/me/sshkeys/0123456789ab", headers=WRITE_HEADERS).status_code in (200, 204)
    assert "0123456789ab" not in {k["id"] for k in c.get("/api/v1/me/sshkeys").json()["data"]}
