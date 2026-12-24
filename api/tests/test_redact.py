# SPDX-License-Identifier: AGPL-3.0-or-later
"""The redaction rule, over both example data and some made-up payloads."""
import json
from pathlib import Path

import pytest

from app.redact import is_sensitive, redact
from tests.pvemock import F1506, F1700


def keys(v):
    if isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from keys(x)
    elif isinstance(v, list):
        for x in v:
            yield from keys(x)


# not the apt answer: it has its own reader (app.nodes.apt_repositories), and its option "Key" is no secret
CAPTURES = sorted(p for p in F1506.glob("*.json") if p != F1700 and not p.name.startswith("apt-")) + [F1700]


@pytest.mark.parametrize("path", CAPTURES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_no_sensitive_key_survives_in_either_example_file(path: Path):
    out = redact(json.loads(path.read_text()))
    assert not [k for k in keys(out) if is_sensitive(k)]


def test_what_the_rule_removes_from_the_example_data():
    removed = set()
    for p in CAPTURES:
        removed |= {k for k in keys(json.loads(p.read_text())) if is_sensitive(k)}
    assert removed == {"cipassword", "encryption-key", "pbs-masterkey"}  # vm290's config; the PBS storage entry


def test_vm290_loses_cipassword_and_keeps_sshkeys():
    cfg = json.loads((F1506 / "vm290_config.json").read_text())
    assert "cipassword" in cfg and "sshkeys" in cfg
    out = redact(cfg)
    assert "cipassword" not in out and out["sshkeys"] == cfg["sshkeys"]
    assert {k: v for k, v in cfg.items() if k != "cipassword"} == out


@pytest.mark.parametrize("key", ["password", "Password", "cipassword", "passwd", "secret", "client_secret", "token",
                                 "api-token", "key", "encryption-key", "master-pubkey", "KEY", "privkey", "ssh_key"])
def test_dropped(key):
    assert redact({key: "x", "name": "n"}) == {"name": "n"}


@pytest.mark.parametrize("key", ["keyboard", "Keyboard", "sshkeys", "name", "memory", "fingerprint", "digest", "ksm"])
def test_kept(key):
    assert redact({key: "x"}) == {key: "x"}


def test_nested_and_in_lists():
    v = {"data": [{"storage": "pbs", "password": "p", "opts": {"token": "t", "keep": 1}}], "secret": {"x": 1}}
    assert redact(v) == {"data": [{"storage": "pbs", "opts": {"keep": 1}}]}


def test_does_not_mutate_the_input():
    v = {"a": {"password": 1}}
    redact(v)
    assert v == {"a": {"password": 1}}


def test_every_route_returns_redacted_data(make, upstream):
    from tests import pvemock
    leak = {"password": "LEAKED-PW-1", "nested": [{"token": "LEAKED-TOKEN-1"}], "keyboard": "de", "sshkeys": "ssh-ed25519%20AAAA"}
    upstream.override = lambda path, params: (
        (200, {"data": [dict(r, **leak) for r in pvemock.RESOURCES]}) if path == "/cluster/resources" else
        (200, {"data": dict(pvemock.answer(path, params)[1]["data"], **leak)}) if path.endswith(("/config", "/status/current", "/nodes/node2/status")) else
        (200, {"data": [dict(s, **leak) for s in pvemock.load("storage_cfg")]}) if path == "/storage" else None)
    c = make()
    for route in ["/api/v1/cluster/resources", "/api/v1/storage/config", "/api/v1/vms/node2/218", "/api/v1/live"]:
        text = c.get(route).text
        assert "LEAKED" not in text and '"password"' not in text, route
        assert '"keyboard":"de"' in text.replace(" ", "") and "ssh-ed25519" in text, route
