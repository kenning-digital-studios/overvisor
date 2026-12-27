# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-02: `backup_servers` in site.json (app/site.py)."""
import copy
import json
from pathlib import Path

import pytest

from app.site import SiteError, parse_site

EXAMPLE = json.loads((Path(__file__).resolve().parents[2] / "deploy/examples/site.json").read_text())
ENTRY = {"id": "pbs-a", "name": "Backup server A", "endpoint": "https://10.20.0.44:8007", "tls_name": "pbs-a.acme.example",
         "cert": "/run/secrets/pbs/pbs-a/cert.pem", "token_id": "overvisor@pbs!console", "token_file": "/run/secrets/pbs/pbs-a/token",
         "addresses": ["10.30.0.44"], "labels": {"copy-s3": "Offsite"}}
OTHER = {**ENTRY, "id": "pbs-b", "endpoint": "https://10.20.0.45:8007", "addresses": []}


def parse(*entries, raw=None):
    return parse_site(json.dumps({**EXAMPLE, "backup_servers": list(entries) if raw is None else raw})).backup_servers


def test_off_when_absent_or_empty():
    without = {k: v for k, v in EXAMPLE.items() if k != "backup_servers"}
    assert parse_site(json.dumps(without)).backup_servers == parse() == () and EXAMPLE["backup_servers"] == []


def test_a_complete_entry():
    s, = parse(ENTRY)
    assert (s.id, s.name, s.endpoint, s.host, s.port, s.tls_name) == ("pbs-a", "Backup server A", "https://10.20.0.44:8007", "10.20.0.44", 8007, "pbs-a.acme.example")
    assert (s.cert, s.token_id, s.token_file) == (ENTRY["cert"], ENTRY["token_id"], ENTRY["token_file"])
    assert s.addresses == ("10.30.0.44",) and s.labels == {"copy-s3": "Offsite"}


def test_what_is_optional_and_how_it_is_read():
    s, = parse({k: v for k, v in ENTRY.items() if k not in ("addresses", "labels")})
    assert s.addresses == () and s.labels == {}
    s, = parse({**ENTRY, "endpoint": "https://[FD00::44]/", "addresses": ["PBS-A.lan", "fd00::1"], "tls_name": "PBS-A"})
    assert (s.endpoint, s.host, s.port) == ("https://[fd00::44]:8007", "fd00::44", 8007)
    assert s.addresses == ("pbs-a.lan", "fd00::1") and s.tls_name == "pbs-a"
    assert len(parse(ENTRY, OTHER, {**OTHER, "id": "pbs-c", "endpoint": "https://10.20.0.45:8008"})) == 3


BAD = [({"id": v}, "id must") for v in ("", "a", "A1", "1a", "pbs_a", "a" * 32, "pbs-a\n", 5, None)] + \
      [({"name": v}, "name must") for v in ("", "a" * 64, "<b>", "a\nb", 5)] + \
      [({"endpoint": v}, "endpoint must") for v in (
          "http://10.20.0.44:8007", "https://pbs-a.acme.example:8007", "10.20.0.44:8007", "https://10.20.0.44:0", "https://10.20.0.44:70000", "https://",
          "https://10.20.0.44:8007/api2", "https://u:p@10.20.0.44:8007", "https://10.20.0.44:8007?x", "https://10.20.0.444", ["x"], None)] + \
      [({"tls_name": v}, "tls_name must") for v in ("", "*.acme.example", "a b", "-a", "a..b", "https://a", "a\n", None)] + \
      [({k: v}, f"{k} must") for k in ("cert", "token_file") for v in ("", "token", "/run/../etc/x", "/a b", "/a\n", 5, None)] + \
      [({"token_id": v}, "token_id must") for v in ("", "overvisor@pbs", "a!b", "a@b!c d", "a@b!c\n", None)] + \
      [({"addresses": v}, "addresses must") for v in ("10.30.0.44", ["10.30.0.44:8007"], ["a b"], [5], [""], ["https://a"], ["a"] * 33, {}, None)] + \
      [({"labels": v}, "labels must") for v in ([], {"ab": "x"}, {"a/b": "x"}, {"vault": ""}, {"vault": "<i>"}, {"vault": 5}, {"vault": "x" * 64}, None)]


@pytest.mark.parametrize("change,why", BAD)
def test_each_wrong_value_is_refused(change, why):
    with pytest.raises(SiteError, match=r"site\.json: backup_servers\[1\]: " + why):
        parse(OTHER, {**ENTRY, **change})


@pytest.mark.parametrize("key", ["id", "name", "endpoint", "tls_name", "cert", "token_id", "token_file"])
def test_each_missing_key_is_named(key):
    e = copy.deepcopy(ENTRY)
    del e[key]
    with pytest.raises(SiteError, match=f"missing {key}"):
        parse(e)


@pytest.mark.parametrize("raw,why", [
    ({}, "must be a list"), ("x", "must be a list"), (None, "must be a list"), ([OTHER] * 17, "at most 16"), (["x"], "must be an object"),
    ([{**ENTRY, "token": "s3cr3t-value"}], "unknown key"), ([{**ENTRY, "verify": False}], "unknown key"),
    ([ENTRY, {**OTHER, "id": "pbs-a"}], "id pbs-a is listed twice"), ([ENTRY, {**OTHER, "endpoint": ENTRY["endpoint"]}], "pbs-a has the same address"),
    ([ENTRY, {**OTHER, "addresses": ["10.30.0.44"]}], "pbs-a has the same address"), ([ENTRY, {**OTHER, "endpoint": "https://10.30.0.44"}], "same address")])
def test_the_list_is_refused(raw, why):
    with pytest.raises(SiteError, match=why) as e:
        if raw is None:
            parse_site(json.dumps({**EXAMPLE, "backup_servers": None}))
        parse(raw=raw)
    assert "s3cr3t" not in str(e.value)


def test_a_secret_in_the_wrong_place_is_not_printed():
    for key in ("token_id", "token_file", "cert", "endpoint", "tls_name", "name"):
        with pytest.raises(SiteError) as e:
            parse({**ENTRY, key: "<s3cr3t value>"})
        assert "s3cr3t" not in str(e.value), key


def test_nothing_of_it_is_in_the_browsers_part():
    assert "pbs" not in json.dumps(parse_site(json.dumps({**EXAMPLE, "backup_servers": [ENTRY]})).public())
