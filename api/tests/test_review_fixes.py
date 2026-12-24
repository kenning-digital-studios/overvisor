# SPDX-License-Identifier: AGPL-3.0-or-later
"""VM-01 review fixes: M1, M2, L1 and L2 beyond the reviewer's own cases in
test_review_vm01.py."""
import sys
import unicodedata

import pytest

from app import hardware, pve_ops, writes
from tests.conftest import WRITE_HEADERS
from tests.test_hardware import D218, HW218, config_post, sent

H = WRITE_HEADERS
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEZha2VGYWtlRmFrZUZha2VGYWtlRmFrZUZha2UwMDAx"
SEPARATORS = {"Cc", "Zl", "Zp"}  # Unicode control characters, line separators, paragraph separators


@pytest.fixture
def admin(make):
    return make(role="admin")


# ---- M2: the control-character sets are exactly Unicode's Cc + Zl + Zp ----

def test_control_sets_match_unicode_categories():
    bad = {chr(c) for c in range(sys.maxunicode + 1) if unicodedata.category(chr(c)) in SEPARATORS}
    assert bad == {chr(c) for c in range(sys.maxunicode + 1) if writes.CONTROL_RE.match(chr(c))}
    lines = bad - {"\t", "\n", "\r"}
    assert lines == {chr(c) for c in range(sys.maxunicode + 1) if writes.CONTROL_BUT_LINES_RE.match(chr(c))}
    for ch in bad:  # the ops client's last check before sending agrees
        assert not pve_ops.SAFE_VALUE.fullmatch(f"a{ch}b")
        assert (pve_ops.SAFE_TEXT.fullmatch(f"a{ch}b") is not None) == (ch in "\t\n\r")


@pytest.mark.parametrize("sep", ["\x85", " ", " ", "\x9b", "\x80"])
@pytest.mark.parametrize("change", [
    lambda s: {"ciuser": f"root{s}"},
    lambda s: {"nameserver": [f"10.20.0.60{s}"]},
    lambda s: {"searchdomain": [f"acme.example{s}runcmd:"]},
    lambda s: {"sshkeys": [f"{KEY} x{s}y"]},
    lambda s: {"cipassword": f"Fake{s}Pass"},
    lambda s: {"ipconfig0": {"ip": f"10.0.0.5/24{s}"}},
    lambda s: {"description": f"notes{s}more"},
], ids=["ciuser", "nameserver", "searchdomain", "sshkeys", "cipassword", "ipconfig", "description"])
def test_unicode_line_breaks_and_c1_controls_are_refused_in_every_cloud_init_string(admin, upstream, sep, change):
    r = admin.put(HW218, headers=H, json={"changes": change(sep), "digest": D218})
    assert r.status_code == 400 and sent(upstream) == [], r.text
    assert sep not in r.text and "Fake" not in r.text  # nothing echoed


def test_options_description_refuses_nel_but_keeps_newlines(admin, upstream):
    r = admin.put("/api/v1/vms/node2/218/options", headers=H, json={"description": "a\x85b"})
    assert r.status_code == 400 and sent(upstream) == []
    r = admin.put("/api/v1/vms/node2/218/options", headers=H, json={"description": "line 1\nline 2\r\n\tindented"})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("comment", ["xé", "​hidden", "tab\there", "x　y"])
def test_ssh_key_comment_is_printable_ascii(admin, upstream, comment):
    r = admin.put(HW218, headers=H, json={"changes": {"sshkeys": [f"{KEY} {comment}"]}, "digest": D218})
    assert r.status_code == 400 and sent(upstream) == []


def test_ssh_key_comment_with_spaces_and_symbols_still_works(admin, upstream):
    key = f"{KEY} admin@build1 (laptop) #1"
    r = admin.put(HW218, headers=H, json={"changes": {"sshkeys": [key]}, "digest": D218})
    assert r.status_code in (200, 202), r.text
    assert config_post(upstream)["sshkeys"] == hardware.quote(key, safe="")


# ---- M1: ipconfig is the address grammar, nothing else ----

@pytest.mark.parametrize("ipc", [
    {"ip6": "fe80::1%eth0/64"}, {"ip6": "2001:db8::5/64", "gw6": "fe80::1%25"}, {"ip": "10.0.0.5/24 "},
    {"ip": "10.0.0.5/24", "gw": "10.0.0.1=x"}, {"ip6": "2001:db8::5/64;ip=dhcp"}, {"ip": "１０.0.0.5/24"},
])
def test_ipconfig_refuses_anything_outside_the_address_grammar(admin, upstream, ipc):
    r = admin.put(HW218, headers=H, json={"changes": {"ipconfig0": ipc}, "digest": D218})
    assert r.status_code == 400 and sent(upstream) == [], r.text


@pytest.mark.parametrize("ipc, expect", [
    ({"ip6": "2001:DB8::5/64", "gw6": "2001:db8::1"}, "ip6=2001:DB8::5/64,gw6=2001:db8::1"),
    ({"ip6": "::ffff:10.0.0.5/128"}, "ip6=::ffff:10.0.0.5/128"),
    ({"ip": "10.0.0.5/24", "gw": "10.0.0.1", "ip6": "auto"}, "ip=10.0.0.5/24,gw=10.0.0.1,ip6=auto"),
])
def test_ipconfig_valid_addresses_still_work(admin, upstream, ipc, expect):
    r = admin.put(HW218, headers=H, json={"changes": {"ipconfig0": ipc}, "digest": D218})
    assert r.status_code in (200, 202), r.text
    assert config_post(upstream)["ipconfig0"] == expect


@pytest.mark.parametrize("value", ["a,b", "a=b", "a\x85b"])
def test_join_props_never_lets_a_value_add_an_option(value):
    with pytest.raises(writes.WriteRefused):
        hardware.join_props({"ip": value})
    assert hardware.join_props({"order": "scsi0;net0"}) == "order=scsi0;net0"


# ---- L1: the VM page says whether a cloud-init password is set, never what it is ----

def test_vm_route_flags_a_set_cipassword_without_the_value(admin):
    body = admin.get("/api/v1/vms/node1/290").json()
    cfg = body["data"]["config"]
    assert cfg["cipassword_set"] is True
    assert "cipassword" not in cfg
    assert [k for k in cfg if "password" in k] == ["cipassword_set"]  # the boolean only, no value under any key


def test_vm_route_has_no_flag_when_no_password_is_set(admin):
    cfg = admin.get("/api/v1/vms/node2/218").json()["data"]["config"]
    assert not any("password" in k for k in cfg)


def test_removing_the_password_sends_only_delete(admin, upstream):
    r = admin.put("/api/v1/vms/node1/290/hardware", headers=H,
                  json={"delete": ["cipassword"], "digest": admin.get("/api/v1/vms/node1/290").json()["data"]["config"]["digest"]})
    assert r.status_code in (200, 202), r.text
    p = config_post(upstream)
    assert p["delete"] == "cipassword" and "cipassword" not in p


# ---- L2: a template's protection can be changed both ways; the rest of its options stay locked ----

def test_template_protection_both_ways_and_onboot_still_refused(admin, upstream):
    for on in (True, False):
        assert admin.put("/api/v1/vms/node4/901/options", headers=H, json={"protection": on}).status_code == 200
    r = admin.put("/api/v1/vms/node4/901/options", headers=H, json={"onboot": True})
    assert (r.status_code, r.json()["error"]) == (409, "template")
    assert "protection" in r.json()["detail"]
