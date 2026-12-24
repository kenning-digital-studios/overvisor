# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 review fixes, beyond the reviewer's own tests (tests/test_review_ops01.py):
M1   the download-url host parser agrees with glibc's inet_aton, and every non-public result is refused;
U    the shared rule (Unicode Cc, U+2028, U+2029; VM-01 review M2) holds in every string of every OPS-01 write body
     and in the query strings OPS-01 reads."""
import copy
import ipaddress
import socket

import pytest

from app.content import check_url, inet_aton
from tests.conftest import WRITE_HEADERS
from tests.test_ops01 import CASES, sent

H = WRITE_HEADERS


@pytest.fixture
def admin(make):
    return make(role="admin")


# ---- M1 ----

FORMS = ["127.1", "10.1", "10.20.22", "0x7f.0.0.1", "0X7F.1", "10.024.0.026", "169082902", "017700000001",
         "0x", "0x.0.0.1", "08.1.1.1", "09", "1.2.3.4", "1.2.3", "1.2", "1", "0", "00", "0.0.0.0", "255.255.255.255",
         "256.1.1.1", "1.256.1", "1.2.65535", "1.2.65536", "1.16777215", "1.16777216", "4294967295", "4294967296",
         "0xffffffff", "0x100000000", "1.2.3.4.5", "1..2", ".1.2", "1.2.3.", "0x1g", "1e3", "-1", "+1",
         "0377.0377.0377.0377", "0400.1.1.1", "0x0000000ff.1"]


@pytest.mark.parametrize("host", FORMS)
def test_inet_aton_agrees_with_glibc(host):
    """socket.inet_aton is glibc's inet_aton on Linux: the reader the node's wget/curl/LWP go through."""
    try:
        libc = socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        libc = None
    ours = inet_aton(host)
    assert (str(ours) if ours else None) == libc


@pytest.mark.parametrize("host", ["127.1", "10.1", "10.20.22", "0x7f.0.0.1", "10.024.0.026", "169082902",
                                  "8.8.2056", "0x8.8.8.8", "010.8.8.8", "1.2.3.4.5", "999.1.1.1", "0x", "1.2.3.04"])
def test_numeric_hosts_must_be_canonical_dotted_quads(host):
    """Purely numeric but not a canonical dotted quad: refused even when the address would be public (8.8.2056)."""
    with pytest.raises(ValueError):
        check_url(f"https://{host}/x.iso")


@pytest.mark.parametrize("addr", ["127.0.0.1", "10.0.0.1", "172.16.0.1", "10.20.0.22", "169.254.169.254",
                                  "100.64.0.1", "100.127.255.254", "224.0.0.1", "239.255.255.250", "240.0.0.1",
                                  "255.255.255.255", "0.0.0.0", "192.0.2.1", "198.18.0.1", "[::1]", "[fe80::1]",
                                  "[fc00::1]", "[ff02::1]", "[::ffff:10.0.0.1]", "[::ffff:127.0.0.1]", "[::]"])
def test_non_public_addresses_are_refused(addr):
    with pytest.raises(ValueError):
        check_url(f"https://{addr}/x.iso")


@pytest.mark.parametrize("url", ["https://8.8.8.8/x.iso", "https://1.1.1.1:8443/x.iso", "https://[2606:4700::1111]/x.iso",
                                 "https://releases.ubuntu.com/26.04/x.iso", "https://0x7f.example.org/x.iso",
                                 "https://cdn-77.example.net/x.iso"])
def test_public_hosts_still_work(url):
    assert check_url(url) == url


def test_name_with_a_numeric_last_label_is_refused():
    for host in ("mirror.123", "a.0x10"):
        with pytest.raises(ValueError):
            check_url(f"https://{host}/x.iso")
    assert not ipaddress.ip_address("100.64.0.1").is_private  # why CGNAT is checked on its own


# ---- the shared Unicode rule in every OPS-01 write body ----

BAD = ["\x85", " ", " ", "\x9b", "\x00", "\x1b"]


def leaves(v, path=()):
    if isinstance(v, str):
        yield path
    elif isinstance(v, dict):
        for k, x in v.items():
            yield from leaves(x, path + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from leaves(x, path + (i,))


def poisoned(body, path, ch):
    b = copy.deepcopy(body)
    *head, last = path
    tgt = b
    for k in head:
        tgt = tgt[k]
    s = tgt[last]
    tgt[last] = s[: len(s) // 2] + ch + s[len(s) // 2:] if s else ch
    return b


STRING_CASES = [(m, url, body, p) for m, url, body, *_ in CASES if isinstance(body, dict) for p in leaves(body)]
STRING_CASES += [
    ("POST", "/api/v1/nodes/node5/power", {"command": "reboot", "confirm": "node5"}, ("confirm",)),
    ("DELETE", "/api/v1/nodes/node2/storage/local/content",
     {"volume": "local:iso/debian-13.2.0-amd64-netinst.iso", "confirm": "debian-13.2.0-amd64-netinst.iso"}, ("confirm",)),
    ("POST", "/api/v1/cluster/ha/resources/vm:214/migrate", {"node": "node5"}, ("node",)),
]


@pytest.mark.parametrize("ch", BAD, ids=[f"U+{ord(c):04X}" for c in BAD])
@pytest.mark.parametrize("method,url,body,path", STRING_CASES,
                         ids=[f"{m} {u} {'.'.join(map(str, p))}" for m, u, _, p in STRING_CASES])
def test_every_string_refuses_controls_and_line_separators(admin, upstream, method, url, body, path, ch):
    r = admin.request(method, url, json=poisoned(body, path, ch), headers=H)
    assert r.status_code == 400, r.text
    assert sent(upstream) == []


@pytest.mark.parametrize("ch", BAD, ids=[f"U+{ord(c):04X}" for c in BAD])
def test_query_strings_refuse_them_too(admin, upstream, ch):
    for q in ({"user": f"root{ch}@pam"}, {"type": f"qm{ch}start"}, {"node": f"node{ch}1"}, {"cursor": f"1~a{ch}"}):
        assert admin.get("/api/v1/activity", params=q).status_code == 400, q
    r = admin.post("/api/v1/nodes/node2/storage/local/upload", params={"content": "iso", "filename": f"a{ch}b.iso"},
                   content=b"x" * 10, headers={**H, "Content-Type": "application/octet-stream"})
    assert r.status_code == 400 and sent(upstream) == []
