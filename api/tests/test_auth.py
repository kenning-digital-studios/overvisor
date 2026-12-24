# SPDX-License-Identifier: AGPL-3.0-or-later
"""ACT-01: the Entra ID token on every request, roles from the groups claim, /me."""
import json
import logging

import pytest

from tests import entra
from tests.conftest import WRITE_HEADERS

READS = ["/api/v1/cluster/resources", "/api/v1/vms/node2/218", "/api/v1/live", "/api/v1/meta", "/api/v1/tasks"]


def test_a_valid_token_reads(make):
    c = make(role="viewer")
    for path in READS:
        assert c.get(path).status_code == 200, path


def bad_tokens(jwks, now):
    return {
        "missing": None,
        "expired": jwks.token(now, exp=int(now) - 61, iat=int(now) - 4000, nbf=int(now) - 4000),
        "not yet valid": jwks.token(now, nbf=int(now) + 61),
        "wrong audience": jwks.token(now, aud="00000000-0000-4000-8000-000000000999"),
        "wrong issuer": jwks.token(now, iss="https://login.microsoftonline.com/common/v2.0"),
        "v1 issuer": jwks.token(now, iss=f"https://sts.windows.net/{entra.TENANT}/"),
        "bad signature": entra.tamper(jwks.token(now, role="viewer")),
        "signed by another key under a known kid": jwks.token(now, key=entra.KEY_EVIL, kid="kid-a"),
        "unknown kid": jwks.token(now, key=entra.KEY_EVIL, kid="kid-evil"),
        "no oid": jwks.token(now, oid=...),
        "no exp": jwks.token(now, exp=...),
    }


@pytest.mark.parametrize("case", ["missing", "expired", "not yet valid", "wrong audience", "wrong issuer", "v1 issuer",
                                  "bad signature", "signed by another key under a known kid", "unknown kid", "no oid",
                                  "no exp"])
def test_every_route_answers_401_without_a_valid_token(make, upstream, jwks, clock, case):
    token = bad_tokens(jwks, clock.wall())[case]
    c = make(role=None, token=token)
    for path in READS + ["/api/v1/me"]:
        r = c.get(path)
        assert r.status_code == 401, (case, path)
        assert r.json()["error"] == "unauthenticated"
    r = c.post("/api/v1/vms/node2/218/power", json={"action": "start"}, headers=WRITE_HEADERS)
    assert r.status_code == 401
    assert upstream.calls == []


@pytest.mark.parametrize("header", ["Basic dXNlcjpwYXNz", "Bearer", "Bearer not.a.jwt", "token abc"])
def test_malformed_authorization_headers(make, header):
    c = make(role=None)
    assert c.get("/api/v1/meta", headers={"Authorization": header}).status_code == 401


def test_alg_none_and_hs256_are_refused(make, jwks, clock):
    import jwt
    now = clock.wall()
    claims = {"iss": entra.ISSUER, "aud": entra.CLIENT, "exp": int(now) + 600, "oid": entra.OID, "groups": [entra.VIEW]}
    none = jwt.encode(claims, None, algorithm="none", headers={"kid": "kid-a"})
    # HS256 "signed" with the public key's PEM: the classic algorithm-confusion attack
    from cryptography.hazmat.primitives import serialization
    pem = entra.KEY_A.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    try:
        hs = jwt.encode(claims, pem, algorithm="HS256", headers={"kid": "kid-a"})
    except jwt.exceptions.InvalidKeyError:
        hs = None  # PyJWT itself refuses to HMAC with a PEM key
    for t in filter(None, [none, hs]):
        assert make(role=None, token=t).get("/api/v1/meta").status_code == 401


def test_leeway_is_60_seconds(make, jwks, clock):
    now = clock.wall()
    assert make(role=None, token=jwks.token(now, exp=int(now) - 50)).get("/api/v1/meta").status_code == 200
    assert make(role=None, token=jwks.token(now, nbf=int(now) + 50)).get("/api/v1/meta").status_code == 200


def test_keys_are_cached_for_an_hour_and_refetched_for_an_unknown_kid(make, jwks, clock):
    c = make(role="viewer")
    for _ in range(5):
        assert c.get("/api/v1/meta").status_code == 200
    assert jwks.fetches == 1
    clock.t += 3601
    c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall())}"
    assert c.get("/api/v1/meta").status_code == 200
    assert jwks.fetches == 2
    # Entra rolls its keys: a token signed with the new key names a kid the cache does not have yet.
    jwks.keys.append(entra.jwk(entra.KEY_B, "kid-b"))
    clock.t += 61
    t = jwks.token(clock.wall(), key=entra.KEY_B, kid="kid-b")
    assert c.get("/api/v1/meta", headers={"Authorization": f"Bearer {t}"}).status_code == 200
    assert jwks.fetches == 3
    # A flood of unknown kids does not turn into a flood of fetches.
    for i in range(5):
        bad = jwks.token(clock.wall(), key=entra.KEY_EVIL, kid=f"nope-{i}")
        assert c.get("/api/v1/meta", headers={"Authorization": f"Bearer {bad}"}).status_code == 401
    assert jwks.fetches == 3


def test_keys_endpoint_down_keeps_the_cached_keys(make, jwks, clock):
    c = make(role="viewer")
    assert c.get("/api/v1/meta").status_code == 200
    jwks.fail = True
    clock.t += 3601
    c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall())}"
    assert c.get("/api/v1/meta").status_code == 200  # stale keys still verify


def test_unknown_kid_within_a_minute_of_the_last_fetch_is_not_fetched(make, jwks, clock):
    c = make(role="viewer")
    assert c.get("/api/v1/meta").status_code == 200
    jwks.keys.append(entra.jwk(entra.KEY_B, "kid-b"))
    clock.t += 59
    t = jwks.token(clock.wall(), key=entra.KEY_B, kid="kid-b")
    assert c.get("/api/v1/meta", headers={"Authorization": f"Bearer {t}"}).status_code == 401
    assert jwks.fetches == 1
    clock.t += 2
    assert c.get("/api/v1/meta", headers={"Authorization": f"Bearer {t}"}).status_code == 200
    assert jwks.fetches == 2


def test_cached_keys_stop_being_trusted_after_24_hours_of_failed_refreshes(make, jwks, clock):
    # iat=... drops the claim: PyJWT checks iat against the real clock, and this test moves a day ahead.
    c = make(role=None, token=jwks.token(clock.wall(), iat=...))
    assert c.get("/api/v1/meta").status_code == 200
    jwks.fail = True
    clock.t += 86400 - 10
    c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), iat=...)}"
    r = c.get("/api/v1/meta")
    assert r.status_code == 200, r.text  # 23 h 59 m: still trusted
    clock.t += 20
    c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), iat=...)}"
    r = c.get("/api/v1/meta")
    assert r.status_code == 401 and r.json()["detail"] == "signing keys unavailable"
    jwks.fail = False
    clock.t += 61
    c.headers["Authorization"] = f"Bearer {jwks.token(clock.wall(), iat=...)}"
    assert c.get("/api/v1/meta").status_code == 200  # Entra back: fresh keys, trusted again


def test_no_keys_at_all_is_401(make, jwks):
    jwks.fail = True
    assert make(role="viewer").get("/api/v1/meta").status_code == 401


def test_roles(make):
    assert make(role="viewer").get("/api/v1/me").json()["roles"] == ["viewer"]
    assert make(role="admin").get("/api/v1/me").json()["roles"] == ["viewer", "admin"]
    assert make(role="admin-only").get("/api/v1/me").json()["roles"] == ["admin"]


def test_signed_in_without_a_role_may_only_see_me(make, upstream, jwks, clock):
    nobody = make(role=None, token=jwks.token(clock.wall(), role=None))  # only an unrelated group
    for path in READS:
        r = nobody.get(path)
        assert (r.status_code, r.json()["detail"]) == (403, "Needs overvisor-users"), path
    me = nobody.get("/api/v1/me")
    assert me.status_code == 200 and me.json()["roles"] == []
    assert upstream.calls == []


def test_me(make, upstream):
    me = make(role="admin").get("/api/v1/me").json()
    assert me == {"user": entra.USER, "name": "Test User", "roles": ["viewer", "admin"], "writes": True,
                  "groups_claim": "present"}
    assert upstream.calls == []  # /me never calls Proxmox


def test_me_without_the_groups_claim_says_so(make, jwks, clock):
    me = make(role=None, token=jwks.token(clock.wall(), groups=...)).get("/api/v1/me").json()
    assert (me["roles"], me["groups_claim"]) == ([], "missing")


def test_group_overage_is_no_groups_and_warns_once(make, jwks, clock, caplog):
    caplog.set_level(logging.WARNING, logger="overvisor.pve")
    lines = []

    class H(logging.Handler):
        def emit(self, record):
            lines.append(record.getMessage())
    h = H()
    logging.getLogger("overvisor.pve").addHandler(h)
    try:
        t = jwks.token(clock.wall(), groups=..., _claim_names={"groups": "src1"},
                       _claim_sources={"src1": {"endpoint": "https://graph.microsoft.com/v1.0/users/x/getMemberObjects"}})
        c = make(role=None, token=t)
        for _ in range(3):
            me = c.get("/api/v1/me").json()
            assert (me["roles"], me["groups_claim"]) == ([], "overage")
            assert c.get("/api/v1/cluster/resources").status_code == 403
        assert sum("overage" in x for x in lines) == 1
    finally:
        logging.getLogger("overvisor.pve").removeHandler(h)


def test_x_forwarded_email_is_never_the_identity(make, access_lines, audit_dir):
    c = make(role="admin")
    c.post("/api/v1/vms/node2/214/power", json={"action": "reboot"},
           headers={**WRITE_HEADERS, "X-Forwarded-Email": "someone-else@acme.example"})
    text = "\n".join(access_lines) + "".join(p.read_text() for p in audit_dir.iterdir())
    assert "someone-else" not in text and entra.USER in text


def test_the_token_never_appears_in_logs_or_answers(make, jwks, clock, access_lines, audit_dir, capsys):
    t = jwks.token(clock.wall(), role="admin")
    c = make(role=None, token=t)
    out = [c.get(p).text for p in READS + ["/api/v1/me"]]
    out.append(c.post("/api/v1/vms/node2/214/power", json={"action": "reboot"}, headers=WRITE_HEADERS).text)
    expired = jwks.token(clock.wall(), exp=int(clock.wall()) - 999)
    out.append(make(role=None, token=expired).get("/api/v1/meta").text)
    cap = capsys.readouterr()
    text = "\n".join(out + access_lines + [cap.out, cap.err]) + "".join(p.read_text() for p in audit_dir.iterdir())
    for secret in (t, expired, t.split(".")[2], expired.split(".")[2]):
        assert secret not in text
    assert json.loads(access_lines[-1])["auth"] == "expired"
