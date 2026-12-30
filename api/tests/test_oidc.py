# SPDX-License-Identifier: AGPL-3.0-or-later
"""OIDC-01: another OpenID Connect provider than Entra. Every refusal has a test here that fails without its check. The
keys are made in this process, the people are invented, and nothing leaves it (httpx.MockTransport)."""
import asyncio
import base64
import dataclasses
import json
import logging
import time
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, HMACAlgorithm

from app import auth
from app.auth import AuthError, Discovery, KeyCache, OidcVerifier, ProviderError, SigningKey, oidc_key
from app.config import ConfigError, EmailList, load_settings, read_emails
from app.jobs import Job, job_from_dict
from app.state import StateError, StateStore
from tests import entra
from tests.conftest import ENDPOINTS, TOKEN_ID, WRITE_HEADERS

HERE_SITE = str(Path(__file__).with_name("site_minimal.json"))
ISSUER = "https://id.acme.example/realms/home"
CLIENT = "overvisor"
VIEW, ADMIN = "Overvisor users", "/overvisor-admins"
SUB = "Sub-1"
NOW = int(time.time())  # PyJWT compares `iat` with the real clock
EC_KEY, EC_384 = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP384R1())
WEAK = rsa.generate_private_key(public_exponent=65537, key_size=1024)
SECRET = b"0123456789abcdef0123456789abcdef"


def ec_jwk(key, kid, **more):
    return {**json.loads(ECAlgorithm.to_jwk(key.public_key())), "kid": kid, "use": "sig", **more}


KEYS = [entra.jwk(entra.KEY_A, "rsa"), ec_jwk(EC_KEY, "ec"), {**entra.jwk(entra.KEY_B, "ps-only"), "alg": "PS256"},
        {"kty": "oct", "kid": "oct", "k": base64.urlsafe_b64encode(SECRET).rstrip(b"=").decode()},
        entra.jwk(WEAK, "weak"), {**entra.jwk(entra.KEY_B, "enc"), "use": "enc"}]


async def keys():
    return {"keys": KEYS}


def cache(fetch=keys):
    return KeyCache(fetch, provider="Acme ID", read_key=oidc_key)


def verifier(**kw):
    kw = {"view_group": VIEW, "admin_group": ADMIN, **kw}
    return OidcVerifier(ISSUER, CLIENT, cache(), wall=lambda: NOW, **kw)


def by_email(**kw):
    people = frozenset({"ann@acme.example", "bob@acme.example"}), frozenset({"bob@acme.example"})
    return verifier(view_group="", admin_group="", **{"emails": lambda: people, **kw})


def token(alg="RS256", key=entra.KEY_A, kid="rsa", **claims):
    body = {"iss": ISSUER, "aud": CLIENT, "iat": NOW - 5, "exp": NOW + 300, "sub": SUB, "groups": [VIEW], **claims}
    return jwt.encode({k: v for k, v in body.items() if v is not ...}, key, algorithm=alg, headers={"kid": kid})


def check(tok, v=None):
    return asyncio.run((v or verifier()).verify(f"Bearer {tok}")).on(None)  # as on a cluster without groups of its own


def refused(tok, v=None):
    with pytest.raises(AuthError) as e:
        check(tok, v)
    return e.value.reason


# ---- the signature -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("alg,key,kid", [("RS256", entra.KEY_A, "rsa"), ("PS256", entra.KEY_A, "rsa"), ("ES256", EC_KEY, "ec"),
                                         ("PS256", entra.KEY_B, "ps-only")])
def test_the_three_algorithms(alg, key, kid):
    assert check(token(alg, key, kid)).roles == ("viewer",)


@pytest.mark.parametrize("alg,key,kid,why", [
    ("none", None, "rsa", "wrong algorithm"),
    ("HS256", SECRET, "oct", "wrong algorithm"),
    ("RS384", entra.KEY_A, "rsa", "wrong algorithm"),  # right key, an algorithm that is not on the list
    ("ES384", EC_384, "ec", "wrong algorithm"),
    ("RS256", entra.KEY_A, "ec", "wrong algorithm"),  # the algorithm must fit the key's type
    ("ES256", EC_KEY, "rsa", "wrong algorithm"),
    ("RS256", entra.KEY_B, "ps-only", "wrong algorithm"),  # ... and the key's own `alg`
    ("RS256", WEAK, "weak", "unknown signing key"),
    ("RS256", entra.KEY_B, "enc", "unknown signing key"),
    ("RS256", entra.KEY_EVIL, "rsa", "bad signature"),
])
@pytest.mark.filterwarnings("ignore")
def test_every_other_signature_is_refused(alg, key, kid, why):
    assert refused(token(alg, key, kid)) == why


def test_a_shared_secret_is_never_a_key():
    """Also when somebody widens the list of algorithms: the key set's `oct` entry is not read at all."""
    assert oidc_key(KEYS[3]) is None
    v = verifier()
    v.algorithms = (*v.algorithms, "HS256")
    assert refused(token("HS256", SECRET, "oct"), v) == "unknown signing key"
    assert HMACAlgorithm  # the library can do it: it is our code that does not


def test_keys_that_are_no_keys():
    assert oidc_key(ec_jwk(EC_384, "x")) is None
    assert oidc_key(ec_jwk(EC_KEY, "x", alg="ES384")) is None
    assert oidc_key({**entra.jwk(entra.KEY_A, "x"), "alg": "HS256"}) is None
    assert isinstance(oidc_key(KEYS[0]), SigningKey) and oidc_key(KEYS[0]).algorithms == ("RS256", "PS256")


# ---- the claims ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("claims,why", [
    ({"iss": ISSUER + "/"}, "wrong issuer"),
    ({"iss": "https://id.acme.example/realms/other"}, "wrong issuer"),
    ({"aud": "another-app"}, "wrong audience"),
    ({"aud": ["another-app"]}, "wrong audience"),
    ({"aud": [CLIENT, "another-app"], "azp": "another-app"}, "wrong authorized party"),
    ({"exp": NOW - 61}, "expired"),
    ({"exp": ...}, "missing claim"),
    ({"nbf": NOW + 61}, "not yet valid"),
    ({"iat": NOW + 600}, "not yet valid"),
    ({"sub": ...}, "missing claim"),
    ({"sub": ""}, "missing claim"),
    ({"sub": " "}, "missing claim"),
    ({"sub": "a\nb"}, "missing claim"),
    ({"sub": "s" * 256}, "missing claim"),
])
def test_claims_that_are_refused(claims, why):
    assert refused(token(**claims)) == why


def test_a_provider_whose_clock_is_a_little_ahead():
    assert check(token(iat=NOW + 30, nbf=NOW + 30)).is_viewer


def test_several_audiences_with_us_as_the_authorized_party():
    assert check(token(aud=[CLIENT, "another-app"], azp=CLIENT)).is_viewer


def test_entra_checks_azp_and_the_list_of_groups_too(make, jwks, clock):
    now = clock.wall()
    get = lambda **c: make(role=None, token=jwks.token(now, **c)).get("/api/v1/me")  # noqa: E731
    assert get(aud=[entra.CLIENT, "x"], azp="x").status_code == 401
    assert get(aud=[entra.CLIENT, "x"], azp=entra.CLIENT).status_code == 200
    mixed = get(groups=[entra.VIEW, 7]).json()
    assert mixed["roles"] == [] and mixed["groups_claim"] == "missing"


# ---- groups --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("groups,roles,claim", [
    ([VIEW], ("viewer",), "present"),
    ([ADMIN], ("admin",), "present"),
    ([VIEW, ADMIN, "x"], ("viewer", "admin"), "present"),
    (["x"], (), "present"),
    ([VIEW.lower()], (), "present"),  # compared letter by letter
    ([ADMIN.lstrip("/")], (), "present"),
    ([VIEW + " "], (), "present"),
    (..., (), "missing"),
    (VIEW, (), "missing"),  # a string is not a list, although `in` would find the name in it
    ({VIEW: 1}, (), "missing"),
    ([VIEW, 1], (), "missing"),
])
def test_groups(groups, roles, claim):
    who = check(token(groups=groups))
    assert (who.roles, who.groups_claim, who.email_claim) == (roles, claim, "")


def test_another_claim_can_hold_the_groups():
    v = verifier(groups_claim="roles")
    assert check(token(groups=[ADMIN], roles=[VIEW]), v).roles == ("viewer",)


@pytest.mark.parametrize("claims,roles", [
    ({"realm_access": {"roles": [ADMIN]}}, ("admin",)),
    ({"realm_access.roles": [VIEW], "realm_access": {"roles": [ADMIN]}}, ("viewer",)),  # the claim of that very name first
    ({"realm_access": {"roles": ADMIN}}, ()),
    ({"realm_access": [ADMIN]}, ()),
    ({"realm_access.roles": None, "realm_access": {"roles": [ADMIN]}}, ()),
])
def test_a_path_to_the_groups_as_oauth2_proxy_reads_it(claims, roles):
    assert check(token(**claims), verifier(groups_claim="realm_access.roles")).roles == roles


@pytest.mark.parametrize("v,claims,why", [
    (verifier, {"groups": ["x"]}, "neither of the two groups"),
    (verifier, {"groups": VIEW}, "did not say which groups"),
    (by_email, {}, "sent no e-mail address"),
    (by_email, {"email": "ann@acme.example"}, "does not say whether"),
    (by_email, {"email": "ann@acme.example", "email_verified": 1}, "is not verified"),
    (by_email, {"email": "eve@acme.example", "email_verified": True}, "not on the list"),
])
def test_a_person_without_a_role_learns_why(v, claims, why):
    assert why in check(token(**claims), v()).no_role


def test_with_groups_an_address_decides_nothing():
    """An account without e-mail, or with an unverified one, signs in by its group."""
    assert check(token(email=...)).roles == ("viewer",) and check(token(email="ann@acme.example", email_verified=False)).is_viewer
    assert check(token(groups=["x"], email="bob@acme.example", email_verified=True)).roles == ()


# ---- e-mail addresses ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("claims,roles,claim", [
    ({"email": "ann@acme.example", "email_verified": True}, ("viewer",), "verified"),
    ({"email": "Bob@ACME.example", "email_verified": "true"}, ("viewer", "admin"), "verified"),
    ({"email": "eve@acme.example", "email_verified": True}, (), "verified"),
    ({"email": "ann@acme.example", "email_verified": False}, (), "unverified"),
    ({"email": "ann@acme.example", "email_verified": "false"}, (), "unverified"),
    ({"email": "ann@acme.example", "email_verified": 1}, (), "unverified"),
    ({"email": "ann@acme.example"}, (), "not stated"),
    ({"email_verified": True}, (), "missing"),
    ({"email": ["ann@acme.example"], "email_verified": True}, (), "missing"),
    # no other claim stands in for the address: people can often choose those themselves
    ({"email_verified": True, "preferred_username": "bob@acme.example", "upn": "bob@acme.example"}, (), "missing"),
    ({"email": "ann@acme.example\u212a", "email_verified": True}, (), "missing"),
])
def test_addresses(claims, roles, claim):
    who = check(token(**claims), by_email())
    assert (who.roles, who.email_claim) == (roles, claim)


def test_an_address_in_other_letters_is_another_address():
    """The Kelvin sign becomes a plain k in lower case."""
    v = verifier(view_group="", admin_group="", emails=lambda: (frozenset({"kim@acme.example"}), frozenset()))
    assert check(token(email="kim@acme.example", email_verified=True), v).is_viewer
    assert not check(token(email="\u212aim@acme.example", email_verified=True), v).is_viewer


def test_groups_do_not_count_with_a_list_of_addresses():
    assert check(token(groups=[VIEW, ADMIN], email="eve@acme.example", email_verified=True), by_email()).roles == ()


def test_accepting_a_provider_that_never_says_verified():
    v = by_email(accept_missing_email_verified=True)
    assert check(token(email="ann@acme.example"), v).roles == ("viewer",)
    assert check(token(email="ann@acme.example", email_verified=None), v).email_claim == "accepted"
    for said in (False, "false", "", 0):
        assert check(token(email="ann@acme.example", email_verified=said), v).roles == (), said


# ---- the list, while the API runs (review, finding 1) ----------------------------------------------------------------

def swap(path, text):
    """As mv does it: a new file in the old one's place."""
    new = path.with_suffix(".new")
    new.write_text(text)
    new.replace(path)


@pytest.mark.parametrize("write", [swap, lambda p, t: p.write_text(t)])
def test_a_person_taken_off_the_list_or_made_a_viewer_loses_it_at_the_next_request(app_, tmp_path, write):
    c = app_(emails=True, email="ann@acme.example", email_verified=True)
    people = tmp_path / "people.csv"
    roles = lambda: c.get("/api/v1/me").json()["roles"]  # noqa: E731
    write(people, "ann@acme.example,admin\nbob@acme.example,admin\n")
    assert roles() == ["viewer", "admin"] and c.get("/api/v1/audit").status_code == 200
    write(people, "ann@acme.example,viewer\nbob@acme.example,admin\n")
    assert roles() == ["viewer"] and c.get("/api/v1/audit").status_code == 403
    write(people, "bob@acme.example,admin\n")
    assert roles() == [] and c.get("/api/v1/meta").status_code == 403
    assert "not on the list" in c.get("/api/v1/me").json()["no_role"]
    write(people, "ann@acme.example,viewer\n")
    assert roles() == ["viewer"]


def test_a_bad_or_missing_list_lets_nobody_in_and_says_so_once(tmp_path, caplog):
    f = tmp_path / "people.csv"
    f.write_text("bob@acme.example,admin\n")
    v = by_email(emails=EmailList(str(f)))
    bob = token(email="bob@acme.example", email_verified=True)
    with caplog.at_level(logging.WARNING, "overvisor.pve"):
        assert check(bob, v).is_admin and caplog.text == ""
        for broken, why in (("bob@acme.example;admin\n", "line 1"), ("", "names nobody"), (None, "cannot read")):
            caplog.clear()
            swap(f, broken) if broken is not None else f.unlink()
            assert check(bob, v).roles == () == check(bob, v).roles and "cannot be used" in check(bob, v).no_role
            assert caplog.text.count("nobody can use Overvisor") == 1 and why in caplog.text and "bob" not in caplog.text
        caplog.clear()
        f.write_text("bob@acme.example,admin\n")
        assert check(bob, v).is_admin and "has changed: 1 address(es), 1 of them admins" in caplog.text


# ---- the discovery document and the keys ---------------------------------------------------------------------------

DOC = {"issuer": ISSUER, "jwks_uri": "https://keys.acme.example/jwks", "end_session_endpoint": ISSUER + "/logout"}
WELL_KNOWN = ISSUER + "/.well-known/openid-configuration"


def provider(doc=DOC, jwks=None, issuer=ISSUER, **answers):
    seen = []

    async def handler(request):
        url = str(request.url)
        seen.append(url)
        if url in answers:
            r = answers[url]
            return await r() if callable(r) else r
        return httpx.Response(200, json=doc if url.endswith("/openid-configuration") else jwks or {"keys": KEYS})

    d = Discovery(issuer, transport=httpx.MockTransport(handler))
    return d, seen


def fetch_error(d):
    with pytest.raises(ProviderError) as e:
        asyncio.run(d.fetch())
    return str(e.value)


def test_discovery_reads_two_documents():
    d, seen = provider()
    assert asyncio.run(d.fetch()) == {"keys": KEYS}
    assert seen == [WELL_KNOWN, DOC["jwks_uri"]] and d.end_session == ISSUER + "/logout"


def test_an_issuer_that_ends_in_a_slash_keeps_it():
    slash = "https://id.acme.example/application/o/overvisor/"
    d, seen = provider({**DOC, "issuer": slash}, issuer=slash)
    asyncio.run(d.fetch())
    assert seen[0] == slash + ".well-known/openid-configuration"
    d, _ = provider({**DOC, "issuer": slash.rstrip("/")}, issuer=slash)
    assert "another issuer" in fetch_error(d)


@pytest.mark.parametrize("doc,why", [
    ({**DOC, "issuer": "https://id.acme.example/realms/other"}, "another issuer"),
    ({**DOC, "issuer": ISSUER + "/"}, "another issuer"),
    ({"jwks_uri": DOC["jwks_uri"]}, "another issuer"),
    ({**DOC, "jwks_uri": "http://keys.acme.example/jwks"}, "no https jwks_uri"),
    ({**DOC, "jwks_uri": "https://user:pw@keys.acme.example/jwks"}, "no https jwks_uri"),
    ({**DOC, "jwks_uri": "file:///etc/passwd"}, "no https jwks_uri"),
    ({"issuer": ISSUER}, "no https jwks_uri"),
    ([], "not a JSON object"),
])
def test_a_wrong_discovery_document(doc, why):
    d, seen = provider(doc)
    assert why in fetch_error(d) and seen == [WELL_KNOWN]


@pytest.mark.parametrize("url", [WELL_KNOWN, DOC["jwks_uri"]])
@pytest.mark.parametrize("answer,why", [
    (lambda: httpx.Response(302, headers={"Location": "https://evil.example/"}), "HTTP 302"),
    (lambda: httpx.Response(500), "HTTP 500"),
    (lambda: httpx.Response(200, content=b"x"), "not JSON"),
    (lambda: httpx.Response(200, content=b'{"a":"' + b"x" * auth.FETCH_BYTES + b'"}'), "larger than 256 KB"),
    (lambda: httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=httpx.ByteStream(b"x")), "compressed"),
])
def test_an_answer_that_is_not_accepted(url, answer, why):
    d, seen = provider(**{url: answer()})
    assert why in fetch_error(d) and "https://evil.example/" not in seen


def test_the_time_for_both_documents_has_a_limit(monkeypatch):
    monkeypatch.setattr(auth, "FETCH_SECONDS", 0.05)

    async def slow():
        await asyncio.sleep(5)

    d, _ = provider(**{WELL_KNOWN: slow})
    with pytest.raises(TimeoutError):
        asyncio.run(d.fetch())


def test_only_https_even_as_a_transport_would_allow_more():
    assert Discovery(ISSUER).tls is True  # certifi, verified
    for bad in ("http://a.example", "https://", "https://a.example/#x", "https://a b.example", "https://a.example:0x", None, 7):
        assert auth.https_url(bad) is None, bad


def test_a_new_key_set_replaces_the_old_one_and_one_bad_key_spoils_nothing(caplog):
    clock, answer = [0.0], [{"keys": [{"kty": "RSA", "kid": "broken", "n": "!", "e": "!"}, *KEYS]}]

    async def fetch():
        return answer[0]

    c = KeyCache(fetch, clock=lambda: clock[0], provider="Acme ID", read_key=oidc_key)
    asyncio.run(c.key("rsa"))
    answer[0], clock[0] = {"error": "ann@acme.example"}, 3601.0  # no list of keys: a failure, so the old ones stay
    with caplog.at_level(logging.WARNING, "overvisor.pve"):
        asyncio.run(c.key("rsa"))
    assert "no list of keys" in caplog.text and "ann@" not in caplog.text
    answer[0], clock[0] = {"keys": [KEYS[1]]}, 3700.0
    asyncio.run(c.key("ec"))
    with pytest.raises(AuthError):
        asyncio.run(c.key("rsa"))


def test_only_a_bearer_token_of_a_sane_size():
    for header, why in ((f"Basic {token()}", "not a bearer token"), (f"Bearer {'x' * 16385}", "not a bearer token"), (None, "missing token")):
        with pytest.raises(AuthError) as e:
            asyncio.run(verifier().verify(header))
        assert e.value.reason == why


@pytest.mark.parametrize("bad", [True, "1", float("nan"), float("inf"), None, [1]])
@pytest.mark.parametrize("name", ["exp", "nbf", "iat"])
def test_a_time_is_a_real_number(name, bad):
    refused(token(**{name: bad}))


@pytest.mark.parametrize("address", ["https://id.acme.example:0/x", "https://id.acme.example:99999/x", "https://id.\u0430cme.example/x",
                                     "https://id.acme.example/" + "x" * 2048, "https:///x", "https://id.acme.example/a b"])
def test_addresses_in_the_discovery_document_that_are_refused(address):
    assert auth.https_url("https://id.acme.example:8443/x") and auth.https_url(address) is None


def test_the_size_of_an_rsa_key_has_an_upper_limit_and_entras_keys_are_rsa(monkeypatch):
    big = entra.jwk(entra.KEY_A, "rsa")
    monkeypatch.setattr(auth, "RSA_BITS", range(1024, 2048))
    assert not (oidc_key(big) and oidc_key(big).algorithms)
    monkeypatch.undo()
    assert max(auth.RSA_BITS) == 8192 and oidc_key(big).algorithms == ("RS256", "PS256")
    assert auth.entra_key(ec_jwk(EC_KEY, "ec")) is None and auth.entra_key(big).algorithms == ("RS256",)


def test_entras_keys_are_fetched_without_redirects_and_without_a_proxy(monkeypatch):
    seen = {}

    class Client(httpx.AsyncClient):
        def __init__(self, **kw):
            seen.update(kw)
            super().__init__(**kw, transport=httpx.MockTransport(lambda r: httpx.Response(302, headers={"location": "https://evil.example/"})))

    monkeypatch.setattr(auth.httpx, "AsyncClient", Client)
    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(auth.fetch_jwks_from("https://login.microsoftonline.com/keys")())
    assert seen["trust_env"] is False


def test_entras_person_and_groups(make, jwks, clock):
    t = lambda **c: {"Authorization": f"Bearer {jwks.token(clock.wall(), 'viewer', **c)}"}  # noqa: E731
    c = make()
    assert c.get("/api/v1/me", headers=t(groups=[entra.VIEW.upper()])).json()["roles"] == ["viewer"]
    for oid in ("", None, 7, ["x"], "\u200b\n"):
        r = c.get("/api/v1/me", headers=t(oid=oid))
        assert (r.status_code, r.json()["detail"]) == (401, "missing claim")
    assert c.get("/api/v1/me", headers=t(preferred_username="an\u202en\n@x")).json()["user"] == "ann@x"


def test_only_fixed_texts_reach_the_log(caplog):
    """What a provider or a token says is not copied into the log: it could be anything."""
    with caplog.at_level(logging.DEBUG):
        for doc in ({**DOC, "issuer": "https://SECRET.example"}, {**DOC, "jwks_uri": "http://SECRET.example"}):
            c = KeyCache(provider(doc)[0].fetch, provider="Acme ID", read_key=oidc_key)
            with pytest.raises(AuthError):
                asyncio.run(c.key("rsa"))
        with pytest.raises(AuthError) as e:
            check(token(aud="SECRET", email="SECRET@acme.example"))
    assert "Acme ID" in caplog.text and "SECRET" not in caplog.text + e.value.reason


def test_the_discovery_is_cached_like_the_keys_and_failures_name_the_provider(caplog):
    d, seen = provider()
    clock = [0.0]
    c = KeyCache(d.fetch, clock=lambda: clock[0], provider="Acme ID", read_key=oidc_key)
    asyncio.run(c.key("rsa"))
    asyncio.run(c.key("ec"))
    assert len(seen) == 2
    bad, _ = provider({**DOC, "issuer": "https://evil.example"})
    c.fetch, clock[0] = bad.fetch, 3601.0
    with caplog.at_level(logging.WARNING, "overvisor.pve"):
        asyncio.run(c.key("rsa"))  # the old keys stay in use
    assert "Acme ID keys could not be fetched: the discovery document names another issuer" in caplog.text
    assert "evil.example" not in caplog.text


# ---- sign-out ------------------------------------------------------------------------------------------------------

def test_the_sign_out_address_is_the_providers_own():
    d, _ = provider()
    asyncio.run(d.fetch())
    assert check(token(), verifier(discovery=d)).sign_out == ISSUER + "/logout"
    none, _ = provider({**DOC, "end_session_endpoint": "http://id.acme.example/logout"})
    asyncio.run(none.fetch())
    assert check(token(), verifier(discovery=none)).sign_out == ""
    assert auth.end_session_url("https://a.example/x?p=1", "t&k") == "https://a.example/x?p=1&id_token_hint=t%26k"


def test_sign_out_ends_both_sessions_and_takes_no_address_from_the_caller(app_, monkeypatch):
    c = app_(groups=[])  # also without a role
    r = c.get("/api/v1/sign-out", follow_redirects=False)  # the provider has no address: only our session
    assert (r.status_code, r.headers["location"]) == (302, "/oauth2/sign_out") and "sign_out" not in c.get("/api/v1/me").json()
    monkeypatch.setattr(Discovery, "end_session", ISSUER + "/logout", raising=False)
    monkeypatch.setattr(Discovery, "__init__", lambda self, *a, **k: None)
    c = app_(groups=[])
    assert c.get("/api/v1/me").json()["sign_out"] == "/api/v1/sign-out"
    r = c.get("/api/v1/sign-out?rd=https://evil.example/&end_session=https://evil.example/", follow_redirects=False)
    tok = c.headers["Authorization"].removeprefix("Bearer ")
    assert (r.status_code, r.headers["location"]) == (302, f"{ISSUER}/logout?id_token_hint={tok}")
    gone = r.headers.get_list("set-cookie")
    assert len(gone) == 11 and gone[0].startswith('_overvisor_oauth2="";')
    assert all("Max-Age=0" in x and "Domain=overvisor.acme.example" in x and "Path=/" in x and "Secure" in x for x in gone)
    del c.headers["Authorization"]
    r = c.get("/api/v1/sign-out", follow_redirects=False)  # without a valid token: our own session still ends (second review, 1)
    assert (r.status_code, r.headers["location"]) == (302, "/oauth2/sign_out") and "set-cookie" not in r.headers
    assert c.post("/api/v1/sign-out", follow_redirects=False).status_code == 401


# ---- through the API -----------------------------------------------------------------------------------------------

@pytest.fixture
def app_(make, settings, jwks, clock, tmp_path):
    jwks.keys = KEYS
    people = tmp_path / "people.csv"
    people.write_text("ann@acme.example,admin\n")

    def _app(emails=False, **claims):
        who = {"signin_emails_file": str(people), "view_group": "", "admin_group": ""} if emails else {"view_group": VIEW, "admin_group": ADMIN}
        s = dataclasses.replace(settings, signin="oidc", oidc_issuer=ISSUER, client_id=CLIENT, tenant_id="", **who)
        now = int(clock.wall())
        return make(with_settings=s, role=None, token=token(**{"iat": now, "exp": now + 300, **claims}))
    return _app


def test_me_and_the_roles(app_, upstream):
    c = app_(groups=[VIEW], preferred_username="ann")
    me = c.get("/api/v1/me").json()
    assert (me["user"], me["roles"], me["groups_claim"]) == ("ann", ["viewer"], "present") and "sign_out" not in me
    assert c.get("/api/v1/meta").status_code == 200
    assert c.post("/api/v1/vms/node2/218/power", json={"action": "start"}, headers=WRITE_HEADERS).status_code == 403
    nobody = app_(groups=[])
    assert nobody.get("/api/v1/me").json()["roles"] == [] and nobody.get("/api/v1/vms").status_code == 403
    me = app_(emails=True, email="ann@acme.example").get("/api/v1/me").json()
    assert me["email_claim"] == "not stated" and "groups_claim" not in me and me["roles"] == []


def test_an_entra_token_is_nobody_here(app_, make, jwks, clock):
    assert app_(iss=entra.ISSUER).get("/api/v1/me").status_code == 401


def test_the_audit_log_names_the_issuer_with_the_id_and_old_lines_stay_readable(app_, audit_dir):
    c = app_(groups=[VIEW, ADMIN])
    c.post("/api/v1/vms/node2/218/power", json={"action": "start"}, headers=WRITE_HEADERS)
    files = list(audit_dir.glob("*.jsonl"))
    lines = [json.loads(x) for f in files for x in f.read_text().splitlines()]
    assert lines and all((x["oid"], x["iss"]) == (SUB, ISSUER) for x in lines)
    before = len(c.get("/api/v1/audit").json()["data"])
    old = {k: v for k, v in lines[-1].items() if k != "iss"}
    with files[0].open("a") as f:
        f.write(json.dumps({**old, "id": "old-1", "oid": entra.OID}) + "\n")
    rows = c.get("/api/v1/audit").json()["data"]
    assert len(rows) == before + 1


def test_a_persons_file_belongs_to_issuer_and_sub(state_dir):
    a, b = check(token()), check(token(sub="sub-1"))
    v = verifier()
    v.issuer = "https://id.acme.example/realms/other"
    c = check(token(iss=v.issuer), v)
    assert len({a.stored_as, b.stored_as, c.stored_as}) == 3 and a.oid == SUB
    assert check(token(sub="../../x")).stored_as.startswith("oidc-")
    store = StateStore(str(state_dir), wall=lambda: NOW)
    assert store.keys(a.stored_as) == []
    for bad in ("../../x", "oidc-" + "g" * 64, a.stored_as + "\n", SUB):
        with pytest.raises(StateError):
            store.keys(bad)


def test_with_a_list_an_unverified_address_is_no_name_either():
    who = check(token(email="bob@acme.example", email_verified=False), by_email())
    assert (who.user, who.roles) == (SUB, ())


def test_tasks_and_jobs_show_the_id_too(app_, audit_dir):
    c = app_(groups=[VIEW, ADMIN], preferred_username="bob")
    r = c.post("/api/v1/vms/node2/218/power", json={"action": "start"}, headers=WRITE_HEADERS)
    shown = f"bob ({SUB})"
    assert shown in c.app.state.ops01.kit.ctx.upid_users.values() and r.json()["upid"] in c.app.state.ops01.kit.ctx.upid_users
    assert list(c.app.state.auditor.users_by_upid().values()) == [shown]
    job = Job(id="1", kind="deploy", title="t", user="bob", oid=SUB, node="n", created=0.0, chains=[], shown=shown)
    assert job.public()["user"] == shown and not {"oid", "shown"} & set(job.public())
    assert job_from_dict(job.saved()) == job
    old = dataclasses.replace(job, shown="")
    assert old.public()["user"] == "bob" and "shown" not in old.saved()


def test_other_people_see_the_id_next_to_a_name_that_can_be_chosen(app_):
    who = check(token(groups=[ADMIN], preferred_username="bob"))
    assert (who.user, who.shown) == ("bob", f"bob ({SUB})") and check(token()).shown == SUB
    assert auth.shown_name("ann", entra.OID, entra.ISSUER) == "ann" == auth.shown_name("ann", entra.OID, None)
    c = app_(groups=[VIEW, ADMIN], preferred_username="=bob")
    c.post("/api/v1/vms/node2/218/power", json={"action": "start"}, headers=WRITE_HEADERS)
    row = next(r for r in c.get("/api/v1/activity").json()["data"] if r["source"] == "overvisor")
    assert (row["user"], row["user_id"], row["issuer"]) == (f"=bob ({SUB})", SUB, ISSUER)
    head, *lines = c.get("/api/v1/activity.csv").text.splitlines()
    assert head.endswith(",user_id,issuer") and any(x.endswith(f",{SUB},{ISSUER}") and f"'=bob ({SUB})" in x for x in lines)


# ---- the settings --------------------------------------------------------------------------------------------------

BASE = {"OVERVISOR_SITE_FILE": HERE_SITE, "OVERVISOR_CLUSTERS_FILE": "/dev/null", "PVE_ENDPOINTS": ",".join(ENDPOINTS),
        "PVE_TOKEN_ID": TOKEN_ID, "OVERVISOR_CLUSTER_ID": "acme-lab", "OVERVISOR_ORIGIN": "https://overvisor.acme.example"}
OIDC = {**BASE, "OVERVISOR_SIGNIN": "oidc", "OVERVISOR_OIDC_ISSUER": ISSUER, "OVERVISOR_CLIENT_ID": CLIENT}
GROUPS = {**OIDC, "OVERVISOR_VIEW_GROUP": VIEW, "OVERVISOR_ADMIN_GROUP": ADMIN}
ENTRA = {**BASE, "OVERVISOR_TENANT_ID": entra.TENANT, "OVERVISOR_CLIENT_ID": entra.CLIENT, "OVERVISOR_VIEW_GROUP": entra.VIEW,
         "OVERVISOR_ADMIN_GROUP": entra.ADMIN, "OVERVISOR_SIGNIN_DOMAINS": "acme.example"}


@pytest.fixture
def emails(tmp_path):
    f = tmp_path / "emails.csv"
    f.write_text("# who may sign in\nann@acme.example,viewer\n\nBob@Acme.example, admin\r\n")
    return {**OIDC, "OVERVISOR_SIGNIN_EMAILS_FILE": str(f)}


def stops(env):
    with pytest.raises(ConfigError) as e:
        load_settings(env)
    return str(e.value)


def test_the_settings_of_each_kind(emails):
    s = load_settings(GROUPS)
    assert (s.signin, s.oidc_issuer, s.view_group, s.admin_group, s.oidc_groups_claim) == ("oidc", ISSUER, VIEW, ADMIN, "groups")
    s = load_settings(emails)
    assert read_emails(s.signin_emails_file) == ({"ann@acme.example", "bob@acme.example"}, {"bob@acme.example"})
    assert s.accept_missing_email_verified is False
    assert load_settings({**emails, "OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED": "yes"}).accept_missing_email_verified
    # an .env from before OIDC-01, and compose's empty values for what it does not have
    for more in ({}, {"OVERVISOR_SIGNIN": ""}, {"OVERVISOR_OIDC_CA_FILE": "", "OVERVISOR_SIGNIN_EMAILS_FILE": ""},
                 {"OVERVISOR_ENTRA_SIGNIN_CLAIM": "preferred_username"}):
        s = load_settings({**ENTRA, **more})
        assert (s.signin, s.tenant_id, s.view_group) == ("entra", entra.TENANT, entra.VIEW)


@pytest.mark.parametrize("change,why", [
    ({"OVERVISOR_SIGNIN": "google"}, "OVERVISOR_SIGNIN must be"),
    ({"OVERVISOR_VIEW_GROUP": "", "OVERVISOR_ADMIN_GROUP": ""}, "nobody is named"),
    ({"OVERVISOR_ADMIN_GROUP": ""}, "OVERVISOR_ADMIN_GROUP is not set"),
    ({"OVERVISOR_VIEW_GROUP": ""}, "OVERVISOR_OAUTH2_ALLOWED_GROUP is not set"),
    ({"OVERVISOR_ADMIN_GROUP": VIEW}, "must be different groups"),
    ({"OVERVISOR_VIEW_GROUP": "a,b"}, "OVERVISOR_OAUTH2_ALLOWED_GROUP must be one group"),
    ({"OVERVISOR_ADMIN_GROUP": 'a"b'}, "OVERVISOR_ADMIN_GROUP must be one group"),
    ({"OVERVISOR_SIGNIN_EMAILS_FILE": "/dev/null"}, "not both"),
    ({"OVERVISOR_VIEW_GROUP": "", "OVERVISOR_ADMIN_GROUP": "", "OVERVISOR_SIGNIN_EMAILS_FILE": "/dev/null"}, "names nobody"),
    ({"OVERVISOR_VIEW_GROUP": "", "OVERVISOR_ADMIN_GROUP": "", "OVERVISOR_SIGNIN_EMAILS_FILE": "/nonexistent"}, "cannot read"),
    ({"OVERVISOR_TENANT_ID": entra.TENANT}, "OVERVISOR_TENANT_ID is set"),
    ({"OVERVISOR_SIGNIN_DOMAINS": "acme.example"}, "OVERVISOR_SIGNIN_DOMAINS is set"),
    ({"OVERVISOR_ENTRA_SIGNIN_CLAIM": "email"}, "OVERVISOR_ENTRA_SIGNIN_CLAIM is set"),
    ({"OVERVISOR_OIDC_ISSUER": ""}, "OVERVISOR_OIDC_ISSUER is not set"),
    ({"OVERVISOR_OIDC_ISSUER": "http://id.acme.example"}, "OVERVISOR_OIDC_ISSUER must be"),
    ({"OVERVISOR_OIDC_ISSUER": ISSUER + "?x=1"}, "OVERVISOR_OIDC_ISSUER must be"),
    ({"OVERVISOR_OIDC_ISSUER": ISSUER + "#x"}, "OVERVISOR_OIDC_ISSUER must be"),
    ({"OVERVISOR_OIDC_ISSUER": "https://login.microsoftonline.com/common/v2.0"}, "every Microsoft account"),
    ({"OVERVISOR_OIDC_ISSUER": "https://login.microsoftonline.com/Organizations/v2.0"}, "every Microsoft account"),
    ({"OVERVISOR_OIDC_ISSUER": "https://login.microsoftonline.us/consumers/v2.0"}, "every Microsoft account"),
    ({"OVERVISOR_OIDC_ISSUER": "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"}, "every Microsoft"),
    ({"OVERVISOR_CLIENT_ID": "a b"}, "OVERVISOR_OAUTH2_CLIENT_ID"),
    ({"OVERVISOR_OIDC_REFRESH": "51m"}, "OVERVISOR_OIDC_REFRESH"),
    ({"OVERVISOR_OIDC_REFRESH": "0"}, "OVERVISOR_OIDC_REFRESH"),
    ({"OVERVISOR_OIDC_SCOPES": "a  b"}, "OVERVISOR_OIDC_SCOPES"),
    ({"OVERVISOR_OIDC_NAME": "<b>"}, "OVERVISOR_OIDC_NAME"),
    ({"OVERVISOR_OIDC_GROUPS_CLAIM": "a b"}, "OVERVISOR_OIDC_GROUPS_CLAIM"),
    ({"OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED": "true"}, "must be yes or no"),
    ({"OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED": "yes"}, "is only for OVERVISOR_SIGNIN_EMAILS_DIR"),
])
def test_a_wrong_or_contradicting_oidc_setting_stops_the_start(change, why):
    assert why in stops({**GROUPS, **change})


@pytest.mark.parametrize("change,why", [
    ({"OVERVISOR_OIDC_ISSUER": ISSUER}, "OVERVISOR_OIDC_ISSUER is set, but OVERVISOR_SIGNIN is entra"),
    ({"OVERVISOR_SIGNIN_EMAILS_FILE": "/x"}, "OVERVISOR_SIGNIN_EMAILS_DIR is set, but"),
    ({"OVERVISOR_ENTRA_SIGNIN_CLAIM": "upn"}, "OVERVISOR_ENTRA_SIGNIN_CLAIM must be"),
    ({"OVERVISOR_TENANT_ID": "common"}, "must be an Entra object ID"),
    ({"OVERVISOR_TENANT_ID": "organizations"}, "must be an Entra object ID"),
    ({"OVERVISOR_TENANT_ID": "consumers"}, "must be an Entra object ID"),
    ({"OVERVISOR_TENANT_ID": "9188040d-6c67-4c5b-b112-36a304b66dad"}, "every personal Microsoft account"),
    ({"OVERVISOR_SIGNIN_DOMAINS": "*"}, "OVERVISOR_SIGNIN_DOMAINS"),
    ({"OVERVISOR_ADMIN_GROUP": entra.VIEW}, "must be different groups"),
])
def test_a_wrong_or_contradicting_entra_setting_stops_the_start(change, why):
    assert why in stops({**ENTRA, **change})


@pytest.mark.parametrize("text,why", [
    ("", "names nobody"),
    ("# only a comment\n", "names nobody"),
    ("ann@acme.example\n", "line 1"),
    ("ann@acme.example,owner\n", "line 1"),
    ("ann@acme.example,viewer,x\n", "line 1"),
    ("ok@acme.example,viewer\n*,viewer\n", "line 2"),
    ("@acme.example,viewer\n", "line 1"),
    ('"ann@acme.example",viewer\n', "line 1"),
    (" ann@acme.example,viewer\n", "line 1"),
    ("ann@acme.example,viewer\nAnn@acme.example,admin\n", "there twice"),
    ("\u00e4nn@acme.example,viewer\n", "not ASCII"),
    ("# x\n" * 70_000, "larger than"),
])
def test_a_list_that_the_gate_could_read_differently_stops_the_start(emails, tmp_path, text, why):
    f = tmp_path / "bad.csv"
    f.write_text(text)
    assert why in stops({**emails, "OVERVISOR_SIGNIN_EMAILS_FILE": str(f)})


def test_the_providers_ca_file_is_the_only_one_trusted_for_it(settings, monkeypatch):
    from app import main
    contexts, seen = {}, {}
    monkeypatch.setattr(main, "tls_context", lambda f, what="": contexts.setdefault(f, object()))
    monkeypatch.setattr(main, "OidcVerifier", lambda *a, **k: k["discovery"])
    s = dataclasses.replace(settings, signin="oidc", oidc_issuer=ISSUER, oidc_ca_file="/own-ca.pem", client_id=CLIENT)
    d = main._verifier(s, None, None, None)
    assert d.tls is contexts["/own-ca.pem"]

    class Client(httpx.AsyncClient):
        def __init__(self, **kw):
            seen.update(kw)
            super().__init__(**{**kw, "verify": True})

    monkeypatch.setattr(auth.httpx, "AsyncClient", Client)
    d.transport = provider()[0].transport
    asyncio.run(d.fetch())
    assert seen["verify"] is d.tls and seen["trust_env"] is False and seen["follow_redirects"] is False


def test_a_ca_file_that_cannot_be_read_stops_the_start(settings):
    from app.main import create_app
    s = dataclasses.replace(settings, signin="oidc", oidc_issuer=ISSUER, oidc_ca_file="/nonexistent", client_id=CLIENT,
                            tenant_id="", view_group=VIEW, admin_group=ADMIN)
    with pytest.raises(ConfigError, match="OVERVISOR_OIDC_CA_FILE"):
        create_app(s)
