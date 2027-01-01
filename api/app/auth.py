# SPDX-License-Identifier: AGPL-3.0-or-later
"""Who is calling (ACT-01, OIDC-01): the ID token that oauth2-proxy passes as `Authorization: Bearer <id token>`.

There is one sign-in provider per installation: Microsoft Entra (OVERVISOR_SIGNIN=entra, the default; `Verifier`) or
any OpenID Connect provider (`oidc`; `OidcVerifier`).

Every request except /healthz must carry a valid one, reads included. With Entra:
- RS256 signature against the tenant's published keys (JWKS), cached for an hour and fetched again when a token
  names a key id (`kid`) that is not in the cache (Entra rolls its keys);
- `iss` = https://login.microsoftonline.com/<tenant>/v2.0, `aud` = the app registration's appId;
- `exp` and `nbf` with 60 s leeway; `oid` must be there.

Who may do what depends on the cluster. `verify` gives a `Person`, who has no role at all; `Person.on(access)` gives the `Identity` with the
roles on one cluster (app/clusters.py: Roles). Code that forgets this step finds no role to ask for, and fails.

The identity used in logs and in the audit log comes from the verified token only, never from `X-Forwarded-Email`.

Roles come from the `groups` claim (group object IDs): `viewer` = OVERVISOR_VIEW_GROUP, `admin` =
OVERVISOR_ADMIN_GROUP. A token with group overage (`_claim_names` naming `groups`) is treated as having no groups,
with one warning in the log; Microsoft Graph is never called.

With another provider the same checks hold, and what differs is (OIDC-01):
- the issuer is OVERVISOR_OIDC_ISSUER; the keys' address comes from its /.well-known/openid-configuration (`Discovery`:
  https only, no redirects, the document must name exactly this issuer, bounded size and time), read again with the keys;
- RS256, PS256 or ES256, and only the ones that fit the key's own type;
- the stable id is `sub`; it means something only together with the issuer;
- groups are compared exactly; or, for a provider without groups, roles come from a list of e-mail addresses (app/config.py:
  EmailList, read again for every token), and an address counts only when the token says `email_verified: true`.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import ssl
import time
from dataclasses import dataclass, field, fields
from typing import Any, Awaitable, Callable
from urllib.parse import quote, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

log = logging.getLogger("overvisor.pve")  # stderr, next to the other operational warnings

LEEWAY = 60
JWKS_TTL = 3600
JWKS_MIN_REFETCH = 60  # at most one fetch attempt per 60 s, failed or not (an unknown kid, an outage)
FETCH_SECONDS = 10.0  # OIDC: for the discovery document and the keys together
FETCH_BYTES = 256 * 1024  # OIDC: each of the two
RSA_BITS = range(2048, 8193)  # OIDC: a weaker key is no proof, a huge one only costs time
JWKS_MAX_AGE = 86400  # keys last fetched more than 24 h ago stop being trusted while refreshing keeps failing


class AuthError(Exception):
    """Fixed, short reasons ("expired", "bad signature", ...). Never the token or a claim value."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Access:
    """Who may use one cluster (`access` in clusters.json), by the groups' names as `Person.groups` has them."""
    view: frozenset[str]
    admin: frozenset[str]
    written: dict = field(default_factory=dict, compare=False)  # {"view": [...], "admin": [...]} as the file has them, for an admin to read


@dataclass(frozen=True)
class Person:
    """Whom the token names. On purpose without `roles`, `is_admin` and `is_viewer`: those are of an Identity, on one cluster."""
    oid: str
    user: str  # preferred_username (UPN)
    name: str
    groups: frozenset[str]
    everywhere: tuple[str, ...]  # what the two global groups (or the list of addresses) say: for `on` only
    overage: bool = False
    groups_claim: str = "present"  # present | missing | overage: shown by /me so a missing claim is easy to spot
    # OIDC-01, e-mail list only: verified | accepted (no email_verified claim, and the deployment accepts that) |
    # not stated | unverified | missing. Shown by /me instead of groups_claim.
    email_claim: str = ""
    storage_id: str = ""  # OIDC-01: names this person's state file; empty: the oid, as always with Entra
    sign_out: str = ""  # OIDC-01: the provider's own sign-out address, when it has one (never leaves the API but in /sign-out)
    why_not: str = ""  # why there would be no role, in one sentence for the person
    issuer: str = ""  # OIDC-01: only with a provider that is not Entra
    token_user: str = ""  # preferred_username exactly as the token has it; empty: it has none (app/personpve.py)
    iat: float | None = None  # when the token was issued, if it says so

    def outdated(self, than: Any) -> bool:
        """This token is from before the one that `than` (with `groups` and `iat`) came with, and has other groups. It stays good for up to an hour, in another
        browser for example, but says nothing about the groups of now."""
        return self.groups != than.groups and self.iat is not None and than.iat is not None and self.iat < than.iat

    def on(self, access: Access | None) -> Identity:
        """This person on the cluster with that `access`; None: a cluster without it, where the global groups decide. A global admin is admin on every cluster."""
        roles, source = self.everywhere, "global"
        if access is not None and not self.is_global_admin:
            roles, source = tuple(r for r, groups in (("viewer", access.view), ("admin", access.admin)) if groups & self.groups), "access"
        return Identity(**{f.name: getattr(self, f.name) for f in fields(Person)}, roles=roles, role_from=source if roles else "",
                        no_role="" if roles else self.why_not)

    @property
    def is_global_admin(self) -> bool:
        return "admin" in self.everywhere

    @property
    def stored_as(self) -> str:
        return self.storage_id or self.oid

    @property
    def shown(self) -> str:
        """The name for lists that other people read (tasks, jobs, activity). See `shown_name`."""
        return shown_name(self.user, self.oid, self.issuer)


@dataclass(frozen=True)
class Identity(Person):
    """A person on one cluster. Only `Person.on` makes one."""
    roles: tuple[str, ...] = ()
    role_from: str = ""  # global | access: what gave the role; for the log lines
    no_role: str = ""  # why there is no role; empty when there is one
    needs_admin: str = "Needs overvisor-admins"  # the refusal for who is not admin here

    @property
    def is_admin(self) -> bool:
        return "admin" in self.roles

    @property
    def is_viewer(self) -> bool:
        return bool(self.roles)  # an admin may read too


ENTRA_ISSUER = "https://login.microsoftonline.com/"
NOT_ALLOWED = "Your account is in neither of the two groups that may use this console."
NO_CLUSTER = "Your account is in none of the groups that may use a cluster here."  # the same where clusters have groups of their own


def shown_name(user: str, oid: Any, issuer: Any) -> str:
    """OIDC-01: outside Entra a user name can be one that the person chose, so two people can have the same. The provider's
    id for the person stands next to it. Audit lines from before OIDC-01 have no issuer: they are Entra's."""
    if not isinstance(issuer, str) or not issuer or issuer.startswith(ENTRA_ISSUER) or not isinstance(oid, str) or oid == user:
        return user
    return f"{user} ({oid})"


def _number(v: Any) -> bool:
    """A time in a token: a real, finite number. NaN compares false with everything, so it would never expire."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _clean(v: Any, limit: int = 254) -> str:
    s = v if isinstance(v, str) else ""
    return "".join(ch for ch in s if ch.isprintable())[:limit]


def _text(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _string_list(v: Any) -> list[str] | None:
    """A claim that must be a list of strings; None for anything else."""
    return v if isinstance(v, list) and all(isinstance(x, str) for x in v) else None


def fetch_jwks_from(url: str) -> Callable[[], Awaitable[dict]]:
    """The real key fetcher: one GET to Entra's published keys, TLS verified against the system CA bundle (certifi)."""

    async def fetch() -> dict:
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0), follow_redirects=False, trust_env=False,
                                     headers={"Accept": "application/json", "User-Agent": "overvisor-api"}) as c:
            r = await c.get(url)
            r.raise_for_status()
            return r.json()

    return fetch


class ProviderError(Exception):
    """What is wrong with the provider's answer: a fixed text, for the log. Never a part of the answer itself."""


def https_url(v: Any) -> str | None:
    """`v` when it is a plain https address (no user info, fragment, space or control character), else None."""
    if not isinstance(v, str) or len(v) > 2048 or not v.isascii() or any(ch <= " " or ch in '"<>\\\x7f' for ch in v):
        return None
    try:
        u = urlsplit(v)
        port_ok = u.port is None or u.port > 0
    except ValueError:
        return None
    return v if port_ok and u.scheme == "https" and u.hostname and "@" not in u.netloc and "#" not in v else None


def provider_client(tls: ssl.SSLContext | bool, transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=httpx.Timeout(5.0), follow_redirects=False, trust_env=False, verify=tls, transport=transport,
                             headers={"Accept": "application/json", "Accept-Encoding": "identity", "User-Agent": "overvisor-api"})


async def provider_json(r: httpx.Response, what: str) -> dict:
    """One answer of the provider, still being read; nothing of it is in an error."""
    if r.status_code != 200:  # a redirect too
        raise ProviderError(f"the {what} answered HTTP {r.status_code}")
    if r.headers.get("content-encoding", "identity").lower() != "identity":
        raise ProviderError(f"the {what} is compressed")  # not asked for; its real size would be unknown
    body = bytearray()
    async for chunk in r.aiter_bytes():
        body += chunk
        if len(body) > FETCH_BYTES:
            raise ProviderError(f"the {what} is larger than {FETCH_BYTES // 1024} KB")
    try:
        doc = json.loads(bytes(body))
    except (ValueError, RecursionError):
        raise ProviderError(f"the {what} is not JSON") from None
    if not isinstance(doc, dict):
        raise ProviderError(f"the {what} is not a JSON object")
    return doc


class Discovery:
    """An OpenID Connect provider's keys (OIDC-01): its discovery document, then the key set that names. Both are read on
    every refresh of the KeyCache, so the document is cached exactly like the keys."""

    def __init__(self, issuer: str, tls: ssl.SSLContext | bool = True, transport: httpx.AsyncBaseTransport | None = None):
        self.issuer = issuer
        self.tls = tls  # True: the public CAs (certifi); a context: only the deployment's own CA file
        self.transport = transport  # tests
        self.end_session: str | None = None
        self.sign_in: tuple[str, str, bool] | None = None  # for app/freshsignin.py: where to sign in, where to redeem a code, whether the secret goes into the form

    async def fetch(self) -> dict:
        async with asyncio.timeout(FETCH_SECONDS):
            async with provider_client(self.tls, self.transport) as c:
                doc = await self._json(c, self.issuer.removesuffix("/") + "/.well-known/openid-configuration", "discovery document")
                if doc.get("issuer") != self.issuer:
                    raise ProviderError("the discovery document names another issuer than OVERVISOR_OIDC_ISSUER")
                jwks_uri = https_url(doc.get("jwks_uri"))
                if jwks_uri is None:
                    raise ProviderError("the discovery document has no https jwks_uri")
                keys = await self._json(c, jwks_uri, "key set")
        self.end_session = https_url(doc.get("end_session_endpoint"))
        authorize, redeem, methods = https_url(doc.get("authorization_endpoint")), https_url(doc.get("token_endpoint")), doc.get("token_endpoint_auth_methods_supported")
        self.sign_in = (authorize, redeem, isinstance(methods, list) and "client_secret_post" in methods) if authorize and redeem else None
        return keys

    @staticmethod
    async def _json(c: httpx.AsyncClient, url: str, what: str) -> dict:
        async with c.stream("GET", url) as r:
            return await provider_json(r, what)


@dataclass(frozen=True)
class SigningKey:
    key: Any
    algorithms: tuple[str, ...]  # what this key may verify: decided by the key, never by the token


def entra_key(k: dict) -> SigningKey | None:
    return SigningKey(RSAAlgorithm.from_jwk(json.dumps(k)), ("RS256",)) if k.get("kty") == "RSA" else None


def oidc_key(k: dict) -> SigningKey | None:
    """RSA (RS256, PS256) or P-256 (ES256) public keys for signatures; the key's own `alg` narrows it further. Anything
    else, a shared secret (`oct`) above all, is no key."""
    if k.get("use", "sig") != "sig":
        return None
    if k.get("kty") == "RSA":
        key = RSAAlgorithm.from_jwk(json.dumps({"kty": "RSA", "n": k["n"], "e": k["e"]}))  # never the private parts
        algorithms = ("RS256", "PS256") if key.key_size in RSA_BITS else ()
    elif k.get("kty") == "EC" and k.get("crv") == "P-256":
        key = ECAlgorithm.from_jwk(json.dumps({"kty": "EC", "crv": "P-256", "x": k["x"], "y": k["y"]}))
        algorithms = ("ES256",) if isinstance(key.curve, ec.SECP256R1) else ()
    else:
        return None
    if "alg" in k:
        algorithms = tuple(a for a in algorithms if a == k["alg"])
    return SigningKey(key, algorithms) if algorithms else None


@dataclass
class KeyCache:
    fetch: Callable[[], Awaitable[dict]]
    clock: Callable[[], float] = time.monotonic
    provider: str = "Entra"  # for the log
    read_key: Callable[[dict], SigningKey | None] = entra_key
    _keys: dict[str, Any] = field(default_factory=dict)
    _fetched: float = -1e18  # last successful fetch
    _attempted: float = -1e18  # last attempt, successful or not
    _lock: asyncio.Lock | None = None

    async def _refresh(self) -> None:
        self._lock = self._lock or asyncio.Lock()
        async with self._lock:
            if self.clock() - self._attempted < JWKS_MIN_REFETCH:
                return  # asked (or tried) less than a minute ago: use what there is
            self._attempted = self.clock()
            try:
                doc = await self.fetch()
            except Exception as e:  # network, TLS, HTTP status, JSON: the cached keys (if any) stay in use, up to 24 h
                log.warning("%s keys could not be fetched: %s", self.provider,
                            e if isinstance(e, ProviderError) else type(e).__name__)
                return
            if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
                log.warning("%s keys could not be read: the answer has no list of keys", self.provider)
                return
            keys = {}
            for k in doc["keys"]:
                if isinstance(k, dict) and isinstance(k.get("kid"), str):
                    try:
                        key = self.read_key(k)
                    except Exception:  # one bad key does not spoil the others
                        continue
                    if key is not None:
                        keys[k["kid"]] = key
            # A provider that withdraws a key takes it out of this list: what is no longer there is no longer trusted, also
            # when nothing usable is left. Only a fetch that failed (above) keeps the old keys.
            if not keys:
                log.warning("%s published no usable signing key: every token is refused until it does", self.provider)
            self._keys = keys
            self._fetched = self.clock()

    async def key(self, kid: str) -> SigningKey:
        if self.clock() - self._fetched > JWKS_TTL or kid not in self._keys:
            await self._refresh()
        if self.clock() - self._fetched > JWKS_MAX_AGE:
            if self._keys:
                log.warning("%s keys are more than 24 h old and could not be refreshed: no longer trusted", self.provider)
                self._keys = {}
            raise AuthError("signing keys unavailable")
        k = self._keys.get(kid)
        if k is None:
            raise AuthError("unknown signing key")
        return k


class Verifier:
    """Microsoft Entra: one tenant, two security groups by their object id."""

    algorithms: tuple[str, ...] = ("RS256",)
    subject_claim = "oid"

    def __init__(self, tenant_id: str, client_id: str, view_group: str, admin_group: str, keys: KeyCache,
                 wall: Callable[[], float] = time.time):
        self.issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        self.client_id = client_id
        self.view_group = view_group.lower()
        self.admin_group = admin_group.lower()
        self.keys = keys
        self.wall = wall
        self._overage_warned = False

    async def verify(self, authorization: str | None) -> Person:
        return self.person(await self.claims(authorization))

    async def claims(self, authorization: str | None) -> dict:
        """What a good token says; app/freshsignin.py looks at more of it than `person` does."""
        if not authorization:
            raise AuthError("missing token")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token or len(token) > 16384:
            raise AuthError("not a bearer token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthError("malformed token") from None
        alg = header.get("alg")
        if alg not in self.algorithms:
            raise AuthError("wrong algorithm")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise AuthError("no key id")
        key = await self.keys.key(kid)
        if alg not in key.algorithms:
            raise AuthError("wrong algorithm")
        try:
            claims = self._decode(token, key.key, alg)
        except jwt.ExpiredSignatureError:
            raise AuthError("expired") from None
        except jwt.ImmatureSignatureError:
            raise AuthError("not yet valid") from None
        except jwt.InvalidAudienceError:
            raise AuthError("wrong audience") from None
        except jwt.InvalidIssuerError:
            raise AuthError("wrong issuer") from None
        except jwt.InvalidSignatureError:
            raise AuthError("bad signature") from None
        except jwt.MissingRequiredClaimError:
            raise AuthError("missing claim") from None
        except jwt.PyJWTError:
            raise AuthError("invalid token") from None
        if not self._asked_for_by_us(claims):
            raise AuthError("wrong authorized party")
        return claims

    def _asked_for_by_us(self, claims: dict) -> bool:
        """A token for several parties says in `azp` which of them asked for it: that must be this application."""
        several = isinstance(claims["aud"], list) and len(claims["aud"]) > 1
        return not several or claims.get("azp", self.client_id) == self.client_id

    def person(self, claims: dict) -> Person:
        oid = _clean(claims.get("oid"), 64)
        if not oid:
            raise AuthError("missing claim")
        overage = isinstance(claims.get("_claim_names"), dict) and "groups" in claims["_claim_names"]
        groups: frozenset[str] = frozenset()
        listed = _string_list(claims.get("groups"))
        claim = "overage" if overage else "missing" if listed is None else "present"
        if overage:
            if not self._overage_warned:
                log.warning("an ID token has group overage (_claim_names): treated as no groups; Graph is not called")
                self._overage_warned = True
        elif listed is not None:
            groups = frozenset(g.lower() for g in listed)
        roles = tuple(r for r, g in (("viewer", self.view_group), ("admin", self.admin_group)) if g in groups)
        return Person(oid=oid, user=_clean(claims.get("preferred_username")) or oid,
                      name=_clean(claims.get("name"), 128), groups=groups, everywhere=roles, overage=overage,
                      groups_claim=claim, token_user=_text(claims.get("preferred_username")), iat=claims.get("iat"), why_not={
                          "overage": "You are in too many groups for the sign-in to list them.",
                          "missing": "The sign-in did not say which groups you are in."}.get(claim, NOT_ALLOWED))

    def _decode(self, token: str, key, alg: str) -> dict:
        """Signature, `iss`, `aud` and required claims by PyJWT; the times here, each a real number, against `wall` (60 s
        leeway: a provider's clock may be a little ahead), so the tests can move the clock."""
        claims = jwt.decode(token, key, algorithms=[alg], audience=self.client_id, issuer=self.issuer,
                            options={"require": ["exp", "iss", "aud", self.subject_claim], "verify_exp": False, "verify_nbf": False,
                                     "verify_iat": False})
        now = self.wall()
        if any(name in claims and not _number(claims[name]) for name in ("exp", "nbf", "iat")):
            raise jwt.InvalidTokenError()
        if now > claims["exp"] + LEEWAY:
            raise jwt.ExpiredSignatureError()
        if any(now < claims[name] - LEEWAY for name in ("nbf", "iat") if name in claims):
            raise jwt.ImmatureSignatureError()
        return claims


class OidcVerifier(Verifier):
    """OIDC-01: any other OpenID Connect provider. Who may do what comes from two groups, or from a list of e-mail
    addresses; app/config.py makes sure that it is exactly one of the two, and that somebody is named."""

    algorithms = ("RS256", "PS256", "ES256")
    subject_claim = "sub"

    def __init__(self, issuer: str, client_id: str, keys: KeyCache, *, view_group: str = "", admin_group: str = "",
                 groups_claim: str = "groups", emails: Callable[[], tuple[frozenset[str], frozenset[str]] | None] | None = None,
                 accept_missing_email_verified: bool = False,
                 discovery: Discovery | None = None, wall: Callable[[], float] = time.time):
        self.issuer = issuer
        self.client_id = client_id
        self.view_group = view_group
        self.admin_group = admin_group
        self.groups_claim = groups_claim
        self.emails = emails  # (viewers, admins) as the list is now, asked for every token; None: the list is unusable
        self.accept_missing_email_verified = accept_missing_email_verified
        self.discovery = discovery
        self.keys = keys
        self.wall = wall

    def _asked_for_by_us(self, claims: dict) -> bool:
        """Stricter than for Entra, whose ID tokens have no `azp`: when it is there it must be us, and with several audiences
        it must be there."""
        several = isinstance(claims["aud"], list) and len(claims["aud"]) > 1
        return claims["azp"] == self.client_id if "azp" in claims else not several

    def _groups(self, claims: dict) -> list[str] | None:
        """The claim of that name, else the path it describes (`realm_access.roles`): what oauth2-proxy does with it."""
        value: Any = claims
        if self.groups_claim in claims:
            return _string_list(claims[self.groups_claim])
        for part in self.groups_claim.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        return _string_list(value)

    def person(self, claims: dict) -> Person:
        sub = claims.get("sub")
        # Never shortened or cleaned: two different people must not become one.
        if not isinstance(sub, str) or not 1 <= len(sub) <= 255 or not all(" " <= ch <= "~" for ch in sub) or not sub.strip():
            raise AuthError("missing claim")
        groups: frozenset[str] = frozenset()
        groups_claim, email_claim = "present", ""
        email, state = self._email(claims)
        trusted = state in ("verified", "accepted")  # an address that nobody has checked names nobody, not even in the log
        if self.emails is not None:
            email_claim, now = state, self.emails()
            user = email if trusted else sub
            roles = tuple(r for r, people in zip(("viewer", "admin"), now or ()) if trusted and email in people)
            no_role = {"missing": "The sign-in provider sent no e-mail address for your account.",
                       "not stated": "The sign-in provider does not say whether your e-mail address is verified.",
                       "unverified": "Your e-mail address is not verified at the sign-in provider."}.get(state) or (
                "The list of people who may use this console cannot be used at the moment." if now is None else
                "Your e-mail address is not on the list of people who may use this console.")
        else:
            listed = self._groups(claims)
            groups_claim, groups = ("missing", groups) if listed is None else ("present", frozenset(listed))
            user = _clean(claims.get("preferred_username")) or (email if trusted else sub)
            roles = tuple(r for r, g in (("viewer", self.view_group), ("admin", self.admin_group)) if g and g in groups)
            no_role = "The sign-in did not say which groups you are in." if listed is None else NOT_ALLOWED
        return Person(oid=sub, user=user, name=_clean(claims.get("name"), 128), groups=groups, everywhere=roles,
                      groups_claim=groups_claim, email_claim=email_claim, issuer=self.issuer, token_user=_text(claims.get("preferred_username")),
                      sign_out=self.discovery.end_session or "" if self.discovery else "", why_not=no_role,
                      storage_id="oidc-" + hashlib.sha256(f"{self.issuer}\n{sub}".encode()).hexdigest(), iat=claims.get("iat"))

    def _email(self, claims: dict) -> tuple[str, str]:
        """The address in lower case, and what it is worth. ASCII only: outside it, two addresses that differ can become
        the same in lower case. Some providers (Google's own example) write the claim as the string "true"."""
        email, verified = claims.get("email"), claims.get("email_verified")
        if not isinstance(email, str) or not email or not email.isascii() or not email.isprintable() or len(email) > 254:
            return "", "missing"
        if verified is True or verified == "true":
            state = "verified"
        elif verified is None:
            state = "accepted" if self.accept_missing_email_verified else "not stated"
        else:
            state = "unverified"
        return email.lower(), state


def end_session_url(address: str, id_token: str) -> str:
    """OIDC-01: the provider's sign-out address with the token that says whose session ends. The address is the discovery
    document's, never the caller's: a link must not be able to choose where a token goes (review, finding 2)."""
    return f"{address}{'&' if '?' in address else '?'}id_token_hint={quote(id_token, safe='')}"
