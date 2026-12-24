# SPDX-License-Identifier: AGPL-3.0-or-later
"""Who is calling (ACT-01): the Entra ID token that oauth2-proxy passes as `Authorization: Bearer <id token>`.

Every request except /healthz must carry a valid one, reads included:
- RS256 signature against the tenant's published keys (JWKS), cached for an hour and fetched again when a token
  names a key id (`kid`) that is not in the cache (Entra rolls its keys);
- `iss` = https://login.microsoftonline.com/<tenant>/v2.0, `aud` = the app registration's appId;
- `exp` and `nbf` with 60 s leeway; `oid` must be there.

The identity used in logs and in the audit log comes from the verified token only, never from `X-Forwarded-Email`.

Roles come from the `groups` claim (group object IDs): `viewer` = OVERVISOR_VIEW_GROUP, `admin` =
OVERVISOR_ADMIN_GROUP. A token with group overage (`_claim_names` naming `groups`) is treated as having no groups,
with one warning in the log; Microsoft Graph is never called.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm

log = logging.getLogger("overvisor.pve")  # stderr, next to the other operational warnings

LEEWAY = 60
JWKS_TTL = 3600
JWKS_MIN_REFETCH = 60  # at most one fetch attempt per 60 s, failed or not (an unknown kid, an outage)
JWKS_MAX_AGE = 86400  # keys last fetched more than 24 h ago stop being trusted while refreshing keeps failing


class AuthError(Exception):
    """Fixed, short reasons ("expired", "bad signature", ...). Never the token or a claim value."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Identity:
    oid: str
    user: str  # preferred_username (UPN)
    name: str
    groups: frozenset[str]
    roles: tuple[str, ...]
    overage: bool = False
    groups_claim: str = "present"  # present | missing | overage: shown by /me so a missing claim is easy to spot

    @property
    def is_admin(self) -> bool:
        return "admin" in self.roles

    @property
    def is_viewer(self) -> bool:
        return bool(self.roles)  # an admin may read too


def _clean(v: Any, limit: int = 254) -> str:
    s = v if isinstance(v, str) else ""
    return "".join(ch for ch in s if ch.isprintable())[:limit]


def fetch_jwks_from(url: str) -> Callable[[], Awaitable[dict]]:
    """The real key fetcher: one GET to Entra's published keys, TLS verified against the system CA bundle (certifi)."""

    async def fetch() -> dict:
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0), follow_redirects=False, trust_env=False,
                                     headers={"Accept": "application/json", "User-Agent": "overvisor-api"}) as c:
            r = await c.get(url)
            r.raise_for_status()
            return r.json()

    return fetch


@dataclass
class KeyCache:
    fetch: Callable[[], Awaitable[dict]]
    clock: Callable[[], float] = time.monotonic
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
                log.warning("Entra keys could not be fetched: %s", type(e).__name__)
                return
            keys = {}
            for k in doc.get("keys", []) if isinstance(doc, dict) else []:
                if isinstance(k, dict) and k.get("kty") == "RSA" and isinstance(k.get("kid"), str):
                    try:
                        keys[k["kid"]] = RSAAlgorithm.from_jwk(json.dumps(k))
                    except Exception:  # one bad key does not spoil the others
                        continue
            if keys:
                self._keys = keys
                self._fetched = self.clock()

    async def key(self, kid: str):
        if self.clock() - self._fetched > JWKS_TTL or kid not in self._keys:
            await self._refresh()
        if self.clock() - self._fetched > JWKS_MAX_AGE:
            if self._keys:
                log.warning("Entra keys are more than 24 h old and could not be refreshed: no longer trusted")
                self._keys = {}
            raise AuthError("signing keys unavailable")
        k = self._keys.get(kid)
        if k is None:
            raise AuthError("unknown signing key")
        return k


class Verifier:
    def __init__(self, tenant_id: str, client_id: str, view_group: str, admin_group: str, keys: KeyCache,
                 wall: Callable[[], float] = time.time):
        self.issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        self.client_id = client_id
        self.view_group = view_group.lower()
        self.admin_group = admin_group.lower()
        self.keys = keys
        self.wall = wall
        self._overage_warned = False

    async def verify(self, authorization: str | None) -> Identity:
        if not authorization:
            raise AuthError("missing token")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token or len(token) > 16384:
            raise AuthError("not a bearer token")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise AuthError("malformed token") from None
        if header.get("alg") != "RS256":
            raise AuthError("wrong algorithm")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise AuthError("no key id")
        key = await self.keys.key(kid)
        try:
            claims = self._decode(token, key)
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
        oid = _clean(claims.get("oid"), 64)
        if not oid:
            raise AuthError("missing claim")
        overage = isinstance(claims.get("_claim_names"), dict) and "groups" in claims["_claim_names"]
        groups: frozenset[str] = frozenset()
        claim = "overage" if overage else "present" if isinstance(claims.get("groups"), list) else "missing"
        if overage:
            if not self._overage_warned:
                log.warning("an ID token has group overage (_claim_names): treated as no groups; Graph is not called")
                self._overage_warned = True
        elif isinstance(claims.get("groups"), list):
            groups = frozenset(g.lower() for g in claims["groups"] if isinstance(g, str))
        roles = tuple(r for r, g in (("viewer", self.view_group), ("admin", self.admin_group)) if g in groups)
        return Identity(oid=oid, user=_clean(claims.get("preferred_username")) or oid,
                        name=_clean(claims.get("name"), 128), groups=groups, roles=roles, overage=overage,
                        groups_claim=claim)

    def _decode(self, token: str, key) -> dict:
        """Signature, `iss`, `aud` and required claims by PyJWT; `exp`/`nbf` here against `wall` (60 s leeway), so the
        tests can move the clock."""
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=self.client_id, issuer=self.issuer,
                            options={"require": ["exp", "iss", "aud", "oid"], "verify_exp": False, "verify_nbf": False})
        now = self.wall()
        exp, nbf = claims.get("exp"), claims.get("nbf")
        if not isinstance(exp, (int, float)) or now > exp + LEEWAY:
            raise jwt.ExpiredSignatureError()
        if isinstance(nbf, (int, float)) and now < nbf - LEEWAY:
            raise jwt.ImmatureSignatureError()
        return claims
