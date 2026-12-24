# SPDX-License-Identifier: AGPL-3.0-or-later
"""A fake Entra tenant for the tests: RSA keys generated at import, a JWKS document, and ID tokens shaped like the
ones oauth2-proxy passes on (v2.0 issuer, aud = appId, oid, preferred_username, name, groups).

Nothing here is real: the IDs below are made up (they are not the tenant, app or groups in docs/), and the keys exist
only in this process.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

TENANT = "00000000-0000-4000-8000-00000000aaaa"
CLIENT = "00000000-0000-4000-8000-00000000bbbb"
VIEW = "00000000-0000-4000-8000-00000000cccc"
ADMIN = "00000000-0000-4000-8000-00000000dddd"
OTHER = "00000000-0000-4000-8000-00000000eeee"
ISSUER = f"https://login.microsoftonline.com/{TENANT}/v2.0"
USER = "tester@example.invalid"
OID = "00000000-0000-4000-8000-0000000000f1"


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


KEY_A, KEY_B, KEY_EVIL = _key(), _key(), _key()


def jwk(private, kid: str) -> dict:
    d = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    return {**d, "kid": kid, "use": "sig", "kty": "RSA"}


@dataclass
class Jwks:
    keys: list[dict] = field(default_factory=lambda: [jwk(KEY_A, "kid-a")])
    fetches: int = 0
    fail: bool = False

    async def fetch(self) -> dict:
        self.fetches += 1
        if self.fail:
            raise OSError("keys endpoint down")
        return {"keys": list(self.keys)}

    def token(self, now: float, role: str | None = "viewer", *, key=KEY_A, kid: str = "kid-a", **claims) -> str:
        groups = {"viewer": [VIEW], "admin": [VIEW, ADMIN], "admin-only": [ADMIN], None: [OTHER]}[role]
        body = {"iss": ISSUER, "aud": CLIENT, "iat": int(now) - 5, "nbf": int(now) - 5, "exp": int(now) + 3600,
                "oid": OID, "tid": TENANT, "preferred_username": USER, "name": "Test User", "groups": groups,
                "ver": "2.0"}
        body.update(claims)
        for k in [k for k, v in body.items() if v is ...]:
            del body[k]  # claims=... drops a claim
        return jwt.encode(body, key, algorithm="RS256", headers={"kid": kid})


def tamper(token: str) -> str:
    """Same header and signature, a changed payload (the groups claim), so only the signature check can catch it."""
    h, p, s = token.split(".")
    payload = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    payload["groups"] = [VIEW, ADMIN]
    p2 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{h}.{p2}.{s}"
