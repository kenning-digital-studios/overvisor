# SPDX-License-Identifier: AGPL-3.0-or-later
"""OIDC-01, the independent security review. Each test here failed before the fix, and proves
the finding whose number it names. Keys are made in this process, the people are invented, nothing leaves it."""
import asyncio

import pytest

from app.auth import AuthError, KeyCache, oidc_key
from app.config import ConfigError, load_settings
from tests.test_oidc import CLIENT, KEYS, NOW, OIDC, SUB, check, refused, token


def test_f3_a_key_set_that_became_empty_takes_the_old_keys_away():
    """The provider answers, correctly, that it has no key any more. That is no outage: the old keys must not last 24 h."""
    clock, answer = [0.0], [{"keys": KEYS}]

    async def fetch():
        return answer[0]

    async def run():
        c = KeyCache(fetch, clock=lambda: clock[0], read_key=oidc_key)
        await c.key("rsa")
        answer[0], clock[0] = {"keys": []}, 3601.0
        await c.key("rsa")

    with pytest.raises(AuthError):
        asyncio.run(run())


def test_f4_entra_as_oidc_never_accepts_an_address_that_is_not_stated_as_verified(tmp_path):
    f = tmp_path / "emails.csv"
    f.write_text("ann@acme.example,admin\n")
    with pytest.raises(ConfigError):
        load_settings({**OIDC, "OVERVISOR_SIGNIN_EMAILS_FILE": str(f), "OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED": "yes",
                       "OVERVISOR_OIDC_ISSUER": "https://login.microsoftonline.com/11111111-2222-4333-8444-555555555555/v2.0"})


def test_f5_an_unverified_address_does_not_name_the_person_in_the_audit_log():
    who = check(token(email="bob@acme.example", email_verified=False))
    assert who.user == SUB


@pytest.mark.parametrize("claims", [{"aud": CLIENT, "azp": "another-app"}, {"aud": [CLIENT], "azp": "another-app"},
                                    {"aud": [CLIENT, "another-app"]}])
def test_f6_a_token_that_another_application_asked_for(claims):
    refused(token(**claims))


@pytest.mark.parametrize("claims", [{"exp": float("nan")}, {"exp": float("inf")}, {"nbf": str(NOW + 9999)}, {"nbf": float("nan")}])
def test_f7_times_that_are_no_numbers(claims):
    refused(token(**claims))
