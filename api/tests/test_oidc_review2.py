# SPDX-License-Identifier: AGPL-3.0-or-later
"""OIDC-01, the second independent review. Each test here failed before the fix, and proves
the finding that it names. The keys are made in this process and the people are invented; nothing leaves it."""
import pytest

from app.config import ConfigError, load_settings
from tests.test_oidc import OIDC, app_  # noqa: F401  (a fixture)


def test_f1_sign_out_works_with_a_token_that_is_no_longer_valid(app_, clock):  # noqa: F811
    """The page keeps its Sign out link when the token has run out. The answer must still lead to an end of the session
    (oauth2-proxy's own sign-out deletes the cookies without asking for a token), not to a bare 401 that leaves it."""
    now = int(clock.wall())
    c = app_(groups=[], iat=now - 7200, exp=now - 3600)
    r = c.get("/api/v1/sign-out", follow_redirects=False)
    assert (r.status_code, r.headers.get("location")) == (302, "/oauth2/sign_out")
    assert c.get("/api/v1/me").status_code == 401  # and nothing else opens


@pytest.mark.parametrize("host", ["acme.ciamlogin.com", "acme.b2clogin.com"])
def test_f3_microsofts_customer_tenants_are_microsoft_too(tmp_path, host):
    f = tmp_path / "emails.csv"
    f.write_text("ann@acme.example,admin\n")
    with pytest.raises(ConfigError):
        load_settings({**OIDC, "OVERVISOR_SIGNIN_EMAILS_FILE": str(f), "OVERVISOR_OIDC_ACCEPT_MISSING_EMAIL_VERIFIED": "yes",
                       "OVERVISOR_OIDC_ISSUER": f"https://{host}/11111111-2222-4333-8444-555555555555/v2.0"})
