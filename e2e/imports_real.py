# SPDX-License-Identifier: AGPL-3.0-or-later
"""The real overvisor-api with the things to import of its own tests (api/tests/importlab.py), for e2e/imports.review.spec.js. Nothing leaves this process.

    python e2e/imports_real.py     reads a JSON list of {method, path, body} from its standard input, asks them as an admin, one after another, and prints
                                   {answers: [{status, body}], sent: [what reached the simulated Proxmox as a change]}"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

import certifi  # noqa: E402
import respx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings, tls_context  # noqa: E402
from app.main import create_app  # noqa: E402
from app.pve import PveClient  # noqa: E402
from app.pve_ops import PveOpsClient  # noqa: E402
from app.site import load_site  # noqa: E402
from tests import entra, pvemock  # noqa: E402
from tests.conftest import APP_IP, ENDPOINTS, OPS_SECRET, OPS_TOKEN_ID, ORIGIN, SECRET, SITE_FILE, TOKEN_ID, WRITE_HEADERS, Clock, Upstream  # noqa: E402
from tests.importlab import Lab  # noqa: E402


def main() -> None:
    asked = json.load(sys.stdin)
    with tempfile.TemporaryDirectory() as place, respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        for name, text in (("read", SECRET), ("ops", OPS_SECRET)):
            (Path(place) / name).write_text(text)
        for name in ("audit", "state"):
            (Path(place) / name).mkdir()
        s = Settings(endpoints=ENDPOINTS, token_id=TOKEN_ID, token_file=f"{place}/read", ca_file=certifi.where(), app_ip=APP_IP, version="test", ref="0" * 40, tenant_id=entra.TENANT,
                     client_id=entra.CLIENT, view_group=entra.VIEW, admin_group=entra.ADMIN, ops_token_id=OPS_TOKEN_ID, ops_token_file=f"{place}/ops", audit_dir=f"{place}/audit",
                     state_dir=f"{place}/state", origin=ORIGIN, site=load_site(SITE_FILE), cluster_id="acme-lab", cluster_site="Head office")
        up, clock, jwks = Upstream(override=Lab()), Clock(), entra.Jwks()
        router.route(host__regex=r"^10\.20\.0\.2[1-5]$", port=8006).mock(side_effect=up.handler)
        tls = tls_context(s.ca_file)
        app = create_app(s, client=PveClient(ENDPOINTS, TOKEN_ID, SECRET, tls, clock=clock), ops=PveOpsClient(ENDPOINTS, OPS_TOKEN_ID, OPS_SECRET, tls, clock=clock),
                         jwks_fetch=jwks.fetch, clock=clock, wall=clock.wall)
        app.state.clusters["acme-lab"].app.state.known_nodes.update(pvemock.NODES)
        with TestClient(app, client=(APP_IP, 50000), base_url="http://overvisor-api:8000", headers={**WRITE_HEADERS, "Authorization": f"Bearer {jwks.token(clock.wall(), role='admin')}"}) as c:
            got = [c.request(q["method"], q["path"], json=q.get("body")) for q in asked]
        sent = [params for method, _path, params in up.ops_calls() if method != "GET"]
        print("\n" + json.dumps({"answers": [{"status": r.status_code, "body": r.json()} for r in got], "sent": sent}))


if __name__ == "__main__":
    main()
