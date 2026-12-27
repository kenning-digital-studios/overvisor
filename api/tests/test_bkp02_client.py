# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKP-02: the PBS client (app/pbs.py): the certificate is always checked, only the listed paths can be asked, and the
token stays inside."""
from __future__ import annotations

import asyncio
import datetime
import http.server
import json
import ssl
import threading

import certifi
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.config import tls_context
from app.pbs import FIXED, RIGHTS, PbsClient, PbsDown, PbsReader
from app.site import BackupServer
from tests.pbsmock import SECRET, TOKEN_ID

NAME = "pbs-a.acme.example"


def certificate(directory, file: str, *names: str):
    """A certificate as PBS makes its own (proxmox-backup src/config/mod.rs, update_self_signed_cert): self-signed, not a CA, for
    server authentication. PBS's has key identifiers too; test_bkp02_review.py has one with them. Returns (its path, the path of certificate and key)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Proxmox Backup Server"), x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=365000))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (directory / f"{file}.pem").write_bytes(pem)
    (directory / f"{file}-key.pem").write_bytes(pem + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return str(directory / f"{file}.pem"), str(directory / f"{file}-key.pem")


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    """A TLS server on 127.0.0.1 with the certificate `right`; `wrong` has the same names and another key."""
    d = tmp_path_factory.mktemp("pbs-tls")
    right, pair = certificate(d, "right", "localhost", "pbs-a", NAME)
    wrong, _ = certificate(d, "wrong", "localhost", "pbs-a", NAME)
    seen: dict = {"names": [], "requests": []}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen["requests"].append((self.path, self.headers.get("Authorization")))
            body = json.dumps({"data": {"version": "4.2", "release": "16"}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pair)
    ctx.sni_callback = lambda sock, name, c: seen["names"].append(name)

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, address):
            pass  # a client that refuses the certificate hangs up
    srv = Server(("127.0.0.1", 0), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], right, wrong, seen
    srv.shutdown()
    srv.server_close()


def server(port: int = 8007, cert: str = "/x", tls_name: str = NAME) -> BackupServer:
    return BackupServer(id="pbs-a", name="A", endpoint=f"https://127.0.0.1:{port}", host="127.0.0.1", port=port, tls_name=tls_name, cert=cert,
                        token_id=TOKEN_ID, token_file="/x")


def ask(s: BackupServer, path: str = "/version", ns: str = ""):
    async def go():
        c = PbsClient(s, SECRET, tls_context(s.cert))
        try:
            return await c.get(path, ns)
        finally:
            await c.aclose()
    return asyncio.run(go())


def test_the_right_certificate_and_name(tls_server):
    port, right, _, seen = tls_server
    assert ask(server(port, right))["release"] == "16"  # though the connection goes to an address that is not in the certificate
    assert seen["names"][-1] == NAME and seen["requests"][-1] == ("/api2/json/version", f"PBSAPIToken={TOKEN_ID}:{SECRET}")


@pytest.mark.parametrize("cert,name", [("wrong", NAME), ("right", "pbs-b.acme.example"), ("right", "127.0.0.1"), ("public", NAME)])
def test_another_certificate_or_name_is_refused_before_the_token_is_sent(tls_server, cert, name):
    port, right, wrong, seen = tls_server
    before = len(seen["requests"])
    with pytest.raises(PbsDown, match="certificate is not the expected one"):
        ask(server(port, {"right": right, "wrong": wrong, "public": certifi.where()}[cert], name))
    assert len(seen["requests"]) == before


def test_a_context_that_does_not_check_is_refused():
    loose = ssl.create_default_context()
    loose.check_hostname = 0
    for ctx in (None, "x", True, loose, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)):
        with pytest.raises(ValueError, match="verifying TLS context"):
            PbsClient(server(), SECRET, ctx)


def test_the_token_is_in_no_repr():
    c = PbsClient(server(), SECRET, ssl.create_default_context())
    r = PbsReader(server(), c)
    assert not [x for x in (repr(c), str(c), repr(r), repr(server()), repr(c._http)) if SECRET in x]
    asyncio.run(c.aclose())


def test_the_client_can_only_get():
    import re
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1] / "app" / "pbs.py").read_text()
    assert {n for n in vars(PbsClient) if not n.startswith("_")} == {"get", "aclose"}
    assert sorted(re.findall(r"self\._http\.(\w+)\(", src)) == ["aclose", "get"]


@pytest.mark.parametrize("path,ns", [
    ("/admin/datastore", ""), ("/admin/datastore/vault", ""), ("/admin/datastore/vault/gc", ""), ("/admin/datastore/vault/snapshots/x", ""),
    ("/admin/datastore/../snapshots", ""), ("/admin/datastore/va/snapshots", ""), ("/admin/datastore/" + "a" * 33 + "/snapshots", ""),
    ("/admin/datastore/a b/snapshots", ""), ("/admin/datastore/vault/snapshots?x=1", ""), ("/admin/datastore/vault%2f/snapshots", ""),
    ("/admin/datastore/vault/snapshots\n", ""), ("/admin/datastore/vault/snapshots", "../x"), ("/admin/datastore/vault/snapshots", "a//b"),
    ("/admin/datastore/vault/snapshots", "/a"), ("/admin/datastore/vault/snapshots", "a/"), ("/admin/datastore/vault/snapshots", "a&store=b"),
    ("/admin/datastore/vault/snapshots", "/".join("a" * 8)), ("/admin/datastore/vault/snapshots", "a\n"), ("/admin/datastore/vault/namespace", "a"),
    ("/version", "a"), ("/access/users", ""), ("/config/sync", ""), ("version", ""), ("", ""), ("/nodes/localhost/tasks", ""),
    (RIGHTS, ""), (RIGHTS, "va"), (RIGHTS, "vault/"), (RIGHTS, "../access"), (RIGHTS, "vault/a//b"), (RIGHTS, "vault&auth-id=x"), (RIGHTS, "/vault"),
    (RIGHTS, "vault\n"), (RIGHTS, "vault/" + "a" * 112), (RIGHTS + "/x", "vault"), ("/access/acl", "")])
def test_no_other_path_can_be_asked(path, ns):
    with pytest.raises(ValueError, match="unsafe path"):
        PbsClient._query(path, ns)


def test_the_paths_that_can():
    assert {p: PbsClient._query(p, "") for p in FIXED} == FIXED and len(FIXED) == 7
    for ns in ("a/b-1/c.d", "/".join("a" * 7)):
        assert PbsClient._query("/admin/datastore/vault/snapshots", ns) == {"ns": ns}
    assert PbsClient._query("/admin/datastore/vault/namespace", "") == PbsClient._query("/admin/datastore/abc/snapshots", "") == {}
    assert PbsClient._query(RIGHTS, "vault") == {"path": "/datastore/vault"} and PbsClient._query(RIGHTS, "vault/a/b") == {"path": "/datastore/vault/a/b"}
    assert len(PbsClient._query(RIGHTS, "vault/" + "a" * 111)["path"]) == 128
