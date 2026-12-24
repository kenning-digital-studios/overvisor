# SPDX-License-Identifier: AGPL-3.0-or-later
"""OPS-01 §4: ISO/template upload, streamed through the API. The memory test pushes 256 MB through the API (more than
the 192 MB container) and checks that Python's traced peak stays a few MB: the file is never held.

The browser side is httpx's ASGITransport (it streams the request body into the app chunk by chunk). The Proxmox side
is a transport that consumes the multipart body as it arrives, because respx would read the whole body first."""
import asyncio
import json
import re
import tracemalloc

import httpx
import pytest

from tests.conftest import APP_IP, OPS_SECRET, OPS_TOKEN_ID, WRITE_HEADERS

H = WRITE_HEADERS
MB = 1 << 20
UPID = "UPID:node2:00001234:00005678:6763F1A0:imgcopy::overvisor-ops@pve!console:"


class Sink(httpx.AsyncBaseTransport):
    """Proxmox's upload endpoint: reads the body as a stream and keeps only counts, the head and the tail."""

    def __init__(self, status=200):
        self.requests = []
        self.status = status

    async def handle_async_request(self, request):
        total, head, tail = 0, b"", b""
        async for chunk in request.stream:
            if len(head) < 1024:
                head += chunk[: 1024 - len(head)]
            tail = (tail + chunk[-256:])[-256:]
            total += len(chunk)
        self.requests.append({"url": str(request.url), "headers": dict(request.headers), "total": total, "head": head,
                              "tail": tail})
        if self.status != 200:
            return httpx.Response(self.status, json={"data": None, "message": "storage full"})
        return httpx.Response(200, json={"data": UPID})


@pytest.fixture
def setup(make):
    tc = make(role="admin")
    app = tc.app
    sink = Sink()
    app.state.ops._http = httpx.AsyncClient(transport=sink)
    return tc, app, sink


def asgi(app, token_headers):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=(APP_IP, 50000)),
                             base_url="http://overvisor-api:8000", headers=token_headers)


async def body(size: int, chunk: int = MB):
    block = bytes(chunk)
    sent = 0
    while sent < size:
        n = min(chunk, size - sent)
        yield block if n == chunk else block[:n]
        sent += n
        await asyncio.sleep(0)


URL = "/api/v1/nodes/node2/storage/local/upload?content=iso&filename=big.iso"


def test_upload_streams_256_mb_without_holding_it(setup, upstream, audit_dir):
    tc, app, sink = setup
    size = 256 * MB

    async def go():
        async with asgi(app, {"Authorization": tc.headers["Authorization"], **H}) as c:
            tracemalloc.start()
            tracemalloc.reset_peak()
            r = await c.post(URL, content=body(size), headers={"Content-Length": str(size),
                                                                 "Content-Type": "application/octet-stream"})
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            return r, peak
    r, peak = asyncio.run(go())
    assert r.status_code == 202, r.text
    assert r.json() == {"upid": UPID, "node": "node2"}
    print(f"\nupload peak traced memory: {peak / MB:.2f} MB for {size // MB} MB")
    assert peak < 16 * MB, f"peak traced memory {peak / MB:.1f} MB for a {size // MB} MB upload"
    req = sink.requests[0]
    # the multipart body Proxmox got: its Content-Length is exact, the file part is named "filename" as in Proxmox's
    # own upload dialog, the text field comes first, and the token is the ops token
    assert req["url"] == "https://10.20.0.22:8006/api2/json/nodes/node2/storage/local/upload"  # node2's own endpoint
    assert int(req["headers"]["content-length"]) == req["total"] and req["total"] > size
    assert "transfer-encoding" not in req["headers"]
    assert req["headers"]["authorization"] == f"PVEAPIToken={OPS_TOKEN_ID}={OPS_SECRET}"
    boundary = re.search(r"boundary=(\S+)", req["headers"]["content-type"])[1]
    assert req["head"].startswith(f'--{boundary}\r\nContent-Disposition: form-data; name="content"\r\n\r\niso\r\n'.encode())
    assert f'name="filename"; filename="big.iso"'.encode() in req["head"]
    assert req["tail"].endswith(f"\r\n--{boundary}--\r\n".encode())
    lines = [json.loads(x) for p in audit_dir.iterdir() for x in p.read_text().splitlines()]
    assert lines[0]["params"] == {"content": "iso", "filename": "big.iso", "size": size}
    assert lines[1]["result"] == {"status": 202, "upid": UPID}


def test_upload_with_checksum_sends_both_fields(setup, upstream):
    tc, app, sink = setup
    url = URL + "&checksum=" + "AB" * 32 + "&checksum_algorithm=sha256"
    r = tc.post(url, content=b"x" * 1000, headers={**H, "Content-Type": "application/octet-stream"})
    assert r.status_code == 202, r.text
    head = sink.requests[0]["head"]
    assert b'name="checksum-algorithm"\r\n\r\nsha256\r\n' in head and b'name="checksum"\r\n\r\n' + b"ab" * 32 in head
    assert sink.requests[0]["total"] > 1000


@pytest.mark.parametrize("query,status", [
    ("content=import&filename=a.iso", 400),
    ("content=iso&filename=a.exe", 400),
    ("content=iso&filename=../a.iso", 400),
    ("content=iso&filename=a.iso%0A", 400),
    ("content=vztmpl&filename=a.iso", 400),
    ("content=iso&filename=a.iso&checksum=abc&checksum_algorithm=sha256", 400),
    ("content=iso&filename=a.iso&checksum=" + "a" * 64, 400),
    ("content=iso&filename=a.iso&checksum=" + "a" * 64 + "&checksum_algorithm=sha1", 400),
    ("content=iso&filename=ubuntu-26.04-live-server-amd64.iso", 409),  # already there
])
def test_upload_validation(setup, upstream, query, status):
    tc, app, sink = setup
    r = tc.post(f"/api/v1/nodes/node2/storage/local/upload?{query}", content=b"x" * 10, headers=H)
    assert r.status_code == status, r.text
    assert sink.requests == []


def test_upload_storage_checks(setup, upstream):
    tc, app, sink = setup
    for path in ("/api/v1/nodes/node2/storage/san-vm/upload", "/api/v1/nodes/node2/storage/scratch/upload",
                 "/api/v1/nodes/node9/storage/local/upload", "/api/v1/nodes/node2/storage/nope/upload"):
        r = tc.post(path + "?content=iso&filename=a.iso", content=b"x", headers=H)
        assert r.status_code in (400, 404), (path, r.text)
    assert sink.requests == []


def test_upload_size_limits_and_framing(setup, upstream):
    tc, app, sink = setup
    r = tc.post(URL, content=b"", headers=H)
    assert r.status_code == 400
    r = tc.post(URL, headers={**H, "Content-Length": str(16 * 2**30 + 1)}, content=b"")
    assert r.status_code == 413 and r.json()["detail"] == "16 GiB at most"

    async def chunked():
        async with asgi(app, {"Authorization": tc.headers["Authorization"], **H}) as c:
            return await c.post(URL, content=body(10))  # no Content-Length: chunked
    assert asyncio.run(chunked()).status_code == 411
    # any other route keeps the 64 KB limit
    r = tc.post("/api/v1/cluster/ha/arm", content=b"{}" + b" " * 70_000, headers={**H, "Content-Type": "application/json"})
    assert r.status_code == 413
    assert sink.requests == []


def test_upload_refused_for_viewers_and_without_intent_before_reading(make, upstream):
    viewer = make(role="viewer")
    assert viewer.post(URL, content=b"x" * 10, headers=H).status_code == 403
    admin = make(role="admin")
    r = admin.post(URL, content=b"x" * 10, headers={"Origin": H["Origin"]})
    assert (r.status_code, r.json()["error"]) == (403, "csrf")


def test_an_upload_that_ends_early_stores_nothing_and_says_so(setup, upstream, audit_dir):
    tc, app, sink = setup

    async def go():
        async with asgi(app, {"Authorization": tc.headers["Authorization"], **H}) as c:
            return await c.post(URL, content=body(3 * MB), headers={"Content-Length": str(5 * MB)})
    r = asyncio.run(go())
    assert (r.status_code, r.json()["error"]) == (400, "upload_incomplete")
    res = [json.loads(x) for p in audit_dir.iterdir() for x in p.read_text().splitlines()][-1]
    assert res["result"]["status"] == 400 and "upload_incomplete" in res["result"]["error"]


def test_proxmox_refusing_the_upload_is_502_with_its_message(setup, upstream):
    tc, app, sink = setup
    sink.status = 500
    r = tc.post(URL, content=b"x" * 100, headers=H)
    assert r.status_code == 502 and r.json()["detail"] == "storage full"
