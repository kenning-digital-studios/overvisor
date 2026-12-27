# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01 phase 4: what the test_lxc04_*.py files share."""
import time

CTS = "/api/v1/cts"
DEBIAN = "local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f alex@acme.example"


def body(**more) -> dict:
    """The smallest sensible body; None takes a field out."""
    out = {"node": "node2", "hostname": "board1", "ostemplate": DEBIAN, "rootfs": {"storage": "san-vm", "size_gb": 8}, "cores": 2, "memory": 1024,
           "swap": 512, "sshkeys": [KEY], **more}
    return {k: v for k, v in out.items() if v is not None}


def job_of(client, r) -> dict:
    """The job of a 202, when it has ended."""
    assert r.status_code == 202, r.text
    for _ in range(400):
        job = client.get(f"/api/v1/jobs/{r.json()['job']}").json()["data"]
        if job["status"] != "running":
            return job
        time.sleep(0.01)
    raise AssertionError(f"the job did not end: {job}")


def step_states(job: dict) -> dict[str, str]:
    return {s["key"]: s["status"] for s in job["chains"][0]["steps"]}


def writes(upstream) -> list[tuple[str, str, dict]]:
    return [c for c in upstream.ops_calls() if c[0] != "GET"]
