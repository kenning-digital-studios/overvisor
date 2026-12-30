# SPDX-License-Identifier: AGPL-3.0-or-later
"""The API stops while a job runs, or a job waits for hours."""
import asyncio

import pytest

from app.jobs import Chain, JobRunner, Step, StepFailed
from app.state import StateStore


def runner(tmp_path, read=None, sleep=asyncio.sleep, timeout=10.0):
    return JobRunner(StateStore(str(tmp_path), wall=lambda: 1000.0), lambda: 1000.0, poll_seconds=1.0, task_timeout=timeout, read_status=read, sleep=sleep)


def new(r, **source):
    return r.new(kind="x", title="x", user="u", oid="o", chains=[Chain(vmid=200, name="web1", node="node1", steps=[Step("a", "A", status="running"), Step("b", "B")], status="running")], source=source)


@pytest.mark.parametrize("source,word", [({}, "The API restarted"), ({"interrupted": "Look at lab-a"}, "Look at lab-a")])
def test_a_job_that_the_stop_of_the_api_ends_is_interrupted_not_ok(tmp_path, source, word):
    async def go():
        r = runner(tmp_path)
        job = new(r, **source)

        async def work(_):
            await asyncio.sleep(60)
        r.start(job, work)
        await asyncio.sleep(0)
        # as asyncio.run does with every task that is left when the server has stopped
        for t in list(r._running):
            t.cancel()
        await asyncio.gather(*r._running, return_exceptions=True)
    asyncio.run(go())
    job, = runner(tmp_path).jobs.values()
    assert job.status == "interrupted" and {s.status for s in job.chains[0].steps} == {"interrupted"}
    assert all(word in s.detail for s in job.chains[0].steps)


@pytest.mark.parametrize("states, source, status", [
    (("ok", "skipped"), {"stopped_by": "ann"}, "stopped"), (("warnings", "skipped"), {"stopped_by": "ann"}, "stopped"), (("skipped", "skipped"), {"stopped_by": "ann"}, "stopped"),
    (("failed", "skipped"), {"stopped_by": "ann"}, "failed"), (("interrupted", "skipped"), {"stopped_by": "ann"}, "failed"), (("ok", "skipped"), {}, "failed"), (("ok", "ok"), {}, "ok")])
def test_how_a_job_ends_and_is_read_again(tmp_path, states, source, status):
    r = runner(tmp_path)
    job = r.new(kind="x", title="x", user="u", oid="o", chains=[Chain(vmid=200 + i, name=f"web{i}", node="node1", steps=[], status=s) for i, s in enumerate(states)], source=source)
    r.finish(job)
    assert job.status == status and runner(tmp_path).get(job.id) == job


def test_a_patient_wait_has_no_limit_while_the_task_answers(tmp_path):
    answers = [{"status": "running"}] * 100 + [{"status": "stopped", "exitstatus": "OK"}]

    async def read(node, upid):
        return answers.pop(0)

    async def sleep(_):
        pass
    r = runner(tmp_path, read, sleep)
    assert asyncio.run(r.wait("node1", "x", patient=True)) == "OK"
    answers[:] = [{"status": "running"}] * 100
    with pytest.raises(StepFailed, match="Still running"):
        asyncio.run(r.wait("node1", "x"))

    async def silent(node, upid):
        raise OSError
    r.read_status = silent
    with pytest.raises(StepFailed, match="it may still run"):
        asyncio.run(r.wait("node1", "x", patient=True))
