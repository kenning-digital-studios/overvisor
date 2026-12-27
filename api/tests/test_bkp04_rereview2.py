# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent review of BKP-04, fix round 2. A test named test_regression_... failed until its finding was fixed."""
from __future__ import annotations

from tests.test_pbs_token_scripts import world  # noqa: F401  (the fixture: both scripts)


def test_regression_s1_the_advice_after_a_deletion_without_an_answer_works(world):
    """The old token was deleted, and the connection stayed away. The script says: it may be gone, run it again with --rotate. The backup
    server is back and the token is gone: that run stops, "Is it another backup server? Nothing was changed", because the old
    token file is still on the docker host. docs/DEPLOY.md 21.3 says "do what it says and run it again"."""
    world.run()
    ssh = world.tmp / "bin/ssh"
    good, deletes = ssh.read_text(), '    h["tokens"].remove(w[3])\n'
    ssh.write_text(good.replace(deletes, deletes + '    S["cut"] = True; save(); sys.exit("connection lost")\n')
                   .replace('h = S["hosts"]', 'if S.get("cut"): sys.exit("connection refused")\nh = S["hosts"]'))
    out = world.run("--rotate", ok=False)
    assert "it may be gone" in out and "Run it again with --rotate" in out and world.pbs["tokens"] == []
    ssh.write_text(good)   # the connection is back
    if str(world.dir / "token") in out[out.index("it may be gone"):]:   # when the advice names the file, do that too
        (world.dir / "token").unlink()
    world.run("--rotate")
    assert world.pbs["tokens"] == ["console"]
