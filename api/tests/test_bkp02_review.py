# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent review of BKP-02. A test named test_regression_... failed until
its finding was fixed; the others are checks of the reviewer."""
from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

import pytest

from app import backupcopies as bc
from app.config import ConfigError, tls_context
from app.pbs import PbsReader
from tests import pbsmock
from tests.pbsmock import DAY, HOUR, NOW, run, snap, sync
from tests.test_bkp02 import COPY, MAIN, P, copies, state, without_newest, world  # noqa: F401  (world is a fixture)

API = Path(__file__).resolve().parents[1]


# ---- findings ----

@pytest.mark.parametrize("kind", ["prune", "sync"])
def test_regression_m1_a_job_that_ended_with_warnings_is_not_plainly_ok(world, kind):
    """PBS ends a prune that could not delete a backup, and a push that skipped a group, with "WARNINGS: n"
    (src/server/prune_job.rs:85-88, src/server/push.rs:734-749). The contract knows "OK" only; the rest is "unknown"."""
    getattr(world.pbs, kind)[0]["last-run-state"] = "WARNINGS: 3"
    s = world()["servers"][0]
    job = s["syncs"][0] if kind == "sync" else s["datastores"][0]["prune"][0]
    assert job["last"]["state"] != "ok"


def test_regression_m2_a_copy_that_another_clusters_datastore_fills_too_is_named(world):
    """Another cluster's datastore, which no storage of this cluster points at, is synced into the same place. Its guest 205
    has a backup of the same second (two clusters with the same schedule): this cluster's 205 looks synced."""
    without_newest(world)
    world.pbs.sync.append(sync("other-cluster", **{"remote-store": "vault2"}))
    world.pbs.rows("copy-s3").append(snap(205, P))  # made by the other cluster's guest 205
    d = world()
    assert state(d)[0] != "synced" or any("other-cluster" in e["error"] for e in d["errors"]), (state(d), d["errors"])


def test_regression_m3_a_copy_of_a_copy_without_the_newest_backup_is_not_synced(world):
    """vault -> copy-s3 -> third, with a storage on copy-s3 as well. The newest backup is in vault only."""
    world.storages.append({**world.storages[0], "storage": "offsite", "datastore": "copy-s3"})
    world.pbs.sync.append(sync("third", store="third", **{"remote-store": "copy-s3"}))
    without_newest(world)
    world.pbs.snapshots[("third", "")] = [snap(205, P - DAY)]
    d = world()
    assert copies(d)[MAIN]["last"] == P and state(d)[0] == "behind" and copies(d)["pbs-a/third"]["last"] == P - DAY
    assert state(d, where="pbs-a/third")[0] != "synced"


def test_regression_m4_a_pull_from_a_server_that_is_not_recognised_is_named(world):
    """As for a push to an unknown server, which has an error. The second server knows the first by another name than
    `addresses` holds: the copy is nowhere, and nothing says why."""
    b = pbsmock.Pbs()
    b.usage, b.verify, b.prune, b.gc = [{**b.usage[0], "store": "archive"}], [], [], []
    b.snapshots = {("archive", ""): b.snapshots[("copy-s3", "")]}
    b.sync = [sync("pull-a", store="archive", remote="server-a")]
    b.remotes = [{"name": "server-a", "host": "pbs-a.storage.example"}]
    world.pbs.sync = []
    world.add_server(b)
    d = world()
    assert any("pull-a" in e["error"] for e in d["errors"]), ([x["key"] for x in d["locations"]], d["errors"])


def test_regression_l1_a_verified_only_sync_is_no_fault_when_the_verify_job_runs_after_it(world):
    """Backup 19:00, sync 02:30, verify 05:00, every day: the sync could not have taken the newest backup."""
    without_newest(world)
    rows = world.pbs.rows("vault")
    newest = next(r for r in rows if r["backup-id"] == "205" and r["backup-time"] == P and "size" in r)
    ended = world.pbs.sync[0]["last-run-endtime"]
    newest["verification"] = {"state": "ok", "upid": pbsmock.upid(ended + HOUR, "verificationjob")}
    world.pbs.sync[0]["verified-only"] = True
    assert state(world())[0] != "behind"


def test_regression_l2_a_new_job_that_never_ran_and_is_overdue_is_behind(world):
    """Section 6: no run has started since P and next-run is more than 900 s past. PBS cannot mean "state lost" here: it
    then counts the next run from now (src/server/jobstate.rs:373-378)."""
    without_newest(world)
    world.pbs.sync = [sync(**{"last-run-upid": None, "last-run-state": None, "last-run-endtime": None, "next-run": NOW - DAY})]
    assert state(world())[0] == "behind"


def test_regression_l3_two_clusters_do_not_empty_each_others_cache(world):
    """One place is a copy for one cluster and a storage's own place for the other. Both ask; the list is kept 120 s."""
    world()
    reader = PbsReader(world.servers[0], _Counting([snap(205, P)]))
    job = bc.syncs([sync()])[0]
    as_copy = bc.Place(reader, "copy-s3", "", by=[(job, True)])
    as_primary = bc.Place(reader, "copy-s3", "")

    async def both():
        for _ in range(3):
            await bc.read_place(as_copy)
            await bc.read_place(as_primary)
    asyncio.run(both())
    assert reader.client.asked <= 2


class _Counting:
    def __init__(self, data):
        self.data, self.asked = data, 0

    async def get(self, path, ns=""):
        self.asked += 1
        return self.data


def test_regression_l4_a_group_filter_cannot_stop_the_api():
    """The limits on a regex let a chain of .* through; Python's search then takes minutes, in the event loop."""
    code = "from app.backupcopies import included; included(('regex:' + '.*' * 24 + 'x',), 'vm/123456789')"
    try:
        subprocess.run([sys.executable, "-c", code], cwd=API, timeout=5, check=True)
    except subprocess.TimeoutExpired:
        pytest.fail("one filter of 49 characters against one guest took more than 5 s")


def test_regression_l5_a_datastore_that_pbs_leaves_out_of_the_gc_list_is_named(world):
    """/admin/gc has one entry for every datastore the token may see, and silently none when its state cannot be read
    (src/api2/admin/gc.rs:54-58). "No schedule" is then not known, but shown."""
    world.pbs.gc = [g for g in world.pbs.gc if g["store"] != "copy-s3"]
    d = world()
    assert any(e["location"] == COPY for e in d["errors"]), d["servers"][0]["datastores"][1]["gc"]


def test_regression_l6_a_token_that_sees_only_its_own_backups_does_not_look_like_no_backups(world):
    """With DatastoreBackup instead of DatastoreAudit PBS gives the sizes, hides every job and lists the token's own backups:
    none. GET /access/permissions would say what the token may do."""
    world.pbs.sync, world.pbs.verify, world.pbs.prune = [], [], []
    world.pbs.snapshots = {("vault", ""): []}
    world.pbs.rights = {"/datastore": ["Datastore.Backup"]}
    d = world()
    assert d["errors"] or not d["servers"][0]["known"], "known, no error, and no guest has a backup"


# ---- checks that pass ----

@pytest.mark.parametrize("cert", ["", "not a certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"])
def test_a_certificate_file_without_a_certificate_stops_the_start(tmp_path, cert):
    f = tmp_path / "cert.pem"
    f.write_text(cert)
    with pytest.raises(ConfigError, match="cert.pem"):
        tls_context(str(f))


def test_the_unset_mount_stops_the_start_with_the_files_name(world):
    """compose mounts /dev/null at /run/secrets/pbs when the variable is unset: the path below it is no directory."""
    from dataclasses import replace
    world.servers = [replace(world.servers[0], token_file="/dev/null/pbs-a/token")]
    with pytest.raises(ConfigError, match="backup server pbs-a: cannot read the token file /dev/null/pbs-a/token") as e:
        world.get()
    assert pbsmock.SECRET not in str(e.value)


def test_a_redirect_is_not_followed(world):
    import httpx
    world.pbs.broken[""] = httpx.Response(302, headers={"location": "https://10.20.0.99:8007/api2/json/version"})
    d = world()
    assert d["servers"][0]["why"] == "The backup server answered with an error (302)" and len(world.pbs.calls) == 1


@pytest.mark.parametrize("last", [{}, run(NOW - 60), run(P + HOUR, P + 2 * HOUR, "error"), {"last-run-upid": 5}])
@pytest.mark.parametrize("options", [{}, {"encrypted-only": True}, {"verified-only": True}, {"group-filter": ["type:ct"]}, {"group-filter": ["regex:["]},
                                     {"max-depth": 0}, {"next-run": None}, {"next-run": NOW - DAY}])
def test_never_synced_without_the_newest_backup(world, last, options):
    without_newest(world)
    world.pbs.sync = [sync(**{**last, **options})]
    assert state(world())[0] != "synced"


def test_the_certificate_as_pbs_makes_it_today_passes(tmp_path):
    """PBS's own certificate has a subject and an authority key identifier (src/config/mod.rs, update_self_signed_cert), which
    the builder's test certificate has not. Python checks strictly since 3.13. No socket: the handshake is in memory."""
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Proxmox Backup Server"), x509.NameAttribute(NameOID.COMMON_NAME, "pbs-a.acme.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    pub = key.public_key()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pub).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=365000))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.DNSName("pbs-a.acme.example")]), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(pub), False).sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (tmp_path / "cert.pem").write_bytes(pem)
    (tmp_path / "pair.pem").write_bytes(pem + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    there = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    there.load_cert_chain(tmp_path / "pair.pem")

    def handshake(tls_name):
        a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
        ends = [tls_context(str(tmp_path / "cert.pem")).wrap_bio(a, b, server_hostname=tls_name), there.wrap_bio(b, a, server_side=True)]
        for _ in range(6):
            for end in list(ends):
                try:
                    end.do_handshake()
                    ends.remove(end)
                except ssl.SSLWantReadError:
                    pass
        assert not ends
    handshake("pbs-a.acme.example")
    with pytest.raises(ssl.SSLCertVerificationError):
        handshake("pbs-b.acme.example")


def test_a_later_backup_in_the_copy_is_not_the_newest_of_the_source(world):
    """The builder's tests also pass with "the copy's newest is not older than P"; the rule is that P itself is there."""
    without_newest(world)
    world.pbs.rows("copy-s3").append(snap(205, P + 1))
    assert state(world())[0] == "behind"


def test_of_two_jobs_unknown_counts_before_waiting(world):
    without_newest(world)
    before = run(P - HOUR, P - 60)
    world.pbs.sync = [sync("a-waits", **before), sync("b-unclear", **{**before, "group-filter": ["regex:["]})]
    assert state(world())[0] == "unknown"
