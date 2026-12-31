# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-user state and job history on the API's state volume (PROV-01).

- Saved SSH public keys, one file per user (`sshkeys-<person>.json`), for the deploy form's cloud-init section. Public
  keys only: a private key or anything that does not parse as an OpenSSH public key line is refused.
- The deploy jobs (`jobs.json`, the newest 100), so the progress page and the task tray still show a job after a
  restart. A job that was running when the API stopped is shown as "interrupted": the Proxmox task it was waiting on
  goes on in Proxmox, and nothing resumes it.

Files are written atomically (temp file, fsync, rename), mode 0640. The directory is a bind mount on shop1
(`/var/lib/overvisor/state`, owner 10098, 0750; DEPLOY.md §14).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
from pathlib import Path
from typing import Any, Callable

from .inputs import fingerprint, parse_ssh_key, text_problem  # noqa: F401 (prov imports them from here)

log = logging.getLogger("overvisor.pve")

OID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"  # an Entra object id
                    r"|^oidc-[0-9a-f]{64}\Z")  # OIDC-01: the hash of another provider's issuer and `sub` (Identity.stored_as)
KEY_ID_RE = re.compile(r"^[0-9a-f]{12}\Z")
MAX_KEYS_PER_USER = 20
MAX_JOBS = 100
MAX_MOVES = 200
PVE_ACCOUNTS = "pve-accounts.json"


class StateError(Exception):
    """The state volume could not be written."""


class StateStore:
    def __init__(self, directory: str, wall: Callable[[], float], jobs_file: str = "jobs.json"):
        self.dir = Path(directory)
        self.wall = wall
        # CLU-01: each cluster keeps its own jobs file (the default cluster keeps jobs.json); SSH keys are per person.
        self.jobs_file = jobs_file
        self.unread: dict[str, float] = {}  # files that could not be read, and when: what was in them is not known

    # ---- files ----

    def _write(self, name: str, value: Any) -> None:
        path = self.dir / name
        tmp = self.dir / f".{name}.{secrets.token_hex(4)}.tmp"
        data = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, path)
        except OSError as e:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise StateError(f"cannot write the state volume ({type(e).__name__})") from None

    def _read(self, name: str, default: Any) -> Any:
        try:
            return json.loads((self.dir / name).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return default
        except (OSError, ValueError) as e:
            log.warning("state file %s unreadable (%s); starting empty", name, type(e).__name__)
            self.unread[name] = self.wall()
            return default

    # ---- the change of a firewall that is being checked (FW-01 phase 4, app/fwwatch.py) ----

    def firewall_watch(self, cluster: str) -> dict | None:
        got = self._read(f"firewall-watch-{cluster}.json", None)
        return got if isinstance(got, dict) else None

    def save_firewall_watch(self, cluster: str, record: dict) -> None:
        self._write(f"firewall-watch-{cluster}.json", record)

    # ---- the network of a node that was applied and is being watched (NET-01 phase 2, app/netwatch.py) ----

    def net_watch(self, cluster: str) -> dict | None:
        """None: there is no file. One that cannot be read is an error: a node may not answer, and forgetting that would free the other nodes for a change."""
        try:
            got = json.loads((self.dir / f"net-watch-{cluster}.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:
            raise StateError(f"net-watch-{cluster}.json cannot be read ({type(e).__name__})") from None
        if not isinstance(got, dict):
            raise StateError(f"net-watch-{cluster}.json is no record")
        return got

    def save_net_watch(self, cluster: str, record: dict) -> None:
        self._write(f"net-watch-{cluster}.json", record)

    def sdn_lock(self, cluster: str) -> dict | None:
        """Proxmox's lock on SDN that Overvisor holds, or may hold (app/sdnwrite.py): {token: str | null, since}. A file that cannot be read counts as one whose token is lost."""
        try:
            got = json.loads((self.dir / f"sdn-lock-{cluster}.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return {"token": None, "since": 0}
        if got == {}:
            return None
        return got if isinstance(got, dict) and isinstance(got.get("token", 0), (str, type(None))) and isinstance(got.get("since"), (int, float)) else {"token": None, "since": 0}

    def save_sdn_lock(self, cluster: str, record: dict | None) -> None:
        self._write(f"sdn-lock-{cluster}.json", record or {})

    # ---- the originals that moves to another cluster left behind (app/moves.py) ----

    def moves(self, cluster: str) -> list[dict]:
        rows = self._read(f"moves-{cluster}.json", [])
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    def save_moves(self, cluster: str, rows: list[dict]) -> None:
        self._write(f"moves-{cluster}.json", rows[-MAX_MOVES:])

    # ---- whose a Proxmox account is (app/personpve.py): {cluster: {name@realm: [issuer, the person's id]}} ----

    def pve_accounts(self) -> dict[str, dict[str, list[str]]]:
        """No file: nobody has signed in yet. One that cannot be read or understood is an error: it would let somebody else have an account."""
        try:
            got = json.loads((self.dir / PVE_ACCOUNTS).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as e:
            raise StateError(f"{PVE_ACCOUNTS} cannot be read ({type(e).__name__})") from None
        if not isinstance(got, dict) or not all(isinstance(m, dict) and all(isinstance(o, list) and len(o) == 2 and all(isinstance(x, str) for x in o) for o in m.values()) for m in got.values()):
            raise StateError(f"{PVE_ACCOUNTS} is not understood")
        return got

    def save_pve_accounts(self, accounts: dict[str, dict[str, list[str]]]) -> None:
        self._write(PVE_ACCOUNTS, accounts)

    # ---- SSH keys ----

    @staticmethod
    def _keys_file(oid: str) -> str:
        if not OID_RE.fullmatch(oid):
            raise StateError("unexpected user id")
        return f"sshkeys-{oid}.json"

    def keys(self, oid: str) -> list[dict]:
        rows = self._read(self._keys_file(oid), [])
        return [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)] if isinstance(rows, list) else []

    def listed_keys(self, oid: str) -> list[dict]:
        """The person's keys for the form. A key saved before today's rules that fails them now (PROV-01 review M1: a
        comment with NEL, LS or PS) is listed with `problem`, so it can be deleted but not chosen; the deploy checks
        every key it is sent again anyway."""
        out = []
        for r in self.keys(oid):
            row = dict(r)
            try:
                parse_ssh_key(r.get("sshkey"))
                if not isinstance(r.get("label"), str) or text_problem(r["label"]):
                    raise ValueError("the label holds a character that is not allowed")
            except ValueError as e:
                log.warning("saved key %s of %s fails the key rules; listed as unusable", r.get("id"), oid)
                row["problem"] = f"Can't be used: {e}. Delete it and save it again."
            out.append(row)
        return out

    def add_key(self, oid: str, label: str, sshkey: str) -> dict:
        kind, b64, comment = parse_ssh_key(sshkey)
        rows = self.keys(oid)
        fp = fingerprint(b64)
        if any(r.get("sha256") == fp for r in rows):
            raise ValueError("this key is already saved")
        if len(rows) >= MAX_KEYS_PER_USER:
            raise ValueError(f"at most {MAX_KEYS_PER_USER} saved keys; delete one first")
        entry = {"id": secrets.token_hex(6), "label": label, "sshkey": f"{kind} {b64}" + (f" {comment}" if comment else ""),
                 "type": kind, "sha256": fp, "added": int(self.wall())}
        self._write(self._keys_file(oid), rows + [entry])
        return entry

    def delete_key(self, oid: str, key_id: str) -> bool:
        rows = self.keys(oid)
        keep = [r for r in rows if r.get("id") != key_id]
        if len(keep) == len(rows):
            return False
        self._write(self._keys_file(oid), keep)
        return True

    # ---- jobs ----

    def load_jobs(self) -> list[dict]:
        """The entries that have the form of a job. Anything else in the file is noted in `unread`."""
        rows = self._read(self.jobs_file, [])
        good = [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)] if isinstance(rows, list) else []
        if not isinstance(rows, list) or len(good) < len(rows):
            self.not_understood(self.jobs_file)
        return good

    def not_understood(self, name: str) -> None:
        log.warning("state file %s: it, or an entry in it, is not understood and left out", name)
        self.unread[name] = self.wall()

    def save_jobs(self, jobs: list[dict]) -> None:
        self._write(self.jobs_file, jobs[-MAX_JOBS:])


# ---- CLU-01 verification V1: each registry entry's last-read Proxmox cluster-id ----

CLUSTER_IDS_FILE = "cluster-ids.json"
PVE_CLUSTER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}\Z")
_ids_log = logging.getLogger("overvisor.clusters")


FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}\Z")


def entry_fingerprint(endpoints, ca_path: str) -> str:
    """Verification W2: what a persisted cluster-id was read through: the entry's endpoints (sorted) and the SHA-256 of
    its CA file's bytes (or the path, when the file cannot be read). An entry edited since (other nodes, another CA)
    gets another fingerprint, and its persisted id is then ignored."""
    try:
        ca = hashlib.sha256(Path(ca_path).read_bytes()).hexdigest()
    except OSError:
        ca = "unreadable:" + str(ca_path)
    data = json.dumps({"endpoints": sorted(str(e) for e in endpoints), "ca": ca}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def read_cluster_ids(directory: str, fingerprints: dict[str, str]) -> dict[str, str]:
    """`{registry id: cluster-id}` from `<state dir>/cluster-ids.json` (`{id: {"id": cluster-id, "entry": fingerprint}}`).
    Kept only for a registry id whose current entry has the stored fingerprint (verification W2); entries for ids not
    in the registry, values that do not look like a cluster-id, entries without a fingerprint (the V1 format) and
    entries whose configuration changed since are ignored, with a log line naming the registry id only. A missing file
    is empty."""
    path = Path(directory) / CLUSTER_IDS_FILE
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        _ids_log.warning("%s unreadable (%s); no persisted cluster-ids", path, type(e).__name__)
        return {}
    if not isinstance(raw, dict):
        _ids_log.warning("%s is not an object; no persisted cluster-ids", path)
        return {}
    out = {}
    for k, v in raw.items():
        val = v.get("id") if isinstance(v, dict) else None
        fp = v.get("entry") if isinstance(v, dict) else None
        if k in fingerprints and isinstance(v, str):
            _ids_log.warning("%s: %s ignored: no fingerprint of its entry (written before W2)", path, k)
        elif k not in fingerprints or not isinstance(val, str) or not PVE_CLUSTER_ID_RE.fullmatch(val):
            _ids_log.warning("%s: entry %r ignored (not in the registry, or not a cluster-id)", path, str(k)[:40])
        elif not isinstance(fp, str) or not FINGERPRINT_RE.fullmatch(fp):
            _ids_log.warning("%s: %s ignored: no fingerprint of its entry (written before W2)", path, k)
        elif fp != fingerprints[k]:
            _ids_log.warning("%s: %s ignored: its endpoints or CA changed since that cluster-id was read", path, k)
        else:
            out[k] = val
    return out


def write_cluster_ids(directory: str, ids: dict[str, str], fingerprints: dict[str, str]) -> bool:
    """`ids` with each entry's fingerprint (W2), atomically (temp file, fsync, rename), 0640. False (with a warning)
    when the state dir cannot be written: the check then only has what it reads in this run."""
    d = Path(directory)
    tmp = d / f".{CLUSTER_IDS_FILE}.{secrets.token_hex(4)}.tmp"
    data = json.dumps({k: {"id": v, "entry": fingerprints[k]} for k, v in ids.items()},
                      separators=(",", ":"), sort_keys=True).encode()
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, d / CLUSTER_IDS_FILE)
        return True
    except OSError as e:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        _ids_log.warning("%s cannot be written (%s); cluster-ids are not kept across restarts",
                         d / CLUSTER_IDS_FILE, type(e).__name__)
        return False
