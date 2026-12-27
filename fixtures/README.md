# Test data

Everything here is made up. No file was recorded from a real cluster.

| Directory | What | Written by |
|---|---|---|
| `acme-lab/` | the five-node example cluster `acme-lab` as Proxmox VE 9.3.1 answers it: resources, cluster and HA status, HA rules, storage, networks, three VM configurations, five containers (`vm311_*.json` to `vm315_*.json`; `vm312_pending.json` holds the changes that wait, as `{set, delete}`, and the mocks make the answers of it), one hour of metrics, the container templates that Proxmox offers for download (`appliances.json`), and the backups, backup jobs and last night's backup tasks (`backup_*.json`; `log` in `backup_tasks.json` is what the task log answers) | `python3 scripts/fixtures/generate.py`; `--check` compares, and api/tests/test_fixtures_acme.py runs it |
| `clu-01-synthetic/` | what overvisor-api answers for the cluster pages on `acme-lab` and a second cluster, `lab2` | `PM_WRITE_FIXTURES=1 pytest tests/test_clu01_fixtures.py` in `api/` |
| `lxc-01-synthetic/` | what overvisor-api answers for the page, the pending changes and the addresses of the five containers of `acme-lab` | `PM_WRITE_FIXTURES=1 pytest tests/test_lxc01_fixtures.py` in `api/` |
| `ui05-apt-golden.json` | inputs and answers of the APT repository reader | `api/.venv/bin/python api/tests/ui05_golden.py` |
| `ops01-synthetic/`, `synthetic/`, `ui-02-synthetic/`, `vm-01-synthetic/` | storage content, disks, tasks, alerts, template configurations, guest-agent answers and hardware choices | by hand, in the shapes of `docs/reference/` |

The tests call the two moments of `acme-lab` "the 08:00 example data" and "the 10:00 example data". That is only their name.
The prototype build (`npm run build` without `VITE_ADAPTER=pve`) shows this data; a real build contains none of it
(`scripts/check-bundle.mjs`).
