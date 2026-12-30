# Test data

Everything here is made up. No file was recorded from a real cluster.

| Directory | What | Written by |
|---|---|---|
| `acme-lab/` | the five-node example cluster `acme-lab` as Proxmox VE 9.3.1 answers it: resources, cluster and HA status, HA rules, storage, networks, three VM configurations, five containers (`vm311_*.json` to `vm315_*.json`; `vm312_pending.json` holds the changes that wait, as `{set, delete}`, and the mocks make the answers of it), one hour of metrics, the container templates that Proxmox offers for download (`appliances.json`), and the backups, backup jobs and last night's backup tasks (`backup_*.json`; `log` in `backup_tasks.json` is what the task log answers) | `python3 scripts/fixtures/generate.py`; `--check` compares, and api/tests/test_fixtures_acme.py runs it |
| `clu-01-synthetic/` | what overvisor-api answers for the cluster pages on `acme-lab` and a second cluster, `lab2` (but for the firewall and network files) | `PM_WRITE_FIXTURES=1 pytest tests/test_clu01_fixtures.py` in `api/` |
| `clu-01-synthetic/firewall-acme-lab.json`, `firewall-lab2.json`, `firewall-shared.json` | what overvisor-api answers on its firewall routes for the same two clusters, and for `acme-lab` with groups, aliases and IP sets that can be changed (`shared`; only the browser tests read it) | `python3 scripts/fixtures/firewall.py acme-lab`, `lab2` and `shared`, each printed into its file; src/lib/firewall.test.js and api/tests/test_fw03_fixtures.py compare |
| `clu-01-synthetic/network-acme-lab.json`, `network-lab2.json` | what overvisor-api answers for the node networks of the same two clusters | `python3 scripts/fixtures/network.py acme-lab` and `lab2`, each printed into its file; api/tests/test_net01_fixtures.py compares |
| `clu-01-synthetic/network-cases.json` | the same route for `lab2` in 39 other cases: reads that fail, staged changes, SDN, storages | `PM_WRITE_FIXTURES=1 pytest tests/test_net01_ui_cases.py` in `api/` |
| `clu-01-synthetic/sdn-acme-lab.json`, `sdn-lab2.json` | what overvisor-api answers for the SDN of the same two clusters, and for the dry run on each node | `python3 scripts/fixtures/sdn.py acme-lab` and `lab2`, each printed into its file; api/tests/test_sdn01_ui_cases.py compares |
| `clu-01-synthetic/sdn-cases.json` | the same two routes for `lab2` in 26 other cases | `PM_WRITE_FIXTURES=1 pytest tests/test_sdn01_ui_cases.py` in `api/` |
| `clu-01-synthetic/updates-acme-lab.json` | what overvisor-api answers for the node updates of `acme-lab`; `node5` is offline there | `PM_WRITE_FIXTURES=1 pytest tests/test_updates.py` in `api/` |
| `lxc-01-synthetic/` | what overvisor-api answers for the page, the pending changes and the addresses of the five containers of `acme-lab` | `PM_WRITE_FIXTURES=1 pytest tests/test_lxc01_fixtures.py` in `api/` |
| `ui05-apt-golden.json` | inputs and answers of the APT repository reader | `api/.venv/bin/python api/tests/ui05_golden.py` |
| `ops01-synthetic/`, `synthetic/`, `ui-02-synthetic/`, `vm-01-synthetic/` | storage content, disks, tasks, alerts, template configurations, guest-agent answers and hardware choices | by hand, in the shapes of `docs/reference/` |

The tests call the two moments of `acme-lab` "the 08:00 example data" and "the 10:00 example data". That is only their name.
The prototype build (`npm run build` without `VITE_ADAPTER=pve`) shows this data; a real build contains none of it
(`scripts/check-bundle.mjs`).
