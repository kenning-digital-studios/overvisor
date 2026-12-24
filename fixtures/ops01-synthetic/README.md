# OPS-01 test data (made up)

`mock.json`: storage content, disks, APT updates, task history, the HA manager's status and Alertmanager alerts for
`acme-lab`. The shapes follow the Proxmox VE 9.3.1 apidoc (`docs/reference/`) and Alertmanager's `/api/v2/alerts`.

`alerts_alertmanager` has 40 alerts: 38 vulnerability alerts (`VulnInternetFacingNoFix`, `VulnFixAvailable`; alertgroup
`vulns`, severity `info`, digest `vuln`, unit `image <ref>`, some with `fix_version` and `tier`), `Watchdog`, and one
`ClusterNPlusOneNotMet` with the per-guest labels Overvisor reads (`failed_node`, `guest`, `vmid`, `tier`, `reason`).

Guest names, VM IDs and nodes match `../acme-lab/`, so the pages line up. Used by `api/tests/pvemock.py` and
`e2e/mock-api.mjs`, and by nothing in a build.
