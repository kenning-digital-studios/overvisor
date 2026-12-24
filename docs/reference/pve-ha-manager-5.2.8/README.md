# pve-ha-manager 5.2.8 (excerpt)

Unmodified files from the public Proxmox repository https://git.proxmox.com/git/pve-ha-manager.git at commit
`c86bca477f4e10763c470526ca33f8e2d656593b` ("bump version to 5.2.8", the version in PVE 9.3.1). Copyright Proxmox
Server Solutions GmbH, AGPL-3+ (see COPYRIGHT).

They are the deciding source for the Balance panel: `api/app/balancestate.py` and `api/app/pveha.py`
cite `file:line` in these copies. Only the files those modules rely on are here:

| File | What the product follows |
|---|---|
| `src/PVE/HA/Manager.pm` | `load_balance()` 231-300, its movable set 147-229, the hold counter 76 and 260-267, motion 682-694, `manage()` 1088-1186, `flush_master_status` 308-319 |
| `src/PVE/HA/Rules.pm` | `transform`/`compile` 441-525, disabled rules 569, inter-plugin checks and transform 595-883 |
| `src/PVE/HA/Rules/NodeAffinity.pm` | checks 233-375, negative-rule inversion 390-412, `plugin_compile` 185-215, `get_node_affinity` 435-456 |
| `src/PVE/HA/Rules/ResourceAffinity.pm` | checks 147-290, transforms 306-428, `plugin_compile` 104-131, `get_resource_affinity` 504-543, `apply_negative_resource_affinity` 600-608 |
| `src/PVE/HA/Rules/Helpers.pm` | `find_disjoint_rules_resource_sets` 7-77 |
| `src/PVE/HA/Usage.pm` | `get_used_service_nodes` 106-133 |
| `src/PVE/HA/Config.pm` | auto-rebalance default 1 (121) |
| `src/PVE/HA/NodeStatus.pm` | online nodes 77-88 (maintenance is not online) |
| `src/PVE/HA/CRM.pm` | one round per ≈ 10 s |
| `src/PVE/HA/Tools.pm` | `parse_node_priority` 118-128 |
| `src/PVE/API2/HA/Status.pm` | the master line and its "old timestamp" judgement on the answering node's clock 20-31, 204-240 |
| `src/PVE/API2/HA/Rules.pm` | `disable` kept only when set (276, 328) |

Proxmox's own test data, copied unmodified from `src/test/` of the same commit, used as golden tests for the port:

| Path | Used by |
|---|---|
| `rules_cfgs/*.cfg` and `*.cfg.expect` (15 cases), `test_rules_config.pl` (how the `.expect` files are written: `transform` then `compile` on node1..node3) | `api/tests/test_pveha_golden.py`: the "Drop rule …" log and the compiled node- and resource-affinity tables must equal Proxmox's |
| `sim/test-crs-dynamic-constrained-auto-rebalance{1..4}/` (README, rules, service and manager status, `log.expect`) | `api/tests/test_pveha_candidates.py`: the movable set must contain the move Proxmox issued and leave out what each scenario says cannot move |
