# Template configurations (made up)

`acme-lab` has two templates, 901 (Debian, cloud-init) and 902 (Windows). Both are entirely on `san-vm` (LVM
thick, shared), so only full clones work, to any node.

- `vm901_config.json`, `vm902_config.json`: their configurations. 901 has a cloud-init drive (`ide2`), user
  `deploy`, no password and no SSH keys; 902 has OVMF, `virtio0` and `efidisk0`, no TPM.
- `vm903_config.json` (PROV-02): a template as "New template" makes it on LVM with `snapshot-as-volume-chain`: the disks
  stay `vm-903-disk-0/1/2.qcow2`, because LVM has no base images. The variants on lvmthin, zfspool and dir (where the
  disks become `base-903-disk-N`) are built from it in `api/tests/test_prov02.py`.
- `pools.json`: empty. Tests that need a pool make one up.
- ISOs: `../vm-01-synthetic/choices.json`, `isos`.

Used by `api/tests/pvemock.py` and `e2e/mock-api.mjs` only; never bundled into a build.
