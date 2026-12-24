# VM-01 test data (made up)

`choices.json`: the lists the hardware forms choose from, in the shapes `docs/reference/pve-9.3.1-apidoc.js.gz` gives:
`nodes/{node}/capabilities/qemu/cpu`, `…/cpu-flags`, `…/machines`, `cluster/mapping/pci`, `cluster/mapping/usb` and
`nodes/{node}/storage/local/content?content=iso`. The CPU models are qemu-server's documented list and the CPU flag
descriptions are its own text (Proxmox Server Solutions GmbH, AGPL-3.0-or-later); the mappings and ISOs are invented.

Used by `api/tests/pvemock.py` and `e2e/mock-api.mjs` only; never bundled into a build.
