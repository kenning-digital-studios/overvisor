# erp1's configuration and the guest-agent answers for UI-02 (made up)

- `vm210_config.json`: a Windows server in Proxmox's shape: OVMF with an EFI disk and TPM 2.0 on
  `san-vm`, one VirtIO SCSI disk, an empty CD drive, one VirtIO NIC on vmbr0, the guest agent.
- `agent_interfaces.json`: `agent/network-get-interfaces` for every running guest, with container bridges, VPN and
  link-local interfaces, to test which address is shown as the VM's.

Name, node, tags and HA state are those of `../acme-lab/`. Used by the API tests and `e2e/mock-api.mjs`; never bundled
into a build. A guest without a configuration is still tested (e2e/live.spec.js opens VM 236 for that).
