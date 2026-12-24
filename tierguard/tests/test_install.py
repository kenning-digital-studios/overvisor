# SPDX-License-Identifier: AGPL-3.0-or-later
"""TIER-01: tierguard/install.sh in a fake root (TIERGUARD_ROOT) with fake systemctl, pvesh, ha-manager, journalctl
on PATH. Nothing here touches the real system.

    python3 -m unittest discover -s tierguard/tests -v
"""
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
INSTALL = HERE.parent / "install.sh"

FAKE = {
    "systemctl": """#!/bin/bash
echo "systemctl $*" >> "$TIERGUARD_ROOT/calls"
case "$1" in
  is-enabled) [ -f "$TIERGUARD_ROOT/enabled" ] ;;
  is-active) [ -f "$TIERGUARD_ROOT/enabled" ] ;;
  enable) touch "$TIERGUARD_ROOT/enabled" ;;
  disable) rm -f "$TIERGUARD_ROOT/enabled" ;;
  *) exit 0 ;;
esac
""",
    "pvesh": "#!/bin/bash\nexit 0\n",
    "ha-manager": "#!/bin/bash\nexit 0\n",
    "journalctl": "#!/bin/bash\necho 'tierguard 1.0.0 on node1 (dry run)'\n",
    "pgrep": "#!/bin/bash\nexit 1\n",
}


class InstallScript(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        self.bin = Path(self.tmp.name) / "bin"
        self.bin.mkdir()
        for name, body in FAKE.items():
            p = self.bin / name
            p.write_text(body)
            p.chmod(0o755)
        (self.root / "etc/pve/ha").mkdir(parents=True)
        (self.root / "etc/pve/ha/manager_status").write_text("{}")
        (self.root / "var/lib/prometheus/node-exporter").mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def run_sh(self, *args):
        env = {**os.environ, "TIERGUARD_ROOT": str(self.root), "PATH": f"{self.bin}:{os.environ['PATH']}"}
        return subprocess.run(["bash", str(INSTALL), *args], capture_output=True, text=True, env=env, timeout=60)

    def metrics(self, age=0):
        p = self.root / "var/lib/prometheus/node-exporter/tierguard.prom"
        p.write_text(f"tierguard_last_poll_timestamp_seconds {time.time() - age:.3f}\ntierguard_is_master 0\n")

    def test_check_before_install_fails(self):
        r = self.run_sh("--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FAIL  not installed", r.stdout)

    def test_dry_run_install_then_check_then_enforce_then_uninstall(self):
        r = self.run_sh("--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.root / "usr/local/lib/tierguard/tierguard.py").read_bytes(),
                         (HERE.parent / "tierguard.py").read_bytes())
        d = (self.root / "etc/default/tierguard").read_text()
        self.assertIn('TIERGUARD_ARGS="--dry-run --metrics-file', d)
        self.assertIn("var/lib/prometheus/node-exporter/tierguard.prom", d)
        self.metrics()
        r = self.run_sh("--check", "--expect", "dry-run")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("PASS  mode: dry-run", r.stdout)
        self.assertIn("PASS  polling", r.stdout)
        r = self.run_sh("--check", "--expect", "enforce")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FAIL  mode: dry-run, expected enforce", r.stdout)
        self.assertEqual(self.run_sh("--enforce").returncode, 0)
        self.assertNotIn("--dry-run", (self.root / "etc/default/tierguard").read_text())
        self.assertIn('TIERGUARD_ARGS="--enforce --metrics-file', (self.root / "etc/default/tierguard").read_text())
        self.assertEqual(self.run_sh("--check", "--expect", "enforce").returncode, 0)
        self.metrics(age=120)
        r = self.run_sh("--check")
        self.assertIn("FAIL  metrics stale", r.stdout)
        (self.root / "var/lib/tierguard").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/tierguard/held.json").write_text('{"held": {"vm:528": {"name": "app1", "prev_comment": "x"}}}')
        # review F5: refused while a guest is held, with the commands; --force removes it and keeps held.json
        r = self.run_sh("--uninstall")
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("ha-manager set vm:528 --state started", r.stdout)
        self.assertIn("ha-manager set vm:528 --comment x", r.stdout)
        self.assertTrue((self.root / "usr/local/lib/tierguard").exists())
        r = self.run_sh("--uninstall", "--force")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ha-manager set vm:528 --comment x", r.stdout)
        self.assertFalse((self.root / "usr/local/lib/tierguard").exists())
        self.assertTrue((self.root / "var/lib/tierguard/held.json").exists())

    def test_install_writes_the_textfile_drop_in_and_uninstall_removes_it(self):
        """review F8: ProtectSystem=strict; the per-node textfile dir is made writable by a drop-in."""
        self.assertEqual(self.run_sh("--dry-run").returncode, 0)
        conf = (self.root / "etc/systemd/system/tierguard.service.d/textfile.conf").read_text()
        self.assertIn("[Service]\nReadWritePaths=-/var/lib/prometheus/node-exporter\n", conf)
        self.assertNotIn(str(self.root), conf)
        self.metrics()
        self.assertIn("PASS  drop-in", self.run_sh("--check").stdout)
        self.assertEqual(self.run_sh("--uninstall").returncode, 0)  # nothing held: no --force needed
        self.assertFalse((self.root / "etc/systemd/system/tierguard.service.d").exists())

    def test_uninstall_prints_delete_comment_when_there_was_none_and_quotes(self):
        self.assertEqual(self.run_sh("--dry-run").returncode, 0)
        (self.root / "var/lib/tierguard").mkdir(parents=True, exist_ok=True)
        (self.root / "var/lib/tierguard/held.json").write_text(json.dumps({"held": {
            "vm:524": {"name": "dev1", "prev_comment": None, "comment": "tierguard: held"},
            "vm:503": {"name": "Demo-App", "prev_comment": "it's a demo; keep", "comment": "tierguard: held"}}}))
        r = self.run_sh("--uninstall")
        self.assertEqual(r.returncode, 3)
        self.assertIn("ha-manager set vm:524 --delete comment", r.stdout)
        self.assertIn("ha-manager set vm:503 --comment 'it'\"'\"'s a demo; keep'", r.stdout)
        self.assertIn("refusing to uninstall", r.stderr)

    def test_check_reports_the_mode_from_the_defaults_file(self):
        """review F9: no flag means dry run (tierguard's default), not enforce."""
        self.assertEqual(self.run_sh("--dry-run").returncode, 0)
        self.metrics()
        d = self.root / "etc/default/tierguard"
        d.write_text('TIERGUARD_ARGS="--metrics-file /x.prom"\n')
        self.assertIn("INFO  mode: dry-run", self.run_sh("--check").stdout)
        d.write_text('TIERGUARD_ARGS="--enforce --dry-run"\n')
        self.assertIn("FAIL  mode: invalid, expected enforce", self.run_sh("--check", "--expect", "enforce").stdout)

    def test_check_detects_a_stale_install(self):
        self.assertEqual(self.run_sh("--dry-run").returncode, 0)
        (self.root / "usr/local/lib/tierguard/tierguard.py").write_text("# old\n")
        self.metrics()
        r = self.run_sh("--check")
        self.assertIn("FAIL  differs from", r.stdout)

    def test_refuses_off_pve(self):
        (self.bin / "pvesh").unlink()
        r = self.run_sh("--dry-run")
        self.assertEqual(r.returncode, 2)
        self.assertIn("not a Proxmox VE node", r.stderr)


if __name__ == "__main__":
    unittest.main()
