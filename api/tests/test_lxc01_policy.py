# SPDX-License-Identifier: AGPL-3.0-or-later
"""LXC-01: the policy (app/lxcpolicy.py) and the `ct` block (app/lxcview.py) on synthetic configs."""
import re

import pytest

from app import lxcpolicy, lxcview
from tests import apidoc

GOOD = {"arch": "amd64", "cores": 2, "hostname": "ct1.acme.example", "memory": 512, "ostype": "debian", "swap": 512, "unprivileged": 1,
        "features": "nesting=1", "rootfs": "san-vm:vm-300-disk-0,size=8G", "mp0": "san-vm:vm-300-disk-1,mp=/srv/data,backup=1,size=32G",
        "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:03:00,ip=dhcp,type=veth"}


CANARY = "c4nary-5d1e-value"


def reasons(config, pending=None):
    return [(b["code"], b["key"], b["pending"]) for b in lxcpolicy.blocks(config, pending)]


def without(*keys):
    return {k: v for k, v in GOOD.items() if k not in keys}


# one per code, then the values that decide it
BAD = [
    ({**GOOD, "unprivileged": 0}, ("privileged", "unprivileged"), "restore of its backup"),
    (without("unprivileged"), ("privileged", "unprivileged"), "is privileged"),
    ({**GOOD, "unprivileged": "maybe"}, ("privileged", "unprivileged"), "is privileged"),
    ({**GOOD, "features": "keyctl=1,nesting=1"}, ("feature", "features"), "The feature keyctl is on"),
    ({**GOOD, "features": "fuse=1"}, ("feature", "features"), "fuse"),
    ({**GOOD, "features": "mknod=on"}, ("feature", "features"), "mknod"),
    ({**GOOD, "features": "force_rw_sys=1"}, ("feature", "features"), "force_rw_sys"),
    ({**GOOD, "features": "mount=nfs;cifs"}, ("feature", "features"), "mount"),
    ({**GOOD, "features": "newthing=1"}, ("feature", "features"), "newthing"),
    ({**GOOD, "features": "nesting=1,garbage"}, ("feature", "features"), "cannot be read"),
    ({**GOOD, "features": "keyctl=0,keyctl=1"}, ("feature", "features"), "keyctl"),
    ({**GOOD, "hookscript": "local:snippets/hook.pl"}, ("hookscript", "hookscript"), "local:snippets/hook.pl"),
    ({**GOOD, "dev0": "/dev/ttyUSB0,uid=1000"}, ("device", "dev0"), "/dev/ttyUSB0"),
    ({**GOOD, "dev12": "path=/dev/kvm"}, ("device", "dev12"), "/dev/kvm"),
    ({**GOOD, "lxc": [["lxc.cap.drop", ""]]}, ("raw_lxc", "lxc.cap.drop"), "lxc.cap.drop"),
    ({**GOOD, "lxc": [["not a key", "x"]]}, ("raw_lxc", "lxc"), "lxc"),
    ({**GOOD, "lxc": "unexpected"}, ("raw_lxc", "lxc"), "lxc"),
    ({**GOOD, "lxc.cap.drop": "x"}, ("raw_lxc", "lxc.cap.drop"), "lxc.cap.drop"),
    ({**GOOD, "mp1": "/srv/media,mp=/media"}, ("bind_mount", "mp1"), "/srv/media"),
    ({**GOOD, "mp1": "mp=/media,volume=/srv/a=b"}, ("bind_mount", "mp1"), "/srv/a=b"),
    ({**GOOD, "mp1": "/devices,mp=/media"}, ("bind_mount", "mp1"), "/devices"),
    ({**GOOD, "rootfs": "/srv/root"}, ("bind_mount", "rootfs"), "/srv/root"),
    ({**GOOD, "mp1": "none,mp=/media"}, ("bind_mount", "mp1"), "not a volume on a storage"),
    ({**GOOD, "mp1": "san-vm:vm-300-disk-2,volume=/srv,mp=/media"}, ("bind_mount", "mp1"), "not a volume on a storage"),
    ({**GOOD, "mp1": "mp=/media"}, ("bind_mount", "mp1"), "not a volume on a storage"),
    ({**GOOD, "mp200": "/dev/sdb1,mp=/disk"}, ("device_mount", "mp200"), "/dev/sdb1"),
    # fail closed (review, finding 1): the root disk is always checked
    (without("rootfs"), ("bind_mount", "rootfs"), "has no rootfs"),
    ({**GOOD, "rootfs": None}, ("bind_mount", "rootfs"), "not a volume on a storage"),
    # a feature is off with the plain value 0 only (rule 2, decided 17:40), and mount never is; nesting must be a plain boolean
    ({**GOOD, "features": "nesting=1,keyctl=off"}, ("feature", "features"), "The feature keyctl is not set to a plain 0"),
    ({**GOOD, "features": "fuse=no"}, ("feature", "features"), "The feature fuse is not set to a plain 0"),
    ({**GOOD, "features": "mknod=00"}, ("feature", "features"), "The feature mknod is on"),
    ({**GOOD, "features": "force_rw_sys= 0"}, ("feature", "features"), "The feature force_rw_sys is on"),
    ({**GOOD, "features": "keyctl="}, ("feature", "features"), "The feature keyctl is on"),
    ({**GOOD, "features": "keyctl=0,keyctl=0"}, ("feature", "features"), "The feature keyctl is on"),
    ({**GOOD, "features": "mount=0"}, ("feature", "features"), "The feature mount is on"),
    ({**GOOD, "features": "newthing=0"}, ("feature", "features"), "does not know the feature newthing"),
    ({**GOOD, "features": "0"}, ("feature", "features"), "cannot be read"),
    ({**GOOD, "features": "mount=no"}, ("feature", "features"), "The feature mount is on"),
    ({**GOOD, "features": "Nesting=1"}, ("feature", "features"), "The feature Nesting is on"),
    ({**GOOD, "features": "nesting"}, ("feature", "features"), "cannot be read"),
    ({**GOOD, "features": "nesting="}, ("feature", "features"), "neither on nor off"),
    ({**GOOD, "features": "nesting= 1"}, ("feature", "features"), "neither on nor off"),
    ({**GOOD, "features": "nesting=1;fuse=1"}, ("feature", "features"), "neither on nor off"),
    ({**GOOD, "features": "nesting=1,nesting=1"}, ("feature", "features"), "neither on nor off"),
    ({**GOOD, "features": None}, ("feature", "features"), "cannot be read"),
    ({**GOOD, "features": ["nesting=1"]}, ("feature", "features"), "cannot be read"),
    # given twice, or not known: root disk and mount points
    ({**GOOD, "unprivileged": "1,1"}, ("privileged", "unprivileged"), "is privileged"),
    ({**GOOD, "mp1": "san-vm:vm-300-disk-2,mp=/a,mp=/b"}, ("bind_mount", "mp1"), "a property twice"),
    ({**GOOD, "rootfs": "san-vm:vm-300-disk-0,size=8G,size=9G"}, ("bind_mount", "rootfs"), "a property twice"),
    ({**GOOD, "mp1": "san-vm:vm-300-disk-2,mp=/a,Volume=/etc"}, ("bind_mount", "mp1"), "the property Volume"),
    ({**GOOD, "mp1": "san-vm:vm-300-disk-2,mp=/a,source=/etc"}, ("bind_mount", "mp1"), "the property source"),
    ({**GOOD, "mp1": "san-vm:vm-300-disk-2,mp=/a,mountoptions=bind"}, ("bind_mount", "mp1"), "a mount option"),
    ({**GOOD, "mp1": "san-vm:vm-300-disk-2,mp=/a,mountoptions=noatime;dev"}, ("bind_mount", "mp1"), "a mount option"),
    ({**GOOD, "rootfs": "san-vm:vm-300-disk-0,mountoptions="}, ("bind_mount", "rootfs"), "a mount option"),
    # networks and unused volumes are read too (second review, finding 5)
    ({**GOOD, "net0": "name=eth0,type=phys,link=eno1"}, ("raw_lxc", "net0"), "the property link"),
    ({**GOOD, "net0": "name=eth0,type=phys"}, ("raw_lxc", "net0"), "not of the type veth"),
    ({**GOOD, "net0": "name=eth0,type=VETH"}, ("raw_lxc", "net0"), "not of the type veth"),
    ({**GOOD, "net1": "name=eth0,bridge=vmbr0,name=eth1"}, ("raw_lxc", "net1"), "a property twice"),
    ({**GOOD, "net0": None}, ("raw_lxc", "net0"), "cannot be read"),
    ({**GOOD, "net0": ""}, ("raw_lxc", "net0"), "cannot be read"),
    ({**GOOD, "net0": "name=eth0,garbage"}, ("raw_lxc", "net0"), "cannot be read"),
    ({**GOOD, "net0": "eth0,bridge=vmbr0"}, ("raw_lxc", "net0"), "cannot be read"),
    ({**GOOD, "unused0": "/dev/sda"}, ("device_mount", "unused0"), "not a volume on a storage"),
    ({**GOOD, "unused0": "/srv"}, ("bind_mount", "unused0"), "not a volume on a storage"),
    ({**GOOD, "unused0": None}, ("bind_mount", "unused0"), "not a volume on a storage"),
    ({**GOOD, "unused0": "san-vm:vm-300-disk-9,mp=/x"}, ("bind_mount", "unused0"), "not a volume on a storage"),
    ({**GOOD, "lxc": None}, ("raw_lxc", "lxc"), "lxc"),
    ({**GOOD, "lxc": {}}, ("raw_lxc", "lxc"), "lxc"),
    # by presence
    ({**GOOD, "hookscript": 0}, ("hookscript", "hookscript"), "cannot be read"),
    ({**GOOD, "hookscript": False}, ("hookscript", "hookscript"), "cannot be read"),
    ({**GOOD, "dev0": ""}, ("device", "dev0"), "dev0"),
    ({**GOOD, "dev0": None}, ("device", "dev0"), "dev0"),
    ({**GOOD, "dev": "x"}, ("device", "dev"), "dev"),
    # a known option in other letters has that option's code
    ({**GOOD, "Unprivileged": 0}, ("privileged", "Unprivileged"), "the option unprivileged"),
    ({**GOOD, "FEATURES": "fuse=1"}, ("feature", "FEATURES"), "the option features"),
    ({**GOOD, "HookScript": "local:snippets/h.pl"}, ("hookscript", "HookScript"), "the option hookscript"),
    ({**GOOD, "Dev3": "/dev/kvm"}, ("device", "Dev3"), "the option dev3"),
    ({**GOOD, "RootFS": "/etc"}, ("bind_mount", "RootFS"), "the option rootfs"),
    ({**GOOD, "Mp1": "/etc,mp=/x"}, ("bind_mount", "Mp1"), "the option mp1"),
    ({**GOOD, "Memory": 512}, ("raw_lxc", "Memory"), "the option memory"),
    ({**GOOD, "NET1": "name=eth1"}, ("raw_lxc", "NET1"), "the option net1"),
    ({**GOOD, "ENV": "A=1"}, ("raw_lxc", "ENV"), "the option env"),
    ({**GOOD, "LXC": [["LXC.Cap.Drop", "x"]]}, ("raw_lxc", "lxc"), "lxc"),
    ({**GOOD, "lxc": [["LXC.Cap.Drop", "x"]]}, ("raw_lxc", "LXC.Cap.Drop"), "LXC.Cap.Drop"),
    # an option nobody told the policy about could be a new way to do what is forbidden
    ({**GOOD, "passthrough0": "/dev/kvm"}, ("raw_lxc", "passthrough0"), "does not know the option passthrough0"),
    ({**GOOD, "harmless": 1}, ("raw_lxc", "harmless"), "does not know the option harmless"),
    ({**GOOD, "hookscript ": "x"}, ("raw_lxc", None), "whose name cannot be read"),
    ({**GOOD, "mp": "/etc,mp=/x"}, ("raw_lxc", "mp"), "does not know the option mp"),
    ({**GOOD, "mp1x": "/etc,mp=/x"}, ("raw_lxc", "mp1x"), "does not know the option mp1x"),
]


@pytest.mark.parametrize("config,want,text", BAD, ids=[f"{w[0]}-{i}" for i, (_, w, _) in enumerate(BAD)])
def test_each_reason_alone(config, want, text):
    assert reasons(config) == [(*want, False)]
    (b,) = lxcpolicy.blocks(config)
    assert text in b["text"] and set(b) == {"code", "key", "text", "pending"}
    assert lxcview.block(config)["managed"] is False


def test_every_code_has_a_case():
    assert {w[0] for _, w, _ in BAD} == set(lxcpolicy.CODES)


@pytest.mark.parametrize("change", [
    {}, {"features": "nesting=0"}, {"features": "nesting=on"}, {"features": ""}, {"unprivileged": "1"}, {"entrypoint": "/sbin/init"},
    {"env": "A=1"}, {"cmode": "shell"}, {"mp1": "scratch:subvol-300-disk-1,mp=/x,idmap=passthrough"}, {"unused0": "san-vm:vm-300-disk-9"},
    {"mp1": "files:300/vm-300-disk-1.raw,mp=/x"}, {"lxc": []},
    {"features": "nesting=1,keyctl=0"}, {"features": "nesting=1,keyctl=0,fuse=0"}, {"features": "mknod=0,force_rw_sys=0"},
    {"mp1": "san-vm:vm-300-disk-2,mp=/x,mountoptions=discard;lazytime;noatime;nodev;noexec;nosuid"}, {"net0": "name=eth0"},
    {"net1": "name=eth1,bridge=vmbr0,firewall=1,gw=10.20.0.1,gw6=2001:db8::1,host-managed=1,hwaddr=BC:24:11:00:03:01,ip=10.20.0.91/24,"
             "ip6=auto,link_down=1,mtu=1500,rate=5,tag=20,trunks=20;30,type=veth"},
    {"parent": "clean", "snaptime": 1790000000, "template": 1, "lock": "backup"}])
def test_managed(change):
    assert reasons({**GOOD, **change}) == []


GOOD_REVIEW = {"unprivileged": 1, "rootfs": "san-vm:vm-300-disk-0,size=8G"}


@pytest.mark.parametrize("config", [
    {"unprivileged": 1},
    {**GOOD_REVIEW, "features": "nesting=1;fuse=1"},
    {**GOOD_REVIEW, "features": "nesting=garbage"},
    {**GOOD_REVIEW, "features": "nesting=1,nesting=0"},
    {**GOOD_REVIEW, "features": "mount=no"},
    {**GOOD_REVIEW, "features": "mount=off"},
    {**GOOD_REVIEW, "hookscript": ""},
    {**GOOD_REVIEW, "hookscript": None},
    {**GOOD_REVIEW, "Hookscript": "local:snippets/h.pl"},
    {**GOOD_REVIEW, "DEV0": "/dev/kvm"},
    {**GOOD_REVIEW, "MP0": "/etc,mp=/x"},
    {**GOOD_REVIEW, "LXC.cap.drop": "x"},
], ids=lambda c: ",".join(f"{k}={v}" for k, v in c.items() if (k, v) not in GOOD_REVIEW.items()) or "no rootfs")
def test_what_the_policy_cannot_read_is_not_managed(config):
    """The reviewer's cases for finding 1."""
    assert lxcpolicy.blocks(GOOD_REVIEW) == []
    assert lxcpolicy.blocks(config) != []


@pytest.mark.parametrize("change", [{"net0": "name=eth0,type=phys,link=eno1"}, {"net0": "name=eth0,bridge=vmbr0,name=eth1"}, {"net0": None},
                                    {"unused0": "/dev/sda"}, {"mp0": "san-vm:vm-300-disk-1,mp=/x,mountoptions=bind"}, {"lxc": None}, {"lxc": ""}],
                         ids=str)
def test_networks_unused_volumes_and_mount_options_are_read(change):
    """The second reviewer's cases for finding 5."""
    assert lxcpolicy.blocks(GOOD_REVIEW) == []
    assert lxcpolicy.blocks({**GOOD_REVIEW, **change}) != []


def test_the_policy_knows_exactly_what_proxmox_can_answer():
    """An option that a new API reference adds fails here: somebody has to say what it is before it is passed over."""
    schema = apidoc.index()["/nodes/{node}/lxc/{vmid}/config"]["info"]["GET"]["returns"]["properties"]
    assert {k for k in schema if not k.endswith("[n]")} | {"parent", "snaptime"} == lxcpolicy.KNOWN
    numbered = {k.removesuffix("[n]") for k in schema if k.endswith("[n]")}
    assert numbered == {"dev", "mp", "net", "unused"} == set(re.findall(r"[a-z]{2,}", lxcpolicy.NUMBERED.pattern))
    assert set(schema["rootfs"]["format"]) | set(schema["mp[n]"]["format"]) == lxcpolicy.VOLUME_PROPERTIES
    net = schema["net[n]"]["format"]
    assert set(net) == lxcpolicy.NET_PROPERTIES and net["type"]["enum"] == [lxcpolicy.NET_TYPE]
    assert [k for k, v in net.items() if not v.get("optional")] == ["name"] and set(schema["unused[n]"]["format"]) == {"volume"}
    for key in ("rootfs", "mp[n]"):
        assert set(re.findall(r"[a-z]{4,}", schema[key]["format"]["mountoptions"]["pattern"])) == lxcpolicy.MOUNT_OPTIONS
    features = {k: v["type"] for k, v in schema["features"]["format"].items()}
    assert features == {**dict.fromkeys(lxcpolicy.SWITCHES, "boolean"), lxcpolicy.ALLOWED_FEATURE: "boolean", "mount": "string"}


def test_a_feature_that_is_off_is_not_shown_as_on():
    ct = lxcview.block({**GOOD, "features": "nesting=1,keyctl=0,mount=no"})
    assert ct["managed"] is False and ct["features"] == ["mount"] and ct["nesting"] is True
    assert [b["text"].split(".")[0] for b in ct["blocks"]] == ["The feature mount is on"]
    ct = lxcview.block({**GOOD, "features": "nesting=1,keyctl=0"})
    assert ct["managed"] is True and ct["features"] == [] and ct["nesting"] is True


def test_an_unknown_option_that_is_only_pending_says_so():
    assert reasons(GOOD, {**GOOD, "passthrough0": "/dev/kvm"}) == [("raw_lxc", "passthrough0", True)]


def test_secret_values_stay_here_in_any_letter_case():
    secret = "c4nary-value"
    config = {**GOOD, "ENV": f"A={secret}", "Env": f"B={secret}", "LXC": [["lxc.environment", secret]], "LXC.Environment": secret}
    d = lxcview.answer(config, config, None, None)
    assert d["ct"]["managed"] is False and secret not in repr(d) and set(d["config"]) == set(GOOD)
    rows = lxcview.pending_rows([{"key": k, "value": v, "pending": v} for k, v in config.items() if k not in GOOD])
    assert rows == [{"key": k, "set": True, "pending_set": True} for k in ("ENV", "Env", "LXC", "LXC.Environment")]


@pytest.mark.parametrize("key", ["env ", " env", " lxc.environment", "lxc:environment", "environment"])
def test_the_value_of_an_option_the_policy_cannot_place_is_not_shown(key):
    """The second reviewer's cases for finding 4."""
    config = {**GOOD_REVIEW, key: f"TOKEN={CANARY}"}
    assert [b["code"] for b in lxcpolicy.blocks(config)] == ["raw_lxc"]  # the policy takes it for a raw entry
    assert CANARY not in repr(lxcview.answer(config, config, None, None))
    assert CANARY not in repr(lxcview.pending_rows([{"key": key, "value": config[key]}]))


@pytest.mark.parametrize("key", ["environment", "harmless", "Memory", "dev", "DEV0", "mp", "Hookscript"])
def test_the_name_of_an_option_without_a_place_stays(key):
    d = lxcview.answer({**GOOD, key: CANARY}, {**GOOD, key: CANARY}, None, None)
    assert d["config"] == {**GOOD, key: None} and key in [b["key"] for b in d["ct"]["blocks"]] and CANARY not in repr(d)
    assert lxcview.pending_rows([{"key": key, "value": CANARY, "pending": CANARY}, {"key": key, "pending": CANARY}, {"key": key, "value": CANARY, "delete": 1}]) == [
        {"key": key, "set": True, "pending_set": True}, {"key": key, "set": False, "pending_set": True}, {"key": key, "set": True, "delete": 1}]


def test_a_name_that_cannot_be_read_could_hold_a_value():
    key = f"lxc.environment = TOKEN={CANARY}"
    for name in (key, f" {key}", f"x={CANARY}"):
        config = {**GOOD, name: "x"}
        d = lxcview.answer(config, config, None, None)
        assert d["config"] == GOOD and d["ct"]["managed"] is False and CANARY not in repr(d)
        assert lxcview.pending_rows([{"key": name, "value": "x"}]) == []


def test_every_option_the_policy_knows_keeps_its_value():
    config = {**{k: f"v-{k}" for k in lxcpolicy.KNOWN}, "net3": "n", "mp4": "m", "unused5": "u", "dev6": "d"}
    assert lxcview.answer(config, None, None, None)["config"] == {k: v for k, v in config.items() if k not in ("env", "lxc")}


# the lines that Proxmox writes, then the same with other text around them
@pytest.mark.parametrize("line,shown", [
    (f"lxc.environment: TOKEN={CANARY}", "lxc.environment: (value hidden)"),
    (f"lxc.environment = TOKEN={CANARY}", "lxc.environment = (value hidden)"),
    (f"lxc.environment=TOKEN={CANARY}", "lxc.environment= (value hidden)"),
    (f"WARN: lxc.cgroup2.devices.allow: c 10:200 {CANARY}", "WARN: lxc.cgroup2.devices.allow: (value hidden)"),
    (f"WARN: skipping raw option lxc.environment = TOKEN={CANARY}", "WARN: skipping raw option lxc.environment = (value hidden)"),
    # a line that Proxmox could not read is hidden whole, its name too (decided 20:30)
    (f"vm 300 - unable to parse config: lxc.x: {CANARY}", "vm 300 - unable to parse config: (value hidden)"),
    (f"vm 300 - unable to parse config: {CANARY}", "vm 300 - unable to parse config: (value hidden)"),
    (f"TASK ERROR: Unable to parse config: x {CANARY}\n{CANARY}", "TASK ERROR: Unable to parse config: (value hidden)"),
    (f"vm 300 - unable to parse value of 'mp0' - format error {CANARY}", "vm 300 - unable to parse value of 'mp0' - (value hidden)"),
    (f"env: TOKEN={CANARY}", "env: (value hidden)"), (f"WARN: Env = TOKEN={CANARY}", "WARN: Env = (value hidden)"),
    (f"--env={CANARY}", "--env= (value hidden)"), (f'{{"ENV":"TOKEN={CANARY}"}}', '{"ENV": (value hidden)'),
    (f"  'LXC.Environment' :\t{CANARY} lxc.b: {CANARY}", "  'LXC.Environment' : (value hidden)"),
    (f"\x1b[33mlxc.sysctl.net/ipv4: {CANARY}\x1b[0m", "\x1b[33mlxc.sysctl.net/ipv4: (value hidden)"),
    (f"--lxc.environment={CANARY}\n{CANARY}", "--lxc.environment= (value hidden)")])
def test_a_log_line_with_a_raw_option_has_its_name_only(line, shown):
    assert lxcview.log_line(line) == shown


@pytest.mark.parametrize("line", [
    "WARN: skipping custom lxc options, restore manually as root:", "-" * 50, "TASK OK", "TASK WARNINGS: 1", "",
    "INFO: creating vzdump archive '/var/lib/vz/dump/vzdump-lxc-300-2026_10_04-20_00_00.tar.zst'", "INFO: Starting Backup of VM 300 (lxc)",
    "cannot open file /etc/lxc/lxc.conf: No such file", "/etc/pve/lxc/300.conf: line 3", "lxc: exit code = 1", "the option lxc.environment is set",
    "lxc-start: 300: tools/lxc_start.c: main: 306 The container failed to start", "mylxc.acme.example: connected", None,
    "/usr/bin/env: 'python3': No such file or directory", "setting up the environment: done", "penv=1", "env", "unable to parse config file",
    "unable to parse volume ID 'x'", "clone failed: no space left on device", "job errors", "OK", "unexpected status"])
def test_any_other_log_line_is_as_proxmox_wrote_it(line):
    assert lxcview.log_line(line) == line


def test_all_at_once():
    config = {**GOOD, "unprivileged": 0, "features": "fuse=1,nesting=1,keyctl=1", "hookscript": "local:snippets/h.pl", "dev10": "/dev/b",
              "dev2": "/dev/a", "lxc": [["lxc.cap.drop", "a"], ["lxc.cap.drop", "b"], ["lxc.apparmor.profile", "c"]],
              "mp1": "/dev/sdb1,mp=/x", "mp2": "/srv,mp=/y"}
    assert reasons(config) == [(c, k, False) for c, k in [
        ("privileged", "unprivileged"), ("feature", "features"), ("feature", "features"), ("hookscript", "hookscript"), ("device", "dev2"),
        ("device", "dev10"), ("raw_lxc", "lxc.cap.drop"), ("raw_lxc", "lxc.apparmor.profile"), ("bind_mount", "mp2"), ("device_mount", "mp1")]]
    ct = lxcview.block(config)
    assert ct["features"] == ["fuse", "keyctl"] and ct["nesting"] is True and ct["unprivileged"] is False


def test_the_pending_config_counts_too():
    assert reasons(GOOD, GOOD) == []
    # only pending: said so, in the field and in the text
    later = {**GOOD, "features": "nesting=1,fuse=1", "mp1": "/srv,mp=/x"}
    assert reasons(GOOD, later) == [("feature", "features", True), ("bind_mount", "mp1", True)]
    assert all("next start" in b["text"] for b in lxcpolicy.blocks(GOOD, later))
    # running, and gone after the next start: still a reason today
    assert reasons(later, GOOD) == [("feature", "features", False), ("bind_mount", "mp1", False)]
    # running and pending, another feature added: each with its own flag
    assert reasons({**GOOD, "features": "fuse=1"}, {**GOOD, "features": "fuse=1,keyctl=1"}) == [
        ("feature", "features", False), ("feature", "features", True)]
    # the block's fields describe the running container
    ct = lxcview.block(GOOD, later)
    assert ct["managed"] is False and ct["features"] == [] and [v["key"] for v in ct["volumes"]] == ["rootfs", "mp0"]


def test_a_config_that_could_not_be_read_is_not_managed():
    assert reasons({}) == [("privileged", "unprivileged", False), ("bind_mount", "rootfs", False)]
    assert lxcview.answer(None, None, None, None)["ct"]["managed"] is False
    assert lxcview.answer(GOOD, None, None, None)["ct"]["managed"] is False


def test_the_volumes():
    ct = lxcview.block({**GOOD, "rootfs": "san-vm:vm-300-disk-0,mountoptions=noatime;discard,size=512M,quota=1,ro=1",
                        "mp10": "/srv/share,mp=/share,shared=1,backup=1", "mp2": "/dev/sdb1,mp=/disk",
                        "mp1": "scratch:300/vm-300-disk-2.raw,mp=/data,idmap=u:0:1000:1;g:0:1000:1,replicate=0,size=1.5T",
                        "unused11": "san-vm:vm-300-disk-8", "unused2": "local:300/vm-300-disk-7.raw"})
    base = {"mp": None, "size": None, "backup": False, "ro": False, "idmap": False, "options": []}
    assert ct["volumes"] == [
        {**base, "key": "rootfs", "kind": "volume", "storage": "san-vm", "volume": "vm-300-disk-0", "mp": "/", "size": 512 * 2**20, "backup": True,
         "ro": True, "options": ["noatime", "discard", "quota=1"]},
        {**base, "key": "mp0", "kind": "volume", "storage": "san-vm", "volume": "vm-300-disk-1", "mp": "/srv/data", "size": 32 * 2**30, "backup": True},
        {**base, "key": "mp1", "kind": "volume", "storage": "scratch", "volume": "300/vm-300-disk-2.raw", "mp": "/data",
         "size": int(1.5 * 2**40), "idmap": True, "options": ["replicate=0"]},
        {**base, "key": "mp2", "kind": "device", "storage": None, "volume": "/dev/sdb1", "mp": "/disk"},
        # vzdump never saves a bind mount, whatever its backup flag says
        {**base, "key": "mp10", "kind": "bind", "storage": None, "volume": "/srv/share", "mp": "/share", "options": ["shared=1"]}]
    assert ct["unused"] == [{"key": "unused2", "storage": "local", "volume": "300/vm-300-disk-7.raw"},
                            {"key": "unused11", "storage": "san-vm", "volume": "vm-300-disk-8"}]


def test_the_networks():
    ct = lxcview.block({**GOOD, "net10": "name=eth1,bridge=vmbr0,ip6=auto,link_down=1", "net2": "name=eth0,bridge=vmbr0,firewall=1,gw=10.20.0.1,"
                        "gw6=2001:db8::1,hwaddr=BC:24:11:00:03:02,ip=10.20.0.90/24,ip6=2001:db8::90/64,mtu=9000,rate=12.5,tag=20,type=veth"})
    empty = {"hwaddr": None, "ip": None, "gw": None, "ip6": None, "gw6": None, "tag": None, "firewall": False, "mtu": None, "rate": None, "link_down": False}
    assert ct["nets"] == [
        {**empty, "key": "net0", "name": "eth0", "bridge": "vmbr0", "hwaddr": "BC:24:11:00:03:00", "ip": "dhcp"},
        {"key": "net2", "name": "eth0", "bridge": "vmbr0", "hwaddr": "BC:24:11:00:03:02", "ip": "10.20.0.90/24", "gw": "10.20.0.1",
         "ip6": "2001:db8::90/64", "gw6": "2001:db8::1", "tag": 20, "firewall": True, "mtu": 9000, "rate": 12.5, "link_down": False},
        {**empty, "key": "net10", "name": "eth1", "bridge": "vmbr0", "ip6": "auto", "link_down": True}]


def test_env_gives_names_only():
    assert lxcview.env_names("A=1\0B_2=x=y\0C=") == ["A", "B_2", "C"]
    # a part that is not NAME=value may be a value: it is left out, not shown
    assert lxcview.env_names("A=1\0hunter2\0bad name=x") == ["A"]
    assert lxcview.env_names(None) == []


def test_pending_rows_hide_env_and_raw_values_and_keep_the_others():
    rows = [{"key": "env", "value": "A=v1", "pending": "A=v2"}, {"key": "lxc", "value": [["lxc.x", "v3"]]}, {"key": "lxc.y", "value": "v4", "delete": 1},
            {"key": "searchdomain", "value": "acme.example", "pending": "lab.acme.example"}, {"key": "memory", "value": 512}, {"key": "tags", "pending": "a"},
            {"key": "nameserver", "value": "10.20.0.60", "delete": 1}, "odd", {"value": "v5"},
            {"key": "digest", "value": "d"}, {"key": "meta", "value": "ctime=1"}, {"key": "parent", "value": "clean"}]  # no settings
    assert lxcview.pending_rows(rows) == [
        {"key": "env", "set": True, "pending_set": True}, {"key": "lxc", "set": True}, {"key": "lxc.y", "set": True, "delete": 1},
        rows[3], rows[4], rows[5], rows[6]]
    assert lxcview.pending_rows(None) == []


@pytest.mark.parametrize("rows,want", [
    ([{"key": "cores", "value": 2}, {"key": "digest", "value": "0a" * 20}], "0a" * 20), ([{"key": "digest", "value": "0A" * 20}], "0A" * 20),
    ([{"key": "cores", "value": "0a" * 20}], None), ([{"key": "digest"}], None), ([{"key": "digest", "pending": "0a" * 20}], None),
    *[([{"key": "digest", "value": v}], None) for v in ("", "0a" * 19, "0a" * 20 + "0", "0g" * 20, "0a" * 20 + "\n", " " + "0a" * 20, 7, None, ["0a" * 20])],
    ([], None), (None, None), ({"digest": "0a" * 20}, None), (["odd", {"value": "x"}], None)])
def test_the_digest_of_a_pending_list(rows, want):
    assert lxcview.pending_digest(rows) == want
