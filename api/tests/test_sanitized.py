# SPDX-License-Identifier: AGPL-3.0-or-later
"""GEN-01 §4: the leak check (scripts/check_sanitized.py). The mechanism is tested with invented strings. The real tree
is checked when SANITIZE_DENYLIST is set; the deny list itself is never in the repository."""
from __future__ import annotations

import gzip
import hashlib
import json
import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("check_sanitized", ROOT / "scripts" / "check_sanitized.py")
cs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cs)


@pytest.fixture
def tree(tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    deny = tmp_path / "deny.txt"
    deny.write_text("# invented\n\nzebra-corp\n\\bgnu[0-9]\\b\n")
    monkeypatch.setenv(cs.ENV, str(deny))

    def write(name, data):
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    write.root, write.deny = root, deny
    return write


def run(tree, *args):
    return cs.main(["--root", str(tree.root), *map(str, args)])


def test_clean(tree, capsys):
    tree("a.txt", "gnu12 is another word, gnu is too\n")
    assert run(tree) == 0
    assert "0 hit(s)" in capsys.readouterr().out


def test_hits_in_text_any_case_with_the_line_and_without_the_string(tree, capsys):
    tree("a.txt", "fine\nat ZEBRA-Corp we\n")
    assert run(tree) == 1
    out = capsys.readouterr().out
    assert "a.txt:2: deny list line 3" in out and "zebra" not in out.lower()
    assert run(tree, "--show") == 1
    assert "ZEBRA-Corp" in capsys.readouterr().out


@pytest.mark.parametrize("name, data", [
    ("x.gz", gzip.compress(b"hello zebra-corp")),
    ("x.png", b"\x89PNG\r\n\x1a\n\0\0\0\x20tEXtAuthor\0made at zebra-corp\0\1"),
    ("latin.txt", b"caf\xe9 zebra-corp"),
    ("gnu7.txt", b"nothing"),
], ids=["gzip", "binary", "not-utf8", "file-name"])
def test_hits_elsewhere(tree, name, data):
    tree(name, data)
    assert run(tree) == 1


def test_a_symlink_target_is_checked(tree):
    (tree.root / "l").symlink_to("/srv/zebra-corp/x")
    assert run(tree) == 1


def test_git_checks_tracked_files_only_and_the_exclude_list(tree):
    git = lambda *a: subprocess.run(["git", *a], cwd=tree.root, check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    tree("docs/private/a.md", "zebra-corp")
    tree("docs/b.md", "ok")
    tree("untracked.md", "zebra-corp")
    git("add", "docs")
    assert run(tree) == 1
    tree(cs.EXCLUDE_FILE, "# private only\ndocs/private/\n")
    assert run(tree) == 0


def test_a_build_directory_is_checked_whatever_its_name(tree, tmp_path):
    tree("a.txt", "ok")
    b = tmp_path / "dist"
    (b / "node_modules").mkdir(parents=True)
    (b / "node_modules" / "x.js").write_text("'zebra-corp'")
    assert run(tree) == 0
    assert run(tree, b) == 1


def test_only_the_copyright_line_of_notice_is_allowed(tree):
    line = "Copyright 2026 Zoe Zebra-Corp and contributors\n"
    tree("NOTICE", line)
    assert run(tree) == 0
    tree("README.md", line)
    assert run(tree) == 1
    (tree.root / "README.md").unlink()
    tree("NOTICE", line + "Zebra-Corp made this\n")
    assert run(tree) == 1
    tree("NOTICE", "Copyright 2026 Zoe, zebra-corp and contributors\n")
    assert run(tree) == 1


def allow(tree, text):
    Path(f"{tree.deny}.allow").write_text("# invented\n\n" + text)


def test_an_upstream_copyright_line_is_allowed_by_hash_only(tree):
    line = "Copyright (c) 1999 Zoe Zebra-Corp"
    allow(tree, f"line {hashlib.sha256(line.encode()).hexdigest()} v/x.js\n")
    tree("v/x.js", line + "\n")
    assert run(tree) == 0
    tree("v/x.js", line + " \n")
    assert run(tree) == 1
    tree("v/x.js", "ok\n")
    tree("v/y.js", line + "\n")
    assert run(tree) == 1


@pytest.mark.parametrize("text", [
    "10.99.0.41", "010.099.000.041", "10.99.41", "10.6488105", "174260265", "0xa630029", "0x0A.0x63.0x0.0x29",
    "012.0143.0.051", "012.0143.00.051", "http://174260265:8006/x", "('10.6488105',)", "10.0x63.0.41",
])
def test_an_address_is_found_in_every_form(tree, text):
    tree.deny.write_text("10\\.99\\.0\\.\n")
    tree("a.py", f"x = {text}\n")
    assert run(tree) == 1, text


def test_other_addresses_and_numbers_are_not_hits(tree):
    tree.deny.write_text("10\\.99\\.0\\.\n")
    tree("a.py", "10.98.0.41 174260521 0.41 10.99 10.98.41 1700000000 09.99.0.1 0xzz\n")
    assert run(tree) == 0


def test_a_whole_word_is_found_inside_an_identifier(tree):
    for text in ("test_gnu7_ips", "gnu7Alerts", "isGnu7", "x_GNU7"):
        tree("a.py", text + "\n")
        assert run(tree) == 1, text
    tree("a.py", "test_gnu77_ips agnu7 gnu7s\n")
    assert run(tree) == 0


def test_an_upstream_file_is_skipped_only_unchanged(tree):
    data = gzip.compress(b"zebra-corp", mtime=0)
    allow(tree, f"file {hashlib.sha256(data).hexdigest()} ref/x.gz\n")
    tree("ref/x.gz", data)
    assert run(tree) == 0
    tree("ref/x.gz", gzip.compress(b"zebra-corp 2", mtime=0))
    assert run(tree) == 1
    (tree.root / "ref/x.gz").unlink()
    tree("ref/y.gz", data)
    assert run(tree) == 1


def test_a_bad_exceptions_file_is_not_a_pass(tree):
    tree("a.txt", "ok")
    allow(tree, "")
    assert run(tree) == 0
    for bad in ("line zebra a.txt\n", "all " + "0" * 64 + " a.txt\n", "file " + "0" * 64 + "\n"):
        allow(tree, bad)
        assert run(tree) == 2, bad


def test_only_the_exact_address_of_the_public_repository_is_allowed(tree, monkeypatch):
    monkeypatch.setattr(cs, "HOME_RE", cs.re.compile(cs.re.escape("https://host.example/zebra-corp/app") + r"(?![\w-])"))
    tree("a.md", "see https://host.example/zebra-corp/app/security, https://host.example/zebra-corp/app.\n")
    assert run(tree) == 0
    for bad in ("https://host.example/zebra-corp/app2", "https://host.example/zebra-corp", "zebra-corp/app",
                "https://host.example/zebra-corp/app by zebra-corp"):
        tree("a.md", bad + "\n")
        assert run(tree) == 1, bad


def test_the_public_address_ends_with_the_product_name():
    """The product's name may still change: scripts/rename.py changes both."""
    name = json.loads((ROOT / "package.json").read_text())["name"]
    assert cs.HOME.rsplit("/", 1)[1] == name


def test_not_checked_is_never_a_pass(tree, tmp_path, monkeypatch):
    tree("a.txt", "ok")
    assert run(tree, tmp_path / "no-such-build") == 2
    for bad in ("# only a comment\n", "(\n"):
        tree.deny.write_text(bad)
        assert run(tree) == 2
    monkeypatch.setenv(cs.ENV, str(tmp_path / "missing"))
    assert run(tree) == 2
    monkeypatch.delenv(cs.ENV)
    assert run(tree) == 2


def test_the_example_list_is_valid():
    assert len(cs.patterns(ROOT / "scripts" / "denylist.example.txt")) == 3


@pytest.mark.skipif(not os.environ.get(cs.ENV), reason=f"{cs.ENV} is not set: this tree is NOT checked for leaks")
def test_this_tree_is_sanitized(capsys):
    code = cs.main([])
    assert code == 0, capsys.readouterr().out[-4000:]
