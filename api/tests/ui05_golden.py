# SPDX-License-Identifier: AGPL-3.0-or-later
"""Writes fixtures/ui05-apt-golden.json: inputs for app.nodes.apt_repositories and its output. Run from the repo root:
api/.venv/bin/python api/tests/ui05_golden.py. test_ui05_fixes.py checks the Python against the file and
src/components/ui05-fixes.test.js the e2e mock's port (e2e/aptRepositories.mjs)."""
import copy, json, sys
sys.path.insert(0, 'api')
from app.nodes import apt_repositories, REPO_MAX, REPO_LIST_MAX
D = "/etc/apt/sources.list.d/"
cap = json.load(open('fixtures/acme-lab/apt-repositories-node1.json'))
def e(**k): return {"Types": ["deb"], "URIs": ["http://x/"], "Suites": ["s"], "Components": ["main"], "Enabled": 1, **k}
broken = copy.deepcopy(cap)
broken["errors"].append({"path": D + "broken.list", "error": "malformed entry on line 1 - unable to parse line"})
broken["infos"].append({"index": 3, "kind": "warning", "message": "gone", "path": D + "gone.list", "property": "URIs"})
cases = {
 "node1 example": cap,
 "node1 example, a file error and an unmatched warning": broken,
 "not a dict: null": None, "not a dict: list": [], "not a dict: string": "x", "not a dict: number": 3,
 "top-level fields of the wrong type": {"files": "x", "infos": {}, "errors": 7},
 "F1: infos path a list, a dict, a number": {"files": [{"path": "/a", "repositories": [e()]}], "infos": [
    {"kind": "warning", "message": "m1", "path": ["x"], "index": 0}, {"kind": "origin", "message": "o", "path": {"a": 1}, "index": 0},
    {"kind": "warning", "message": "m2", "path": {"a": 1}, "index": 0}, {"kind": "warning", "message": "m3", "path": 5, "index": 0},
    {"kind": "origin", "message": "o", "path": "/a", "index": 0}]},
 "F1: every field of the wrong type": {"files": [None, 1, "x", {"path": 5}, {"path": "/a", "repositories": "x"},
    {"path": "/b", "file-type": 3, "repositories": [None, {"URIs": "x", "Suites": [1, "s", None], "Types": {"a": 1}, "Components": [["c"]],
      "Options": [None, {"Key": ["Signed-By"], "Values": ["k"]}, {"Key": "SIGNED-BY", "Values": [1, "k2"]}], "Enabled": "yes", "FileType": "list"},
      {"Enabled": 1.0, "Options": "x"}, {"Enabled": True}, {"Enabled": False}, {"Enabled": 0}, {"Enabled": 2}]}],
   "infos": [None, "x", 3, {"kind": "origin", "message": 5, "path": "/b", "index": 1}, {"kind": ["warning"], "message": "k", "path": "/b", "index": 1},
             {"kind": "warning", "message": ["m"], "path": "/b", "index": True}, {"kind": "warning", "message": "m", "property": 7, "path": "/b", "index": "1"},
             {"kind": "ignore-pre-upgrade-warning", "path": "/b", "index": 2}, {"kind": "warning", "message": "sup", "path": "/b", "index": "\u00b2"},
             {"kind": "warning", "message": "big", "path": "/b", "index": "99999999999"}, {"kind": "warning", "message": "neg", "path": "/b", "index": -1},
             {"kind": "warning", "message": "huge", "path": "/b", "index": 2**40}, {"kind": "warning", "message": "f", "path": "/b", "index": 1.0},
             {"kind": "warning", "message": "f2", "path": "/b", "index": 1.5}, {"kind": "warning", "message": "lead0", "path": "/b", "index": "01"}],
   "errors": [{"path": 1, "error": None}, "junk", {"path": "/e", "error": "bad"}]},
 "F2: every bound": {"files": [{"path": "/m", "file-type": "sources", "repositories":
    [e(URIs=[f"http://u{n}/" for n in range(REPO_LIST_MAX + 2)], Suites=[f"s{n}" for n in range(REPO_LIST_MAX + 1)],
       Components=[f"c{n}" for n in range(REPO_LIST_MAX + 3)], Types=["deb"] * (REPO_LIST_MAX + 4))] + [e()] * (REPO_MAX + 2)}],
   "infos": [{"kind": "warning", "message": f"w{n}", "path": "/m", "index": 0} for n in range(REPO_LIST_MAX + 5)]
            + [{"kind": "warning", "message": "past the entry cap", "path": "/m", "index": REPO_MAX + 1}]
            + [{"kind": "warning", "message": f"u{n}", "path": "/gone", "index": n} for n in range(REPO_MAX + 4)],
   "errors": [{"path": f"/e{n}", "error": "x"} for n in range(REPO_MAX + 3)]},

 "Types: deb and deb-src for the same URI in one file": {"files": [{"path": D + "src.list", "file-type": "list", "repositories": [
    e(Types=["deb"], URIs=["http://deb.debian.org/debian/"], Suites=["trixie"]),
    e(Types=["deb-src"], URIs=["http://deb.debian.org/debian/"], Suites=["trixie"])]}],
   "infos": [{"kind": "origin", "message": "Debian", "path": D + "src.list", "index": 0},
             {"kind": "origin", "message": "Debian", "path": D + "src.list", "index": 1}]},
 "Types: several types on one entry": {"files": [{"path": D + "debian.sources", "file-type": "sources", "repositories": [
    e(Types=["deb", "deb-src"], URIs=["http://deb.debian.org/debian/"], Suites=["trixie", "trixie-updates"])]}]},
 "Types: missing": {"files": [{"path": D + "a.sources", "repositories": [
    {"URIs": ["http://x/"], "Suites": ["s"], "Components": ["main"], "Enabled": 1}]}]},
 "Types: not a list": {"files": [{"path": D + "a.sources", "repositories": [
    e(Types="deb"), e(Types={"deb": 1}), e(Types=None), e(Types=[None, 1, ["deb"], "deb-src"]), e(Types=[])]}]},

 "J1: two entries in one file, each its own origin (path-only join would give both the first)": {"files": [
    {"path": D + "two.sources", "file-type": "sources", "repositories": [e(), e(URIs=["http://y/"])]}],
   "infos": [{"kind": "origin", "message": "First", "path": D + "two.sources", "index": "0"},
             {"kind": "origin", "message": "Second", "path": D + "two.sources", "index": 1}]},
 "P23: Enabled as a string is neither On nor Off": {"files": [{"path": D + "a.list", "repositories": [
    e(Enabled="1"), e(Enabled="0"), e(Enabled="true"), e(Enabled=True), e(Enabled=0)]}]},
 "N1: file-type and FileType empty": {"files": [{"path": D + "a.list", "file-type": "", "repositories": [
    e(FileType=""), e(FileType="list")]}]},
}
out = [{"name": k, "input": v, "output": apt_repositories(v)} for k, v in cases.items()]
open('fixtures/ui05-apt-golden.json', 'w').write(json.dumps({"_about": "UI-05 review fixes: inputs for api/app/nodes.py apt_repositories and its output (generated from the Python; the JS port e2e/aptRepositories.mjs must give the same). Every input is made up.", "cases": out}, separators=(",", ":")) + "\n")
