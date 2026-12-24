#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check a tierguard simulator run (tierguard/sim/run.sh) against the scenario's expect.json. Reads the run's log and
the simulator's final status files (status/service_config, status/service_status_<node>, status/manager_status).

expect.json keys (all optional):
  final_requested {sid: state}      HA requested state at the end (service_config)
  final_running   {sid: bool}       running on some node at the end (service_status_<node>)
  moved_off       [sid]             its config is no longer on the node it started on
  stayed_on       {sid: node}       its config is still on that node
  not_on          {sid: [node]}     never recovered to these nodes
  never_started_after {sid: text}   no "starting service <sid>" after the first log line containing text
  held_while      {sid: crm state}  the `ha-manager set <sid> --state stopped` line comes while the CRM has <sid> in
                                    that state (between the CRM's change into it and out of it)
  log_contains / log_absent [text]
  final_comment   {sid: text|null}  the HA comment at the end (service_config)          (added by the TIER-01 review)
  log_count       {text: n}         exactly n log lines contain text                  (added by the TIER-01 review)
Exit 0 when every check passes; prints one line per check.
"""
import json
import re
import sys
from pathlib import Path


def main(scen: str, log_file: str) -> int:
    d = Path(scen)
    exp = json.loads((d / "expect.json").read_text())
    log = Path(log_file).read_text().splitlines()
    st = d / "status"
    sc = json.loads((st / "service_config").read_text())
    running = {}
    for f in st.glob("service_status_*"):
        node = f.name[len("service_status_"):]
        for sid, on in json.loads(f.read_text() or "{}").items():
            if on:
                running[sid] = node
    start = json.loads((d / "service_config").read_text())
    ok = True

    def check(cond: bool, what: str) -> None:
        nonlocal ok
        ok = ok and cond
        print(f"  {'PASS' if cond else 'FAIL'}  {what}")

    for sid, want in exp.get("final_requested", {}).items():
        check(sc[sid].get("state") == want, f"{sid} requested {want} at the end (is {sc[sid].get('state')})")
    for sid, want in exp.get("final_running", {}).items():
        check((sid in running) == want, f"{sid} {'running' if want else 'not running'} at the end"
              f" ({'running on ' + running[sid] if sid in running else 'not running'})")
    for sid in exp.get("moved_off", []):
        check(sc[sid]["node"] != start[sid]["node"], f"{sid} recovered off {start[sid]['node']} (now on {sc[sid]['node']})")
    for sid, node in exp.get("stayed_on", {}).items():
        check(sc[sid]["node"] == node, f"{sid} still on {node} (on {sc[sid]['node']})")
    for sid, nodes in exp.get("not_on", {}).items():
        bad = [ln for ln in log if re.search(rf"recover service '{re.escape(sid)}' .* to node '({'|'.join(nodes)})'", ln)]
        check(not bad and sc[sid]["node"] not in nodes, f"{sid} never recovered to {', '.join(nodes)} (now on {sc[sid]['node']})")
    for sid, text in exp.get("never_started_after", {}).items():
        i = next((n for n, ln in enumerate(log) if text in ln), None)
        later = [ln for ln in log[(i or 0):] if f"starting service {sid}" in ln] if i is not None else ["(marker not found)"]
        check(not later, f"{sid} never started after '{text}'")
    for sid, state in exp.get("held_while", {}).items():
        cur, at = None, None
        for ln in log:
            m = re.search(rf"service '{re.escape(sid)}': state changed from '(\w+)' to '(\w+)'", ln)
            if m:
                cur = m[2]
            if f"ha-manager set {sid} --state stopped" in ln:
                at = cur
                break
        check(at == state, f"{sid} held while the CRM had it in '{state}' (was '{at}')")
    for text in exp.get("log_contains", []):
        check(any(text in ln for ln in log), f"log contains: {text}")
    for text in exp.get("log_absent", []):
        check(not any(text in ln for ln in log), f"log lacks: {text}")
    for sid, want in exp.get("final_comment", {}).items():
        check(sc[sid].get("comment") == want, f"{sid} comment {want!r} at the end (is {sc[sid].get('comment')!r})")
    for text, n in exp.get("log_count", {}).items():
        got = sum(1 for ln in log if text in ln)
        check(got == n, f"log has {n} line(s) with: {text} (has {got})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
