# Contributing

Thank you for helping. Bug reports, ideas and pull requests are welcome.

## Licence of contributions

This project is licensed under the GNU Affero General Public License, version 3 or later (AGPL-3.0-or-later, see
`LICENSE`). Contributions are accepted under the same licence. You keep the copyright on your work.

Every commit must carry a sign-off line, which says that you agree to the Developer Certificate of Origin below:

    Signed-off-by: Your Name <you@example.com>

`git commit -s` adds it. `scripts/check_signoff.py main..HEAD` checks a branch. If you forgot it, run
`git rebase --signoff main`.

If you copy or port code from another project, say so in the pull request. Name the project, version, file and licence,
add the file to `derived` in `scripts/license.json` and to `NOTICE`. The licence must be compatible with
AGPL-3.0-or-later.

## Before you open a pull request

- Every new source file needs a licence header: `scripts/license_headers.py --apply` writes it.
- Install the test tools once, in a Python 3 virtual environment:

      pip install --require-hashes -r api/requirements-dev.txt && npm ci && npx playwright install chromium

- Run the tests:

      (cd api && python -m pytest)                            # API, scripts (needs PowerShell 7 with Pester 5)
      npm run test:unit                                       # UI logic
      npm run build && npm run test:ui                        # browser tests
      python3 -m unittest discover -s tierguard/tests         # tierguard

- If you changed a dependency, run `scripts/third_party.py` and commit what it writes.
- Use invented names in code, tests and screenshots: the organisation `acme.example`, the cluster `acme-lab`, the nodes
  `node1` to `node5` and the network `10.20.0.0/24`. Do not commit data from a real cluster.
- Report a security problem privately, as described in `docs/SECURITY.md`.

## Changes that need a step on the host

A new version is deployed with one command, `scripts/deploy.sh`. It checks every step listed in
`deploy/manual-steps.json` before it changes anything. It cannot see a step that is only described in a document. So
every pull request says its **Deploy impact**, one or more of:

- **none**: a normal deploy;
- **host files**: a file outside the containers changes. Its reference is in `deploy/` and in `host_files`;
- **new secrets**: a token or key file. Add it to `host_paths` with `"secret": true`. A check looks at owner and mode
  only and never reads it;
- **new dirs**: a directory on the host. Add it to `host_paths`;
- **manual steps**: anything else that somebody must do, such as a new required line in `.env`.

Everything but "none" needs an entry in `deploy/manual-steps.json`:

- `id`: `<change>-<what>`, lower case. `work_order`: the change it belongs to, like `ABC-01`. The id starts with it;
- `introduced_in`: the date of the change;
- `description`: one line. `docs`: the section of `docs/DEPLOY.md`, like `§18` or `§18 "Add a second cluster"`;
- `check`: passes once the step is done, and only reads. Use the helpers in `scripts/deploy-lib.sh`.

Also add a line to `docs/UPGRADING.md`. `api/tests/test_deploy_manifest.py` fails when a section of `docs/DEPLOY.md` from
§12 on names a host file, `sudo` or `.env` and has no entry. If there is nothing to do, add the section to `not_steps`
with the reason.

## The token scripts

They run as root on Proxmox nodes and with `sudo` on the Docker host, so their tests always run:

- `api/tests/test_pester_scripts.py` runs `scripts/*.Tests.ps1` with PowerShell 7 and Pester 5.7.1, and
  `api/tests/test_token_sh.py` tests the bash script. Missing Pester is a failure. `PM_SKIP_PESTER=1` skips it, and says so.
- The code that both PowerShell scripts and the bash script share must stay identical. The tests compare it.
- No test may reach a real host or run the real `sudo`.

## Developer Certificate of Origin

From <https://developercertificate.org/>:

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```
