# Upgrading

1. Read the entries below from your version (it is in the footer) to the new one.
2. Do the steps they name.
3. `scripts/deploy.sh <ref>`. It checks the steps again and changes nothing while one is missing.
4. If something is wrong afterwards: `scripts/deploy.sh --rollback`.

A version is named after its date: `2026.12.24-1` is the first of 24 December 2026.

## First public version

There is nothing to upgrade from. For a new installation follow `docs/INSTALL.md`.
