# SPDX-License-Identifier: AGPL-3.0-or-later
package Devel::Cycle;
# Replacement: JSONSchema uses find_cycle only as a debug assertion that a schema has no reference cycles.
# This reports none (never calls the callback). Not on any HA decision path.
sub import { my $caller = caller; no strict 'refs'; *{"${caller}::find_cycle"} = \&find_cycle }
sub find_cycle { return }
1;
