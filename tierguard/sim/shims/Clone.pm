# SPDX-License-Identifier: AGPL-3.0-or-later
package Clone;
# Replacement: deep copy via core Storable::dclone (same semantics for plain data).
use Storable (); use Exporter 'import'; our @EXPORT_OK=('clone'); sub clone { Storable::dclone($_[0]) }
1;
