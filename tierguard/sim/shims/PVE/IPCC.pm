# SPDX-License-Identifier: AGPL-3.0-or-later
package PVE::IPCC;
# STUB (XS, pmxcfs IPC): any call dies.
our $AUTOLOAD; sub import {}
sub AUTOLOAD { my $n=$AUTOLOAD; return if $n =~ /::DESTROY$/; die "STUB called: $n\n" }
1;
