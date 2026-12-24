# SPDX-License-Identifier: AGPL-3.0-or-later
package NetAddr::IP;
# STUB: any call dies.
our $AUTOLOAD; sub import {}
sub AUTOLOAD { my $n=$AUTOLOAD; return if $n =~ /::DESTROY$/; die "STUB called: $n\n" }
1;
