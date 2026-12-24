# SPDX-License-Identifier: AGPL-3.0-or-later
package Encode::Locale;
# STUB (no XS/compiler on the test host): any call dies so a stub on a code path the test uses cannot pass silently.
our $AUTOLOAD;
sub import {}
sub AUTOLOAD { my $n=$AUTOLOAD; return if $n =~ /::DESTROY$/; die "STUB Encode::Locale called: $n\n" }
1;
