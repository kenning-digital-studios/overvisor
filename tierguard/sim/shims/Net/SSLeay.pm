# SPDX-License-Identifier: AGPL-3.0-or-later
package Net::SSLeay;
# STUB: the library init calls made at module load are no-ops; any other call dies.
our $AUTOLOAD; sub import {}
my %init = map { $_ => 1 } qw(load_error_strings SSLeay_add_ssl_algorithms randomize library_init OpenSSL_add_all_algorithms ERR_load_crypto_strings);
sub AUTOLOAD { my $n=$AUTOLOAD; return if $n =~ /::DESTROY$/; (my $s=$n)=~s/.*:://; return 1 if $init{$s}; die "STUB called: $n\n" }
1;
