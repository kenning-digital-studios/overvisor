# SPDX-License-Identifier: AGPL-3.0-or-later
package JSON;
# Shim: CPAN JSON.pm is itself a wrapper that delegates to JSON::XS or JSON::PP (core). This delegates to JSON::PP.
use strict; use warnings;
use JSON::PP ();
use parent -norequire, 'JSON::PP';
use Exporter 'import';
our @EXPORT = qw(encode_json decode_json to_json from_json);
sub encode_json { JSON::PP::encode_json($_[0]) }
sub decode_json { JSON::PP::decode_json($_[0]) }
sub to_json { my ($d,$o)=@_; my $j=JSON::PP->new; $o||={}; for (keys %$o){ $j->$_($o->{$_}) } $j->encode($d) }
sub from_json { my ($d,$o)=@_; my $j=JSON::PP->new; $o||={}; for (keys %$o){ $j->$_($o->{$_}) } $j->decode($d) }
sub new { my $c=shift; JSON::PP->new(@_) }
sub true { JSON::PP::true() } sub false { JSON::PP::false() }
1;
