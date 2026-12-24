# SPDX-License-Identifier: AGPL-3.0-or-later
package URI::Escape;
# Replacement for liburi-perl's URI::Escape (RFC 3986 unreserved set, same defaults as the CPAN module).
use strict; use warnings; use Exporter 'import';
our @EXPORT = qw(uri_escape uri_unescape uri_escape_utf8); our @EXPORT_OK = @EXPORT;
sub uri_escape { my ($s, $u) = @_; return undef if !defined $s; $u //= 'A-Za-z0-9\-\._~';
  $s =~ s/([^$u])/sprintf('%%%02X', ord($1))/ge; return $s }
sub uri_escape_utf8 { my ($s,@r)=@_; utf8::encode($s) if defined $s; uri_escape($s,@r) }
sub uri_unescape { my $s = shift; $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge if defined $s; $s }
1;
