# SPDX-License-Identifier: AGPL-3.0-or-later
package HTTP::Status;
# Minimal pure-perl replacement (constants only) for libhttp-message-perl's HTTP::Status.
use strict; use warnings; use Exporter 'import';
my %c = (HTTP_OK=>200,HTTP_BAD_REQUEST=>400,HTTP_UNAUTHORIZED=>401,HTTP_FORBIDDEN=>403,HTTP_NOT_FOUND=>404,
 HTTP_METHOD_NOT_ALLOWED=>405,HTTP_NOT_IMPLEMENTED=>501,HTTP_INTERNAL_SERVER_ERROR=>500,HTTP_SERVICE_UNAVAILABLE=>503,
 HTTP_CONFLICT=>409,HTTP_UNSUPPORTED_MEDIA_TYPE=>415,HTTP_GATEWAY_TIMEOUT=>504,HTTP_REQUEST_ENTITY_TOO_LARGE=>413);
for my $n (keys %c){ no strict 'refs'; my $v=$c{$n}; *{$n}=sub(){$v} }
our @EXPORT_OK=(keys %c, 'status_message'); our %EXPORT_TAGS=(constants=>[keys %c]); our @EXPORT=(keys %c);
sub status_message { "status $_[0]" }
1;
