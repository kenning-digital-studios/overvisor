# SPDX-License-Identifier: AGPL-3.0-or-later
package Linux::Inotify2;
# STUB: constants only so PVE::INotify compiles; creating a watcher dies.
use Exporter 'import';
my %c=(IN_ACCESS=>1,IN_MODIFY=>2,IN_ATTRIB=>4,IN_CLOSE_WRITE=>8,IN_CLOSE_NOWRITE=>16,IN_OPEN=>32,IN_MOVED_FROM=>64,IN_MOVED_TO=>128,IN_CREATE=>256,IN_DELETE=>512,IN_DELETE_SELF=>1024,IN_MOVE_SELF=>2048,IN_ALL_EVENTS=>4095,IN_ONESHOT=>0x80000000,IN_ONLYDIR=>0x01000000,IN_DONT_FOLLOW=>0x02000000,IN_MASK_ADD=>0x20000000,IN_CLOSE=>24,IN_MOVE=>192);
for my $n (keys %c){ my $v=$c{$n}; no strict 'refs'; *{$n}=sub(){$v} } our @EXPORT=keys %c;
sub new { die "STUB called: Linux::Inotify2::new\n" }
1;
