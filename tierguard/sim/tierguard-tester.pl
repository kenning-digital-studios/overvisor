#!/usr/bin/perl
# SPDX-License-Identifier: AGPL-3.0-or-later
# Derived from pve-ha-manager 5.2.8 (src/pve-ha-tester, src/test/sim.pl).
# Copyright (C) 2015-2026 Proxmox Server Solutions GmbH <support@proxmox.com>, AGPL-3.0-or-later.
# Modified: extended to run tierguard in the simulator's loop, 2026-12-16.
# TIER-01: pve-ha-manager's own regression simulator (src/pve-ha-tester, PVE::HA::Sim::TestHardware: the real CRM
# (PVE::HA::Manager), LRM (PVE::HA::LRM), node status and fencing code, on simulated hardware) with tierguard in
# the loop. Once per simulator round, for every powered-on node, it gives tierguard (tierguard.py sim-step) what that
# node would read: the CRM's manager_status, its own quorum, the HA resource config, the rules, and the guests and
# nodes with their memory. tierguard's writes are applied to the simulator's service config, which is what
# `ha-manager set <sid> --state stopped --comment …` writes on a real cluster (PVE::HA::Config::update_resources_config
# → ha/resources.cfg; the CRM reads it every round).
#
# Run from pve-ha-manager/src/test (as pve-ha-tester is):
#   perl -I../ <repo>/tierguard/sim/tierguard-tester.pl <scenario dir> <repo>/tierguard/tierguard.py
#
# Scenario extras (besides the simulator's own files): tiers.json {sid: "tier-N"} (the Proxmox tags), and
# node_memory.json {node: bytes} (default 64 GiB). A guest's configured memory is its static_service_stats maxmem.
#
# Review fixes: tierguard talks to this harness over a line protocol (tierguard.py SimBackend, "interactive"), so every
# read it makes sees the simulator as it is at that moment and every write is applied when it is made:
#   tierguard → {"log": line}                          logged at once as <node>/tierguard
#   tierguard → {"req": "snapshot"}                   ← the node's view now (quorum, manager_status, resources, …)
#   tierguard → {"req": "pvesh"}                      ← the same, possibly rounds later (slow_pvesh.json)
#   tierguard → {"req": "write", sid, state, …, digest} ← {"ok": 1} or {"ok": 0, "error": …}: the digest is compared
#                with the SHA-1 of the raw service_config, as `ha-manager set --digest` compares resources.cfg's
#   tierguard → {"done": {...}}                       the poll is over
# slow_pvesh.json: [{"node": N, "from": T, "delay": S}]: the first pvesh call node N makes at or after sim time T is
# answered S seconds later; the CRM and LRMs keep running meanwhile and that copy of tierguard is busy (as on a node,
# where one poll runs at a time). poll_order.json: ["node3", "node2", ...]: the order the copies poll in each round
# (default: sorted), e.g. non-masters first. The manager_status timestamp is shifted by the same offset as "time".

use strict;
use warnings;
use JSON;
use IPC::Open2;
use IO::Handle;
use Digest::SHA qw(sha1_hex);

use lib '.';

use PVE::Tools;
use PVE::HA::Groups;
use PVE::HA::Tools;
use PVE::HA::Sim::TestHardware;
use PVE::HA::Sim::TestEnv;

my ($testdir, $tierguard) = @ARGV;
die "usage: $0 <testdir> <tierguard.py>\n" if !$testdir || !$tierguard;

my $hardware = PVE::HA::Sim::TestHardware->new($testdir);
my $statusdir = $hardware->statusdir();

my $read_json = sub {
    my ($file, $default) = @_;
    return $default if !-f $file;
    return decode_json(PVE::Tools::file_get_contents($file));
};
my $tiers = $read_json->("$testdir/tiers.json", {});
# sim_actions.json: [{"at": <sim seconds>, "cmd": "<simulator command>"}], run at the first round at or after "at" with
# the same sim_hardware_cmd the cmdlist uses. The cmdlist applies a command only every 5 rounds (100 s), too coarse
# for "the node is back within the 60 s fence delay"; the naive-hold control also uses it.
my $timed = $read_json->("$testdir/sim_actions.json", []);
my $node_memory = $read_json->("$testdir/node_memory.json", {});
my $slow_pvesh = $read_json->("$testdir/slow_pvesh.json", []);
my $poll_order = $read_json->("$testdir/poll_order.json", undef);
my $GiB = 1024**3;
my $T0 = 1_765_000_000;

sub snapshot_for {
    my ($node, $time) = @_;

    my ($node_info, $quorate) = $hardware->get_node_info();
    # what the CRM wrote (Sim::Env::read_manager_status reads the same file; pmxcfs ha/manager_status on a cluster)
    my $ms = PVE::HA::Tools::read_json_from_file("$statusdir/manager_status", {});
    $ms->{timestamp} += $T0 if defined($ms->{timestamp}); # the CRM writes sim time; tierguard's clock is $T0 + time
    my $raw_sc = PVE::Tools::file_get_contents("$statusdir/service_config");
    my $sc = decode_json($raw_sc);
    my $stats = $hardware->read_static_service_stats() // {};
    my $cstatus = $hardware->read_hardware_status_nolock();

    my $running = {};
    for my $n (sort keys %$cstatus) {
        my $ss = eval { $hardware->read_service_status($n) } // {};
        $running->{$_} = $n for grep { $ss->{$_} } keys %$ss;
    }

    my @res;
    my $used = {};
    for my $sid (sort keys %$sc) {
        my ($kind, $vmid) = $sid =~ m/^(vm|ct):(\d+)$/ or next;
        my $mem = ($stats->{$sid} // {})->{maxmem} // 4 * $GiB;
        my $on = $sc->{$sid}->{node};
        my $run = defined($running->{$sid}) ? 1 : 0;
        $used->{$on} += $mem if $run;
        push @res, {
            type => $kind eq 'vm' ? 'qemu' : 'lxc', vmid => $vmid + 0, name => "$kind$vmid", node => $on,
            maxmem => $mem, status => $run ? 'running' : 'stopped', tags => $tiers->{$sid} // '',
        };
    }
    for my $n (sort keys %$cstatus) {
        my $up = $node_info->{$n} && $node_info->{$n}->{online};
        push @res, {
            type => 'node', node => $n, status => $up ? 'online' : 'offline',
            maxmem => $node_memory->{$n} // 64 * $GiB, mem => ($used->{$n} // 0) + 1 * $GiB,
        };
    }

    my $ha = {};
    for my $sid (keys %$sc) {
        $ha->{$sid} = { state => $sc->{$sid}->{state} // 'started', comment => $sc->{$sid}->{comment} };
    }
    my $rules = -f "$statusdir/rules_config" ? PVE::Tools::file_get_contents("$statusdir/rules_config") : '';
    my $is_quorate = ($node_info->{$node} && $node_info->{$node}->{online} && $quorate) ? JSON::true : JSON::false;
    my $lrm_modes = {};
    for my $n (sort keys %$cstatus) {
        my $m = $hardware->read_lrm_status($n)->{mode};
        $lrm_modes->{$n} = $m if defined($m);
    }

    return {
        interactive => JSON::true, time => $T0 + $time, quorate => $is_quorate, manager_status => $ms,
        ha_resources => $ha, ha_digest => sha1_hex($raw_sc), rules_cfg => $rules, cluster_resources => \@res,
        lrm_modes => $lrm_modes,
    };
}

# what `ha-manager set` does: update ha/resources.cfg (here: the simulator's service_config), under the digest check
sub apply_write {
    my ($node, $a) = @_;

    my $raw = PVE::Tools::file_get_contents("$statusdir/service_config");
    my $sc = decode_json($raw);
    my $sid = $a->{sid};
    die "tierguard wrote unknown resource $sid\n" if !$sc->{$sid};
    my @what;
    if (defined($a->{state})) {
        push @what, "--state $a->{state}";
    }
    if (defined($a->{comment})) {
        push @what, "--comment '$a->{comment}'";
    }
    push @what, "--delete comment" if $a->{delete_comment};
    if (defined($a->{digest}) && $a->{digest} ne sha1_hex($raw)) {
        # PVE::SectionConfig::assert_if_modified (Config.pm update_resources_config)
        $hardware->log('info', "ha-manager set $sid " . join(' ', @what) . " REFUSED: digest mismatch", "$node/tierguard");
        return { ok => 0, error => "detected modified configuration - file changed by other user? Try again." };
    }
    $sc->{$sid}->{state} = $a->{state} if defined($a->{state});
    $sc->{$sid}->{comment} = $a->{comment} if defined($a->{comment});
    delete $sc->{$sid}->{comment} if $a->{delete_comment};
    PVE::HA::Tools::write_json_to_file("$statusdir/service_config", $sc);
    $hardware->log('info', "ha-manager set $sid " . join(' ', @what), "$node/tierguard");
    return { ok => 1 };
}

my $busy = {}; # node => { pid, in, out, reply_at } while a poll waits for a slow pvesh

# Talk to one copy until it is done (0) or waits for a slow pvesh (1).
sub converse {
    my ($node, $p, $time) = @_;

    while (1) {
        my $line = readline($p->{out});
        die "tierguard sim-step on $node closed its output early\n" if !defined($line);
        my $msg = decode_json($line);
        if (defined($msg->{log})) {
            $hardware->log('info', $msg->{log}, "$node/tierguard");
        } elsif (my $req = $msg->{req}) {
            my $reply;
            if ($req eq 'snapshot') {
                $reply = snapshot_for($node, $time);
            } elsif ($req eq 'pvesh') {
                my ($slow) = grep { !$_->{done} && $_->{node} eq $node && $time >= $_->{from} } @$slow_pvesh;
                if ($slow) {
                    $slow->{done} = 1;
                    $p->{reply_at} = $time + $slow->{delay};
                    $hardware->log('info', "pvesh on $node is slow: answers at about t=$p->{reply_at}", 'sim_actions');
                    return 1;
                }
                $reply = snapshot_for($node, $time);
            } elsif ($req eq 'write') {
                $reply = apply_write($node, $msg);
            } else {
                die "tierguard on $node: unknown request $req\n";
            }
            print { $p->{in} } encode_json($reply) . "\n";
        } elsif ($msg->{done}) {
            close $p->{in};
            waitpid($p->{pid}, 0);
            die "tierguard sim-step failed on $node (exit $?)\n" if $?;
            return 0;
        } else {
            die "tierguard on $node: unexpected line $line";
        }
    }
}

sub tierguard_round {
    my ($time) = @_;

    for my $a (@$timed) {
        next if $a->{done} || $time < $a->{at};
        $a->{done} = 1;
        $hardware->sim_hardware_cmd($a->{cmd}, 'sim_actions');
    }

    my $cstatus = $hardware->read_hardware_status_nolock();
    my @order = $poll_order ? (@$poll_order) : (sort keys %$cstatus);
    for my $node (@order) {
        next if !$cstatus->{$node};
        if (my $p = $busy->{$node}) { # a poll waiting for its slow pvesh
            if (($cstatus->{$node}->{power} // 'off') ne 'on') { # the node died meanwhile: so did its tierguard
                kill 'KILL', $p->{pid};
                waitpid($p->{pid}, 0);
                delete $busy->{$node};
                next;
            }
            next if $time < $p->{reply_at};
            $hardware->log('info', "pvesh on $node answers now", 'sim_actions');
            print { $p->{in} } encode_json(snapshot_for($node, $time)) . "\n";
            delete $busy->{$node} if !converse($node, $p, $time);
            next;
        }
        next if ($cstatus->{$node}->{power} // 'off') ne 'on'; # a powered-off node runs nothing

        my $snap = snapshot_for($node, $time);
        my $dir = "$statusdir/tierguard-$node";
        mkdir $dir if !-d $dir;
        my $pid = open2(my $out, my $in, 'python3', $tierguard, 'sim-step', '--node', $node, '--state-dir', $dir);
        $in->autoflush(1);
        print $in encode_json($snap) . "\n";
        my $p = { pid => $pid, in => $in, out => $out };
        $busy->{$node} = $p if converse($node, $p, $time);
    }
}

# Once per simulator round: TestHardware::run calls every env's loop_start_hook after a round.
my $orig_hook = \&PVE::HA::Sim::TestEnv::loop_start_hook;
my $last_round = -1;
{
    no warnings 'redefine';
    *PVE::HA::Sim::TestEnv::loop_start_hook = sub {
        my ($self, @rest) = @_;
        my $r = $orig_hook->($self, @rest);
        my $t = $hardware->get_time();
        if ($t != $last_round) {
            $last_round = $t;
            tierguard_round($t);
        }
        return $r;
    };
}

$SIG{'__WARN__'} = sub {
    my $err = $@;
    my $message = $_[0];
    chomp $message;
    $hardware->log('warn', $message, 'perl');
    $@ = $err;
};

$hardware->log('info', "starting simulation (with tierguard)");
eval { $hardware->run(); };
if (my $err = $@) {
    $hardware->log('err', "exit simulation - $err ");
} else {
    $hardware->log('info', "exit simulation - done");
}
for my $node (sort keys %$busy) { # polls still waiting for a slow pvesh when the simulation ends
    kill 'KILL', $busy->{$node}->{pid};
    waitpid($busy->{$node}->{pid}, 0);
}
exit(0);
