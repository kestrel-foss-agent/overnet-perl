use strictures 2;

use AnyEvent;
use AnyEvent::WebSocket::Client;
use Net::Nostr::Key;
use File::Spec;
use File::Temp qw(tempdir);
use FindBin;
use IO::Socket::INET;
use IPC::Open3 qw(open3);
use JSON       ();
use POSIX      qw(WNOHANG);
use Symbol     qw(gensym);
use Test2::V0;
use Time::HiRes qw(sleep time);

sub _free_port {
    my $sock = IO::Socket::INET->new(
        Listen    => 1,
        LocalAddr => '127.0.0.1',
        LocalPort => 0,
        Proto     => 'tcp',
        ReuseAddr => 1,
    ) or die "Can't allocate free TCP port: $!";

    my $port = $sock->sockport;
    close $sock;
    return $port;
}

sub _spawn_process {
    my (@command) = @_;
    my $stderr    = gensym();
    my $pid       = open3(my $stdin, my $stdout, $stderr, @command,);
    close $stdin;
    return {
        pid    => $pid,
        stdout => $stdout,
        stderr => $stderr,
    };
}

sub _stop_process {
    my ($proc) = @_;
    return unless $proc && $proc->{pid};

    kill 'TERM', $proc->{pid};
    my $deadline = time() + 5;
    while (time() < $deadline) {
        my $reaped = waitpid($proc->{pid}, WNOHANG);
        last if $reaped == $proc->{pid};
        sleep 0.05;
    }

    if (waitpid($proc->{pid}, WNOHANG) == 0) {
        kill 'KILL', $proc->{pid};
        waitpid($proc->{pid}, 0);
    }

    close $proc->{stdout} if $proc->{stdout};
    close $proc->{stderr} if $proc->{stderr};
    return;
}

sub _wait_for_health {
    my ($path) = @_;
    my $deadline = time() + 10;

    while (time() < $deadline) {
        if (-f $path && -s $path) {
            open my $fh, '<', $path
                or die "Can't open $path: $!";
            local $/ = undef;
            my $raw = <$fh>;
            close $fh;
            my $decoded = eval { JSON::decode_json($raw) };
            return $decoded if ref($decoded) eq 'HASH' && ($decoded->{status} || '') eq 'ready';
        }
        sleep 0.05;
    }

    die "Timed out waiting for ready health at $path\n";
}

sub _wait_for_port_ready {
    my ($port) = @_;
    my $deadline = time() + 5;

    while (time() < $deadline) {
        my $sock = IO::Socket::INET->new(
            PeerHost => '127.0.0.1',
            PeerPort => $port,
            Proto    => 'tcp',
            Timeout  => 1,
        );
        if ($sock) {
            close $sock;
            return 1;
        }
        sleep 0.05;
    }

    return 0;
}

my $code_root    = File::Spec->catdir($FindBin::Bin, '..');
my $project_root = File::Spec->catdir($code_root,    '..');
my $irc_root     = File::Spec->catdir($project_root, 'irc-server');
$irc_root = File::Spec->catdir($project_root, '..', 'irc-server')
    if !-f File::Spec->catfile($irc_root, 'bin', 'overnet-irc-server');

my $relay_service_script = File::Spec->catfile($code_root, 'bin', 'overnet-relay-service.pl');
my $irc_command          = File::Spec->catfile($irc_root,  'bin', 'overnet-irc-server');

# Exercise both CLI paths through real frames. Sharing the wire boundary
# must not turn the generic relay into a host or extend a role across groups.
sub _check_publications {
    my ($port, $hosted) = @_;
    my $url = "ws://127.0.0.1:$port";
    my ($user, $delegate) = (Net::Nostr::Key->new, Net::Nostr::Key->new);
    my $note  = $user->create_event(kind => 1, tags => [], content => 'ordinary');
    my $grant = $user->create_event(
        kind    => 14142,
        content => q{},
        tags    => [
            [relay      => $url],
            [server     => 'irc://service.test/network'],
            [session    => 'test'],
            [delegate   => $delegate->pubkey_hex],
            [expires_at => q{} . (int(time) + 300)],
        ]
    );
    my $control = $delegate->create_event(
        kind    => 9000,
        content => q{},
        tags    => [
            [h                 => 'test-group'],
            [overnet_actor     => $user->pubkey_hex],
            [overnet_authority => $grant->id],
            [overnet_sequence  => '1'],
            [p                 => $user->pubkey_hex, 'irc.operator'],
        ]
    );
    my $edit = sub {
        my ($group, $sequence) = @_;
        return $delegate->create_event(
            kind    => 9002,
            content => q{},
            tags    => [
                [h                 => $group],
                [overnet_actor     => $user->pubkey_hex],
                [overnet_authority => $grant->id],
                [overnet_sequence  => $sequence],
                ['closed'],
            ]
        );
    };
    my $allowed = $edit->('test-group',  '2');
    my $denied  = $edit->('other-group', '3');

    # Each frame would otherwise be a complete event. Wait for a reply
    # before sending a control that depends on the previous admission.
    my $ambiguous = JSON::encode_json($grant->to_hash);
    $ambiguous =~ s/\A\{/{"kind":14142,/;
    my @frames = (
        qq{["EVENT",$ambiguous]},
        JSON::encode_json(['EVENT', {%{$grant->to_hash}, sig => '0' x 128}]),
        map { JSON::encode_json(['EVENT', $_->to_hash]) } ($note, $grant, $control, $control, $allowed, $denied)
    );
    push @frames, '["REQ","readback",{"kinds":[1,14142,9000,9002]}]';

    my $client = AnyEvent::WebSocket::Client->new(timeout => 15);
    my $conn   = $client->connect($url)->recv;
    my $done   = AnyEvent->condvar;
    my $timer  = AnyEvent->timer(after => 15, cb => sub { $done->send(0) });
    my (@replies, @notices, @ids);
    $conn->on(
        each_message => sub {
            my ($socket, $message) = @_;
            my $frame = JSON::decode_json($message->body);
            if ($frame->[0] eq 'OK') {
                push @replies, [$frame->[1], $frame->[2] ? 1 : 0];
                $socket->send(shift @frames);
            } elsif ($frame->[0] eq 'NOTICE') {
                push @notices, $frame->[1];
                $socket->send(shift @frames);
            } elsif ($frame->[0] eq 'EVENT') {
                push @ids, $frame->[2]{id};
            } elsif ($frame->[0] eq 'EOSE') {
                $done->send(1);
            }
        }
    );
    $conn->send(shift @frames);
    ok $done->recv, 'query finished after all publications';
    $conn->close;
    is scalar @notices, 1, 'one malformed frame';
    like $notices[0], qr/^invalid: malformed/, 'duplicate JSON members rejected before dispatch';
    my $expected_replies = [
        [$grant->id,   0],
        [$note->id,    $hosted],
        [$grant->id,   $hosted],
        [$control->id, $hosted],
        [$control->id, $hosted],
        [$allowed->id, $hosted],
        [$denied->id,  0],
    ];
    is \@replies, $expected_replies, 'only the hosted path accepts the grant and applies it within the managed group';
    my @expected = $hosted ? ($note->id, $grant->id, $control->id, $allowed->id) : ();
    is [sort @ids], [sort @expected], 'readback contains each accepted ID exactly once';
}

for my $script (qw(overnet-relay.pl overnet-authority-relay.pl)) {
    subtest "$script validates original frames and applies its own publication policy" => sub {
        my $dir    = tempdir(CLEANUP => 1);
        my $port   = _free_port();
        my $health = File::Spec->catfile($dir, 'health.json');
        my $proc   = _spawn_process($^X, File::Spec->catfile($code_root, 'bin', $script),
            '--host', '127.0.0.1', '--port', $port, '--health-file', $health,);
        eval {
            _wait_for_health($health);
            _check_publications($port, $script eq 'overnet-authority-relay.pl' ? 1 : 0);
        };
        my $error = $@;
        _stop_process($proc);
        die $error if $error;
    };
}

subtest 'relay service wrapper writes health and logs' => sub {
    my $dir         = tempdir(CLEANUP => 1);
    my $port        = _free_port();
    my $health_file = File::Spec->catfile($dir, 'relay-health.json');
    my $log_file    = File::Spec->catfile($dir, 'relay.log');
    my $store_file  = File::Spec->catfile($dir, 'relay-store.json');

    my $proc = _spawn_process(
        $^X,             $relay_service_script, '--host',       '127.0.0.1',
        '--port',        $port,                 '--store-file', $store_file,
        '--health-file', $health_file,          '--log-file',   $log_file,
    );

    eval {
        my $health = _wait_for_health($health_file);
        is $health->{listen_port}, $port, 'relay health reports the listening port';
        ok _wait_for_port_ready($port), 'relay port becomes reachable';
        ok -f $log_file,                'relay log file was created';
    };
    my $error = $@;
    _stop_process($proc);
    die $error if $error;
};

subtest 'IRC service wrapper writes health logs and TLS material' => sub {
    my $dir                  = tempdir(CLEANUP => 1);
    my $port                 = _free_port();
    my $health_file          = File::Spec->catfile($dir, 'irc-health.json');
    my $log_file             = File::Spec->catfile($dir, 'irc.log');
    my $signing_key_file     = File::Spec->catfile($dir, 'signing-key.pem');
    my $tls_cert_chain_file  = File::Spec->catfile($dir, 'tls-cert.pem');
    my $tls_private_key_file = File::Spec->catfile($dir, 'tls-key.pem');

    my $proc = _spawn_process(
        $^X,                      $irc_command,          'service',               '--adapter-id',
        'irc.deploy.test',        '--network',           'deploynet',             '--listen-host',
        '127.0.0.1',              '--listen-port',       $port,                   '--server-name',
        'irc.deploy.test',        '--signing-key-file',  $signing_key_file,       '--group-host',
        'groups.deploy.test',     '--tls',               '--tls-cert-chain-file', $tls_cert_chain_file,
        '--tls-private-key-file', $tls_private_key_file, '--health-file',         $health_file,
        '--log-file',             $log_file,
    );

    eval {
        my $health = _wait_for_health($health_file);
        is $health->{details}{listen_port}, $port, 'IRC health reports the listening port';
        ok _wait_for_port_ready($port), 'IRC port becomes reachable';
        ok -f $log_file,                'IRC log file was created';
        ok -f $signing_key_file,        'IRC service created a signing key';
        ok -f $tls_cert_chain_file,     'IRC service created a TLS cert';
        ok -f $tls_private_key_file,    'IRC service created a TLS key';
    };
    my $error = $@;
    _stop_process($proc);
    die $error if $error;
};

done_testing;
