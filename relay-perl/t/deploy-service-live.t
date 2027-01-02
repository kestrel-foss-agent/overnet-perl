use strictures 2;

use File::Spec;
use File::Temp qw(tempdir);
use FindBin;
use lib "$FindBin::Bin/lib";
use Overnet::Test::Postgres qw(with_schema);
use IO::Socket::INET;
use IPC::Open3 qw(open3);
use JSON       ();
use Net::Nostr::Key;
use Overnet::Core::Nostr;
use POSIX  qw(WNOHANG);
use Symbol qw(gensym);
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

# Allow bounded waits for the live client on busy CI hosts, particularly under
# coverage instrumentation. Fast responses still complete immediately.
my $relay_timeout_ms = 30_000;

my $relay_service_script = File::Spec->catfile($code_root, 'bin', 'overnet-relay-service.pl');
my $irc_command          = File::Spec->catfile($irc_root,  'bin', 'overnet-irc-server');

sub _relay_restart {
    my ($postgres_dsn, $authority) = @_;
    my $dir         = tempdir(CLEANUP => 1);
    my $port        = _free_port();
    my $health_file = File::Spec->catfile($dir, 'relay-health.json');
    my $log_file    = File::Spec->catfile($dir, 'relay.log');
    my $database    = $postgres_dsn // File::Spec->catfile($dir, 'relay-store.sqlite');
    my $url         = "ws://127.0.0.1:$port";
    my $script =
        $authority ? File::Spec->catfile($code_root, 'bin', 'overnet-authority-relay.pl') : $relay_service_script;
    my @command = (
        $^X,          $script,   '--host',        '127.0.0.1',  '--port',     $port,
        '--database', $database, '--health-file', $health_file, '--log-file', $log_file,
    );

    push @command, '--store-backend', 'postgres' if defined $postgres_dsn;
    push @command, '--relay-url', $url, '--grant-kind', '14142' if $authority;
    my $proc = _spawn_process(@command);
    eval {
        my $health = _wait_for_health($health_file);
        is $health->{listen_port}, $port, 'relay health reports the listening port';
        ok _wait_for_port_ready($port), 'relay port becomes reachable';
        ok -f $log_file,                'relay log file was created';
        ok -f $database,                'selected SQLite path was created' if !defined $postgres_dsn;

        my $object = 'irc:wrapper:#sqlite';
        my $event;
        if ($authority) {
            $event = Net::Nostr::Key->new->create_event(
                kind    => 14142,
                content => q{},
                tags    => [
                    [relay      => $url],
                    [server     => 'irc://service.test/network'],
                    [delegate   => Net::Nostr::Key->new->pubkey_hex],
                    [session    => 'restart-test'],
                    [expires_at => (int(time()) + 600) . q{}],
                ],
            );
        } else {
            $event = Net::Nostr::Key->new->create_event(
                kind => 37_800,
                tags => [
                    [overnet_v   => '0.1.0'],
                    [overnet_et  => 'chat.topic'],
                    [overnet_ot  => 'chat.channel'],
                    [overnet_oid => $object],
                    [v           => '0.1.0'],
                    [t           => 'chat.topic'],
                    [o           => 'chat.channel'],
                    [d           => $object]
                ],
                content =>
                    JSON::encode_json({provenance => {type => 'native'}, body => {text => 'Persistent service'}}),
            );
        }
        my $published = Overnet::Core::Nostr->publish_event(
            relay_url  => $url,
            event      => $event->to_hash,
            timeout_ms => $relay_timeout_ms,
        );
        ok $published->{accepted}, 'service accepts event'
            or diag 'publish result: ' . JSON::encode_json($published);
        _stop_process($proc);
        undef $proc;
        unlink $health_file;
        $proc = _spawn_process(@command);
        _wait_for_health($health_file);
        ok _wait_for_port_ready($port), 'relay port becomes reachable after restart';
        my $events = Overnet::Core::Nostr->query_events(
            relay_url  => $url,
            filters    => [{ids => [$event->id]}],
            timeout_ms => $relay_timeout_ms,
        );
        is [map { $_->{id} } @{$events}], [$event->id], 'exact event survives service wrapper restart';
    };
    my $error = $@;
    _stop_process($proc);
    die $error if $error;
    return;
}

subtest 'relay service wrapper writes health and logs and persists SQLite state' => sub {
    _relay_restart(undef, 0);
};
if ($ENV{OVERNET_TEST_POSTGRES_DSN}) {
    subtest 'relay service wrapper persists PostgreSQL state across restart' => sub {
        with_schema(sub { _relay_restart($_[0], 0) });
    };
    subtest 'authority relay persists PostgreSQL grant across restart' => sub {
        with_schema(sub { _relay_restart($_[0], 1) });
    };
}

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
