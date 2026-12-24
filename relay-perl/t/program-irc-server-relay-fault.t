use strictures 2;
use File::Spec;
use FindBin;
use constant IRC_SERVER_ROOT => -f File::Spec->catfile($FindBin::Bin, '..', '..', 'irc-server', 'Makefile.PL')
    ? File::Spec->catdir($FindBin::Bin, '..', '..', 'irc-server')
    : File::Spec->catdir($FindBin::Bin, '..', '..', '..', 'irc-server');
use AnyEvent;
use Test2::V0;
use JSON       ();
use File::Temp qw(tempdir);
use IO::Select;
use IO::Socket::INET;
use IPC::Open3   qw(open3);
use MIME::Base64 qw(encode_base64);
use POSIX        qw(WNOHANG);
use Symbol       qw(gensym);
use Time::HiRes  qw(sleep time);

use Net::Nostr::Client;
use Net::Nostr::Event;
use Net::Nostr::Group;
use Net::Nostr::Key;
use Overnet::Program::Host;
use Overnet::Program::Runtime;

my $program_path               = File::Spec->catfile(IRC_SERVER_ROOT, 'bin', 'overnet-irc-server');
my $irc_lib                    = File::Spec->catdir($FindBin::Bin, '..', '..', 'adapter-irc-perl', 'lib');
my $authoritative_relay_script = File::Spec->catfile($FindBin::Bin, 'authoritative-nip29-relay.pl');
my $relay_backup_script        = File::Spec->catfile($FindBin::Bin, '..', 'bin', 'overnet-relay-backup.pl');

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

sub _spawn_authoritative_nip29_relay {
    my (%args) = @_;
    my $stderr = gensym();
    my $pid    = open3(
        my $stdin,                   my $stdout,
        $stderr,                     $^X,
        $authoritative_relay_script, '--host',
        '127.0.0.1',                 '--port',
        $args{port},                 '--relay-url',
        $args{relay_url},            '--grant-kind',
        14142, (defined $args{store_file} ? ('--store-file', $args{store_file}) : ()),
        (map { ('--snapshot-pubkey', $_) } @{$args{snapshot_pubkeys} || []}),
    );

    close $stdin;
    return {
        pid       => $pid,
        stdout    => $stdout,
        stderr    => $stderr,
        relay_url => $args{relay_url},
    };
}

sub _stop_authoritative_nip29_relay {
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

sub _wait_for_authoritative_nip29_relay_ready {
    my ($relay_url) = @_;
    my $deadline = time() + 5;

    while (time() < $deadline) {
        my $ok = eval {
            my $client = Net::Nostr::Client->new;
            $client->connect($relay_url);
            $client->disconnect;
            1;
        };
        return 1 if $ok;
        sleep 0.05;
    }

    die "authoritative NIP-29 relay did not become ready at $relay_url\n";
}

sub _publish_nostr_event_to_relay {
    my (%args) = @_;
    my $client = Net::Nostr::Client->new;
    my $event  = $args{event};
    my $wire   = Net::Nostr::Event->from_wire($event);
    my $cv     = AnyEvent->condvar;

    $client->on(
        ok => sub {
            my ($event_id, $accepted, $message) = @_;
            return unless $event_id eq $wire->id;
            $cv->send(
                {
                    accepted => $accepted ? 1 : 0,
                    message  => $message,
                }
            );
        }
    );

    $client->connect($args{relay_url});
    $client->publish($wire);
    my $result = $cv->recv;
    $client->disconnect;
    return $result;
}

sub _run_relay_backup {
    my (%args) = @_;
    my $stderr = gensym();
    my $pid    = open3(
        undef,                my $stdout,            $stderr,                  $^X,
        $relay_backup_script, '--source-store-file', $args{source_store_file}, '--backup-file',
        $args{backup_file},
    );

    my $stdout_text = do { local $/ = undef; <$stdout> };
    my $stderr_text = do { local $/ = undef; <$stderr> };
    close $stdout;
    close $stderr;
    waitpid($pid, 0);

    return {
        exit_code => $? >> 8,
        stdout    => $stdout_text,
        stderr    => $stderr_text,
    };
}

sub _wait_for_ready_details {
    my ($host) = @_;

    my $ready = $host->pump_until(
        timeout_ms => 1_000,
        condition  => sub {
            my ($current_host) = @_;
            for my $notification (@{$current_host->observed_notifications}) {
                next unless ($notification->{method}         || '') eq 'program.health';
                next unless ($notification->{params}{status} || '') eq 'ready';
                next unless ref($notification->{params}{details}) eq 'HASH';
                return 1 if defined $notification->{params}{details}{listen_port};
            }
            return 0;
        },
    );
    return unless $ready;

    for my $notification (@{$host->observed_notifications}) {
        next unless ($notification->{method}         || '') eq 'program.health';
        next unless ($notification->{params}{status} || '') eq 'ready';
        next unless ref($notification->{params}{details}) eq 'HASH';
        return $notification->{params}{details};
    }

    return;
}

sub _connect_irc_client {
    my ($port) = @_;

    my $socket = IO::Socket::INET->new(
        PeerHost => '127.0.0.1',
        PeerPort => $port,
        Proto    => 'tcp',
        Timeout  => 1,
    ) or die "Can't connect fake IRC client to 127.0.0.1:$port: $!";

    binmode($socket, ':raw');
    $socket->autoflush(1);
    return {
        socket      => $socket,
        read_buffer => '',
    };
}

sub _read_client_line {
    my ($client, $timeout_ms) = @_;
    my (undef, $caller_file, $caller_line) = caller;

    while ($client->{read_buffer} !~ /\n/mx) {
        my $selector = IO::Select->new($client->{socket});
        my @ready    = $selector->can_read($timeout_ms / 1000);
        die "Timed out waiting for IRC client line at $caller_file line $caller_line\n"
            unless @ready;

        my $bytes = sysread($client->{socket}, my $chunk, 4096);
        die "IRC client disconnected before sending a line at $caller_file line $caller_line\n"
            unless defined $bytes && $bytes > 0;
        $client->{read_buffer} .= $chunk;
    }

    $client->{read_buffer} =~ s/\A([^\n]*\n)//mx;
    my $line = $1;
    $line =~ s/\r?\n\z//mx;
    return $line;
}

sub _read_client_line_optional {
    my ($client, $timeout_ms) = @_;
    my (undef, $caller_file, $caller_line) = caller;

    while ($client->{read_buffer} !~ /\n/mx) {
        my $selector = IO::Select->new($client->{socket});
        my @ready    = $selector->can_read($timeout_ms / 1000);
        return unless @ready;

        my $bytes = sysread($client->{socket}, my $chunk, 4096);
        die "IRC client disconnected unexpectedly at $caller_file line $caller_line\n"
            unless defined $bytes && $bytes > 0;
        $client->{read_buffer} .= $chunk;
    }

    $client->{read_buffer} =~ s/\A([^\n]*\n)//mx;
    my $line = $1;
    $line =~ s/\r?\n\z//mx;
    return $line;
}

sub _write_client_line {
    my ($client, $line) = @_;

    my $payload = $line . "\r\n";
    my $offset  = 0;
    while ($offset < length $payload) {
        my $written = syswrite($client->{socket}, $payload, length($payload) - $offset, $offset);
        die "Failed to write fake IRC client line: $!\n"
            unless defined $written;
        $offset += $written;
    }
    return;
}

sub _assert_registration_prelude {
    my (%args) = @_;

    is [
        _read_client_line($args{client}, $args{timeout_ms}),
        _read_client_line($args{client}, $args{timeout_ms}),
        _read_client_line($args{client}, $args{timeout_ms}),
        ],
        [
        sprintf(':%s 001 %s :Welcome to Overnet IRC', $args{server_name}, $args{nick}),
        sprintf(
            ':%s 005 %s CASEMAPPING=rfc1459 CHANTYPES=#& NETWORK=%s :are supported by this server',
            $args{server_name}, $args{nick}, $args{network}
        ),
        sprintf(':%s 422 %s :MOTD File is missing', $args{server_name}, $args{nick}),
        ],
        "$args{nick} receives the minimal registration prelude";
    return;
}

sub _pump_hosts_until {
    my (%args)          = @_;
    my $hosts           = $args{hosts}           || [];
    my $timeout_ms      = $args{timeout_ms}      || 1_000;
    my $pump_timeout_ms = $args{pump_timeout_ms} || 50;
    my $condition       = $args{condition}       || sub {0};
    my $deadline        = time() + ($timeout_ms / 1000);

    while (time() < $deadline) {
        for my $host (@{$hosts}) {
            $host->pump(timeout_ms => $pump_timeout_ms);
        }
        return 1 if $condition->();
        sleep 0.05;
    }

    return 0;
}

sub _pump_hosts_until_client_lines {
    my (%args) = @_;
    my $client = $args{client} || return;
    my $count  = $args{count}  || 1;
    my @lines;

    my $ok = _pump_hosts_until(
        hosts           => $args{hosts} || [],
        timeout_ms      => $args{timeout_ms},
        pump_timeout_ms => $args{pump_timeout_ms},
        condition       => sub {
            while (@lines < $count) {
                my $line = _read_client_line_optional($client, 10);
                last unless defined $line;
                push @lines, $line;
            }
            return @lines >= $count;
        },
    );

    return unless $ok;
    return \@lines;
}

sub _authoritative_auth_scope {
    my (%args) = @_;
    return sprintf('irc://%s/%s', $args{server_name}, $args{network});
}

sub _build_authoritative_auth_payload {
    my (%args) = @_;
    my $event = $args{key}->create_event(
        kind       => 22242,
        created_at => 1_744_301_000,
        content    => '',
        tags       => [['relay', $args{scope}], ['challenge', $args{challenge}],],
    );
    return encode_base64(JSON::encode_json($event->to_hash), '');
}

sub _build_authoritative_delegate_payload {
    my (%args) = @_;
    my $event = $args{key}->create_event(
        kind       => 14142,
        created_at => 1_744_301_100,
        content    => '',
        tags       => [
            ['relay',      $args{relay_url}],
            ['server',     $args{scope}],
            ['delegate',   $args{delegate_pubkey}],
            ['session',    $args{session_id}],
            ['expires_at', q{} . $args{expires_at}],
            (defined($args{nick}) ? (['nick', $args{nick}]) : ()),
        ],
    );
    return encode_base64(JSON::encode_json($event->to_hash), '');
}

subtest 'IRC server survives live authoritative relay restart without replaying duplicate client bootstrap' => sub {
    my $network                      = 'irc.authority.relay.restart.test';
    my $channel                      = '#ops';
    my $group_host                   = 'groups.example.test';
    my $group_id                     = 'ops';
    my $relay_host_pump_ms           = 200;
    my $relay_propagation_timeout_ms = 5_000;
    my $relay_port                   = _free_port();
    my $relay_url                    = "ws://127.0.0.1:$relay_port";
    my $server_name                  = 'overnet-restart.irc.local';
    my $alice_key                    = Net::Nostr::Key->new;
    my $alice_pubkey                 = $alice_key->pubkey_hex;
    my $seed_key                     = Net::Nostr::Key->new;

    my $relay = _spawn_authoritative_nip29_relay(
        port             => $relay_port,
        relay_url        => $relay_url,
        snapshot_pubkeys => [$seed_key->pubkey_hex],
    );
    _wait_for_authoritative_nip29_relay_ready($relay_url);

    my $sign_group_event = sub {
        my ($event) = @_;
        return $seed_key->create_event(
            kind       => $event->{kind},
            created_at => $event->{created_at},
            content    => $event->{content},
            tags       => $event->{tags},
        )->to_hash;
    };

    my $metadata_before = Net::Nostr::Group->metadata(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_000,
        closed     => 1,
    )->to_hash;
    push @{$metadata_before->{tags}}, ['topic', 'Before restart'];
    my $admins_before = Net::Nostr::Group->admins(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_001,
        members    => [
            {
                pubkey => $alice_pubkey,
                roles  => ['irc.operator'],
            },
        ],
    )->to_hash;
    my $members_before = Net::Nostr::Group->members(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_002,
        members    => [$alice_pubkey],
    )->to_hash;
    my $roles_before = Net::Nostr::Group->roles(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_003,
        roles      => [{name => 'irc.operator'}, {name => 'irc.voice'},],
    )->to_hash;

    my @seed_events =
        map { $sign_group_event->($_) } ($metadata_before, $admins_before, $members_before, $roles_before,);

    for my $event (@seed_events) {
        my $published = _publish_nostr_event_to_relay(
            relay_url => $relay_url,
            event     => $event,
        );
        ok $published->{accepted}, 'relay accepts the pre-restart authoritative seed event';
    }

    my $tmpdir      = tempdir(CLEANUP => 1);
    my $key_path    = File::Spec->catfile($tmpdir, 'irc-server-authority-relay-restart-key.pem');
    my $signing_key = Net::Nostr::Key->new;
    $signing_key->save_privkey($key_path);

    my $runtime = Overnet::Program::Runtime->new(
        config => {
            adapter_id       => 'irc.authoritative.relay.restart',
            network          => $network,
            listen_host      => '127.0.0.1',
            listen_port      => 0,
            server_name      => $server_name,
            signing_key_file => $key_path,
            adapter_config   => {
                snapshot_pubkeys  => [$seed_key->pubkey_hex],
                network           => $network,
                authority_profile => 'nip29',
                group_host        => $group_host,
                channel_groups    => {
                    $channel => $group_id,
                },
            },
            authority_relay => {
                url              => $relay_url,
                poll_interval_ms => 50,
            },
        },
    );
    ok $runtime->register_adapter_definition(
        adapter_id => 'irc.authoritative.relay.restart',
        definition => {
            kind             => 'class',
            class            => 'Overnet::Adapter::IRC',
            lib_dirs         => [$irc_lib],
            constructor_args => {},
        },
        ),
        'runtime can register the real authoritative IRC adapter for relay-restart coverage';

    my $host = Overnet::Program::Host->new(
        command     => [$^X, $program_path, q{server}],
        runtime     => $runtime,
        program_id  => 'overnet.program.irc_server',
        permissions => [
            'adapters.use',                 'events.append',
            'events.read',                  'nostr.read',
            'nostr.write',                  'subscriptions.read',
            'overnet.emit_event',           'overnet.emit_state',
            'overnet.emit_private_message', 'overnet.emit_capabilities',
        ],
        services => {
            'adapters.open_session'            => {},
            'adapters.map_input'               => {},
            'adapters.derive'                  => {},
            'adapters.close_session'           => {},
            'events.append'                    => {},
            'events.read'                      => {},
            'nostr.publish_event'              => {},
            'nostr.query_events'               => {},
            'nostr.open_subscription'          => {},
            'nostr.read_subscription_snapshot' => {},
            'nostr.close_subscription'         => {},
            'subscriptions.open'               => {},
            'subscriptions.close'              => {},
            'overnet.emit_event'               => {},
            'overnet.emit_state'               => {},
            'overnet.emit_private_message'     => {},
            'overnet.emit_capabilities'        => {},
        },
        startup_timeout_ms  => 1_000,
        shutdown_timeout_ms => 1_000,
    );

    $host->start;
    is $host->current_state, 'ready', 'relay-restart authoritative server reaches ready state';
    my $ready = _wait_for_ready_details($host);
    ok $ready, 'relay-restart authoritative server publishes ready health details';

    my $alice = _connect_irc_client($ready->{listen_port});
    _write_client_line($alice, 'NICK alice');
    _write_client_line($alice, 'USER alice 0 * :Alice Relay Restart');
    _assert_registration_prelude(
        client      => $alice,
        nick        => 'alice',
        network     => $network,
        server_name => $server_name,
        timeout_ms  => 3_000,
    );

    _write_client_line($alice, 'OVERNETAUTH CHALLENGE');
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-restart authoritative server pumps the auth challenge request';
    my $challenge_line = _read_client_line($alice, 1_000);
    like $challenge_line, qr/\A:\Q$server_name\E\ NOTICE\ alice\ :OVERNETAUTH\ CHALLENGE\ [0-9a-f]{64}\z/mx,
        'alice receives an authoritative auth challenge for relay-restart coverage';
    $challenge_line =~ /([0-9a-f]{64})\z/mx;
    my $challenge = $1;
    _write_client_line(
        $alice,
        'OVERNETAUTH AUTH '
            . _build_authoritative_auth_payload(
            key       => $alice_key,
            challenge => $challenge,
            scope     => _authoritative_auth_scope(
                server_name => $server_name,
                network     => $network,
            ),
            )
    );
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-restart authoritative server pumps the auth response';
    is _read_client_line($alice, 1_000), ":$server_name NOTICE alice :OVERNETAUTH AUTH $alice_pubkey",
        'alice authenticates her authoritative pubkey for relay-restart coverage';

    _write_client_line($alice, 'OVERNETAUTH DELEGATE');
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-restart authoritative server pumps the delegation parameter request';
    my $delegate_line = _read_client_line($alice, 3_000);
    like $delegate_line,
qr/\A:\Q$server_name\E\ NOTICE\ alice\ :OVERNETAUTH\ DELEGATE\ ([0-9a-f]{64})\ ([0-9a-f]{64})\ \Q$relay_url\E\ (\d+)\z/mx,
        'alice receives relay-backed delegation parameters for restart coverage';
    my ($delegate_pubkey, $session_id, $expires_at) =
        $delegate_line =~ /([0-9a-f]{64})\ ([0-9a-f]{64})\ \Q$relay_url\E\ (\d+)\z/mx;
    _write_client_line(
        $alice,
        'OVERNETAUTH DELEGATE '
            . _build_authoritative_delegate_payload(
            key       => $alice_key,
            relay_url => $relay_url,
            scope     => _authoritative_auth_scope(
                server_name => $server_name,
                network     => $network,
            ),
            delegate_pubkey => $delegate_pubkey,
            session_id      => $session_id,
            expires_at      => $expires_at,
            nick            => 'alice',
            )
    );
    my $delegate_ack = _pump_hosts_until_client_lines(
        hosts           => [$host],
        client          => $alice,
        count           => 1,
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
    );
    ok $delegate_ack, 'relay-restart authoritative server emits the delegation acknowledgement';
    is $delegate_ack->[0], ":$server_name NOTICE alice :OVERNETAUTH DELEGATE",
        'alice establishes a relay-backed delegation before joining';

    _write_client_line($alice, "JOIN $channel");
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0, 'relay-restart authoritative server pumps the initial JOIN';
    my $join_bootstrap = _pump_hosts_until_client_lines(
        hosts           => [$host],
        client          => $alice,
        count           => 4,
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
    );
    ok $join_bootstrap, 'joined client receives the initial authoritative bootstrap';
    is $join_bootstrap,
        [
        ":alice JOIN $channel",
        ":$server_name TOPIC $channel :Before restart",
        ":$server_name 353 alice = $channel :\@alice",
        ":$server_name 366 alice $channel :End of /NAMES list.",
        ],
        'initial authoritative JOIN bootstrap includes the seeded topic';

    _stop_authoritative_nip29_relay($relay);

    _write_client_line($alice, "TOPIC $channel");
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-restart authoritative server pumps a TOPIC query while the relay is down';
    is _read_client_line($alice, 3_000), ":$server_name 332 alice $channel :Before restart",
        'joined client still sees the cached authoritative topic while the relay is down';

    $relay = _spawn_authoritative_nip29_relay(
        port             => $relay_port,
        relay_url        => $relay_url,
        snapshot_pubkeys => [$seed_key->pubkey_hex],
    );
    _wait_for_authoritative_nip29_relay_ready($relay_url);

    my $metadata_after = Net::Nostr::Group->metadata(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_004,
        closed     => 1,
    )->to_hash;
    push @{$metadata_after->{tags}}, ['topic', 'After restart'];
    $metadata_after = $sign_group_event->($metadata_after);

    for my $event (@seed_events) {
        my $published = _publish_nostr_event_to_relay(
            relay_url => $relay_url,
            event     => $event,
        );
        ok $published->{accepted}, 'restarted relay accepts replay of the pre-restart authoritative seed event';
    }
    my $published = _publish_nostr_event_to_relay(
        relay_url => $relay_url,
        event     => $metadata_after,
    );
    ok $published->{accepted}, 'restarted relay accepts new authoritative metadata after replay';

    my @replay_lines;
    for (1 .. 8) {
        $host->pump(timeout_ms => $relay_host_pump_ms);
        while (defined(my $line = _read_client_line_optional($alice, 20))) {
            push @replay_lines, $line;
        }
        sleep 0.05;
    }
    ok !grep { $_ eq ":alice JOIN $channel" } @replay_lines,
        'replayed authoritative relay history does not duplicate the client JOIN bootstrap';

    _write_client_line($alice, "TOPIC $channel");
    ok _pump_hosts_until(
        hosts           => [$host],
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
        condition       => sub {
            my $line = _read_client_line_optional($alice, 50);
            return defined($line) && $line eq ":$server_name 332 alice $channel :After restart" ? 1 : 0;
        },
        ),
        'joined client sees the replayed post-restart authoritative topic after relay recovery';

    my $shutdown = $host->request_shutdown(reason => 'relay restart authoritative test complete');
    is $shutdown->{state},     'shutdown_complete', 'relay-restart authoritative server handles runtime shutdown';
    is $shutdown->{exit_code}, 0,                   'relay-restart authoritative server exits cleanly';

    close $alice->{socket};
    _stop_authoritative_nip29_relay($relay);
};

subtest 'IRC server rebuilds authoritative channel state from persisted relay history after restart' => sub {
    my $network                      = 'irc.authority.relay.persist.test';
    my $channel                      = '#ops';
    my $group_host                   = 'groups.example.test';
    my $group_id                     = 'ops';
    my $relay_host_pump_ms           = 200;
    my $relay_propagation_timeout_ms = 5_000;
    my $relay_port                   = _free_port();
    my $relay_url                    = "ws://127.0.0.1:$relay_port";
    my $server_name                  = 'overnet-persist.irc.local';
    my $alice_key                    = Net::Nostr::Key->new;
    my $alice_pubkey                 = $alice_key->pubkey_hex;
    my $seed_key                     = Net::Nostr::Key->new;
    my $tmpdir                       = tempdir(CLEANUP => 1);
    my $store_file                   = File::Spec->catfile($tmpdir, 'authoritative-relay-store.json');

    my $relay = _spawn_authoritative_nip29_relay(
        port             => $relay_port,
        relay_url        => $relay_url,
        store_file       => $store_file,
        snapshot_pubkeys => [$seed_key->pubkey_hex],
    );
    _wait_for_authoritative_nip29_relay_ready($relay_url);

    my $sign_group_event = sub {
        my ($event) = @_;
        return $seed_key->create_event(
            kind       => $event->{kind},
            created_at => $event->{created_at},
            content    => $event->{content},
            tags       => $event->{tags},
        )->to_hash;
    };

    my $metadata = Net::Nostr::Group->metadata(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_100,
        closed     => 1,
    )->to_hash;
    push @{$metadata->{tags}}, ['topic', 'Persisted topic'];
    push @{$metadata->{tags}}, ['ban',   '*!*@blocked.example'];
    my $admins = Net::Nostr::Group->admins(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_101,
        members    => [
            {
                pubkey => $alice_pubkey,
                roles  => ['irc.operator'],
            },
        ],
    )->to_hash;
    my $members = Net::Nostr::Group->members(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_102,
        members    => [$alice_pubkey],
    )->to_hash;
    my $roles = Net::Nostr::Group->roles(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_103,
        roles      => [{name => 'irc.operator'}, {name => 'irc.voice'},],
    )->to_hash;

    for my $event (map { $sign_group_event->($_) } ($metadata, $admins, $members, $roles)) {
        my $published = _publish_nostr_event_to_relay(
            relay_url => $relay_url,
            event     => $event,
        );
        ok $published->{accepted}, 'relay accepts the pre-restart authoritative seed event for persistence coverage';
    }

    _stop_authoritative_nip29_relay($relay);

    $relay = _spawn_authoritative_nip29_relay(
        port       => $relay_port,
        relay_url  => $relay_url,
        store_file => $store_file,
    );
    _wait_for_authoritative_nip29_relay_ready($relay_url);

    my $key_path    = File::Spec->catfile($tmpdir, 'irc-server-authority-relay-persist-key.pem');
    my $signing_key = Net::Nostr::Key->new;
    $signing_key->save_privkey($key_path);

    my $runtime = Overnet::Program::Runtime->new(
        config => {
            adapter_id       => 'irc.authoritative.relay.persist',
            network          => $network,
            listen_host      => '127.0.0.1',
            listen_port      => 0,
            server_name      => $server_name,
            signing_key_file => $key_path,
            adapter_config   => {
                snapshot_pubkeys  => [$seed_key->pubkey_hex],
                network           => $network,
                authority_profile => 'nip29',
                group_host        => $group_host,
                channel_groups    => {
                    $channel => $group_id,
                },
            },
            authority_relay => {
                url              => $relay_url,
                poll_interval_ms => 50,
            },
        },
    );
    ok $runtime->register_adapter_definition(
        adapter_id => 'irc.authoritative.relay.persist',
        definition => {
            kind             => 'class',
            class            => 'Overnet::Adapter::IRC',
            lib_dirs         => [$irc_lib],
            constructor_args => {},
        },
        ),
        'runtime can register the real authoritative IRC adapter for relay persistence coverage';

    my $host = Overnet::Program::Host->new(
        command     => [$^X, $program_path, q{server}],
        runtime     => $runtime,
        program_id  => 'overnet.program.irc_server',
        permissions => [
            'adapters.use',                 'events.append',
            'events.read',                  'nostr.read',
            'nostr.write',                  'subscriptions.read',
            'overnet.emit_event',           'overnet.emit_state',
            'overnet.emit_private_message', 'overnet.emit_capabilities',
        ],
        services => {
            'adapters.open_session'            => {},
            'adapters.map_input'               => {},
            'adapters.derive'                  => {},
            'adapters.close_session'           => {},
            'events.append'                    => {},
            'events.read'                      => {},
            'nostr.publish_event'              => {},
            'nostr.query_events'               => {},
            'nostr.open_subscription'          => {},
            'nostr.read_subscription_snapshot' => {},
            'nostr.close_subscription'         => {},
            'subscriptions.open'               => {},
            'subscriptions.close'              => {},
            'overnet.emit_event'               => {},
            'overnet.emit_state'               => {},
            'overnet.emit_private_message'     => {},
            'overnet.emit_capabilities'        => {},
        },
        startup_timeout_ms  => 1_000,
        shutdown_timeout_ms => 1_000,
    );

    $host->start;
    is $host->current_state, 'ready', 'relay-persist authoritative server reaches ready state';
    my $ready = _wait_for_ready_details($host);
    ok $ready, 'relay-persist authoritative server publishes ready health details';

    my $alice = _connect_irc_client($ready->{listen_port});
    _write_client_line($alice, 'NICK alice');
    _write_client_line($alice, 'USER alice 0 * :Alice Relay Persist');
    _assert_registration_prelude(
        client      => $alice,
        nick        => 'alice',
        network     => $network,
        server_name => $server_name,
        timeout_ms  => 3_000,
    );

    _write_client_line($alice, 'OVERNETAUTH CHALLENGE');
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-persist authoritative server pumps the auth challenge request';
    my $challenge_line = _read_client_line($alice, 1_000);
    like $challenge_line, qr/\A:\Q$server_name\E\ NOTICE\ alice\ :OVERNETAUTH\ CHALLENGE\ [0-9a-f]{64}\z/mx,
        'alice receives an authoritative auth challenge for relay persistence coverage';
    $challenge_line =~ /([0-9a-f]{64})\z/mx;
    my $challenge = $1;
    _write_client_line(
        $alice,
        'OVERNETAUTH AUTH '
            . _build_authoritative_auth_payload(
            key       => $alice_key,
            challenge => $challenge,
            scope     => _authoritative_auth_scope(
                server_name => $server_name,
                network     => $network,
            ),
            )
    );
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-persist authoritative server pumps the auth response';
    is _read_client_line($alice, 1_000), ":$server_name NOTICE alice :OVERNETAUTH AUTH $alice_pubkey",
        'alice authenticates her authoritative pubkey for relay persistence coverage';

    _write_client_line($alice, 'OVERNETAUTH DELEGATE');
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-persist authoritative server pumps the delegation parameter request';
    my $delegate_line = _read_client_line($alice, 3_000);
    like $delegate_line,
qr/\A:\Q$server_name\E\ NOTICE\ alice\ :OVERNETAUTH\ DELEGATE\ ([0-9a-f]{64})\ ([0-9a-f]{64})\ \Q$relay_url\E\ (\d+)\z/mx,
        'alice receives relay-backed delegation parameters for persistence coverage';
    my ($delegate_pubkey, $session_id, $expires_at) =
        $delegate_line =~ /([0-9a-f]{64})\ ([0-9a-f]{64})\ \Q$relay_url\E\ (\d+)\z/mx;
    _write_client_line(
        $alice,
        'OVERNETAUTH DELEGATE '
            . _build_authoritative_delegate_payload(
            key       => $alice_key,
            relay_url => $relay_url,
            scope     => _authoritative_auth_scope(
                server_name => $server_name,
                network     => $network,
            ),
            delegate_pubkey => $delegate_pubkey,
            session_id      => $session_id,
            expires_at      => $expires_at,
            nick            => 'alice',
            )
    );
    my $delegate_ack = _pump_hosts_until_client_lines(
        hosts           => [$host],
        client          => $alice,
        count           => 1,
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
    );
    ok $delegate_ack, 'relay-persist authoritative server emits the delegation acknowledgement';
    is $delegate_ack->[0], ":$server_name NOTICE alice :OVERNETAUTH DELEGATE",
        'alice establishes a relay-backed delegation before joining persisted state';

    _write_client_line($alice, "JOIN $channel");
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-persist authoritative server pumps the persisted JOIN';
    my $join_bootstrap = _pump_hosts_until_client_lines(
        hosts           => [$host],
        client          => $alice,
        count           => 4,
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
    );
    ok $join_bootstrap, 'joined client receives the persisted authoritative bootstrap';
    is $join_bootstrap,
        [
        ":alice JOIN $channel",
        ":$server_name TOPIC $channel :Persisted topic",
        ":$server_name 353 alice = $channel :\@alice",
        ":$server_name 366 alice $channel :End of /NAMES list.",
        ],
        'persisted authoritative JOIN bootstrap rebuilds topic and retained membership';

    _write_client_line($alice, "MODE $channel +b");
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-persist authoritative server pumps the persisted ban-list query';
    my $ban_lines = _pump_hosts_until_client_lines(
        hosts           => [$host],
        client          => $alice,
        count           => 2,
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
    );
    ok $ban_lines, 'persisted authoritative ban-list query returns lines after relay restart';
    is $ban_lines,
        [
        ":$server_name 367 alice $channel *!*\@blocked.example $server_name 0",
        ":$server_name 368 alice $channel :End of channel ban list",
        ],
        'persisted authoritative ban list survives relay restart';

    my $shutdown = $host->request_shutdown(reason => 'relay persistence authoritative test complete');
    is $shutdown->{state},     'shutdown_complete', 'relay-persist authoritative server handles runtime shutdown';
    is $shutdown->{exit_code}, 0,                   'relay-persist authoritative server exits cleanly';

    close $alice->{socket};
    _stop_authoritative_nip29_relay($relay);
};

subtest 'IRC server rebuilds authoritative channel state from backup-restored relay history' => sub {
    my $network                      = 'irc.authority.relay.backup.test';
    my $channel                      = '#ops';
    my $group_host                   = 'groups.example.test';
    my $group_id                     = 'ops';
    my $relay_host_pump_ms           = 200;
    my $relay_propagation_timeout_ms = 5_000;
    my $relay_port                   = _free_port();
    my $relay_url                    = "ws://127.0.0.1:$relay_port";
    my $server_name                  = 'overnet-backup.irc.local';
    my $alice_key                    = Net::Nostr::Key->new;
    my $alice_pubkey                 = $alice_key->pubkey_hex;
    my $seed_key                     = Net::Nostr::Key->new;
    my $tmpdir                       = tempdir(CLEANUP => 1);
    my $store_file                   = File::Spec->catfile($tmpdir, 'authoritative-relay-store.json');
    my $backup_file                  = File::Spec->catfile($tmpdir, 'authoritative-relay-store.backup.json');

    my $relay = _spawn_authoritative_nip29_relay(
        port             => $relay_port,
        relay_url        => $relay_url,
        store_file       => $store_file,
        snapshot_pubkeys => [$seed_key->pubkey_hex],
    );
    _wait_for_authoritative_nip29_relay_ready($relay_url);

    my $sign_group_event = sub {
        my ($event) = @_;
        return $seed_key->create_event(
            kind       => $event->{kind},
            created_at => $event->{created_at},
            content    => $event->{content},
            tags       => $event->{tags},
        )->to_hash;
    };

    my $metadata = Net::Nostr::Group->metadata(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_200,
        closed     => 1,
    )->to_hash;
    push @{$metadata->{tags}}, ['topic', 'Backed Up Topic'];
    push @{$metadata->{tags}}, ['ban',   '*!*@blocked.example'];
    my $admins = Net::Nostr::Group->admins(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_201,
        members    => [
            {
                pubkey => $alice_pubkey,
                roles  => ['irc.operator'],
            },
        ],
    )->to_hash;
    my $members = Net::Nostr::Group->members(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_202,
        members    => [$alice_pubkey],
    )->to_hash;
    my $roles = Net::Nostr::Group->roles(
        pubkey     => 'f' x 64,
        group_id   => $group_id,
        created_at => 1_744_302_203,
        roles      => [{name => 'irc.operator'}, {name => 'irc.voice'},],
    )->to_hash;

    for my $event (map { $sign_group_event->($_) } ($metadata, $admins, $members, $roles)) {
        my $published = _publish_nostr_event_to_relay(
            relay_url => $relay_url,
            event     => $event,
        );
        ok $published->{accepted}, 'relay accepts the pre-backup authoritative seed event';
    }

    _stop_authoritative_nip29_relay($relay);
    undef $relay;

    my $backup = _run_relay_backup(
        source_store_file => $store_file,
        backup_file       => $backup_file,
    );
    is $backup->{exit_code}, 0, 'relay backup command succeeds for authoritative state';
    ok -f $backup_file, 'relay backup command writes the authoritative backup file';

    $relay = _spawn_authoritative_nip29_relay(
        port       => $relay_port,
        relay_url  => $relay_url,
        store_file => $backup_file,
    );
    _wait_for_authoritative_nip29_relay_ready($relay_url);

    my $key_path    = File::Spec->catfile($tmpdir, 'irc-server-authority-relay-backup-key.pem');
    my $signing_key = Net::Nostr::Key->new;
    $signing_key->save_privkey($key_path);

    my $runtime = Overnet::Program::Runtime->new(
        config => {
            adapter_id       => 'irc.authoritative.relay.backup',
            network          => $network,
            listen_host      => '127.0.0.1',
            listen_port      => 0,
            server_name      => $server_name,
            signing_key_file => $key_path,
            adapter_config   => {
                snapshot_pubkeys  => [$seed_key->pubkey_hex],
                network           => $network,
                authority_profile => 'nip29',
                group_host        => $group_host,
                channel_groups    => {
                    $channel => $group_id,
                },
            },
            authority_relay => {
                url              => $relay_url,
                poll_interval_ms => 50,
            },
        },
    );
    ok $runtime->register_adapter_definition(
        adapter_id => 'irc.authoritative.relay.backup',
        definition => {
            kind             => 'class',
            class            => 'Overnet::Adapter::IRC',
            lib_dirs         => [$irc_lib],
            constructor_args => {},
        },
        ),
        'runtime can register the real authoritative IRC adapter for backup coverage';

    my $host = Overnet::Program::Host->new(
        command     => [$^X, $program_path, q{server}],
        runtime     => $runtime,
        program_id  => 'overnet.program.irc_server',
        permissions => [
            'adapters.use',                 'events.append',
            'events.read',                  'nostr.read',
            'nostr.write',                  'subscriptions.read',
            'overnet.emit_event',           'overnet.emit_state',
            'overnet.emit_private_message', 'overnet.emit_capabilities',
        ],
        services => {
            'adapters.open_session'            => {},
            'adapters.map_input'               => {},
            'adapters.derive'                  => {},
            'adapters.close_session'           => {},
            'events.append'                    => {},
            'events.read'                      => {},
            'nostr.publish_event'              => {},
            'nostr.query_events'               => {},
            'nostr.open_subscription'          => {},
            'nostr.read_subscription_snapshot' => {},
            'nostr.close_subscription'         => {},
            'subscriptions.open'               => {},
            'subscriptions.close'              => {},
            'overnet.emit_event'               => {},
            'overnet.emit_state'               => {},
            'overnet.emit_private_message'     => {},
            'overnet.emit_capabilities'        => {},
        },
        startup_timeout_ms  => 1_000,
        shutdown_timeout_ms => 1_000,
    );

    $host->start;
    is $host->current_state, 'ready', 'relay-backup authoritative server reaches ready state';
    my $ready = _wait_for_ready_details($host);
    ok $ready, 'relay-backup authoritative server publishes ready health details';

    my $alice = _connect_irc_client($ready->{listen_port});
    _write_client_line($alice, 'NICK alice');
    _write_client_line($alice, 'USER alice 0 * :Alice Relay Backup');
    _assert_registration_prelude(
        client      => $alice,
        nick        => 'alice',
        network     => $network,
        server_name => $server_name,
        timeout_ms  => 3_000,
    );

    _write_client_line($alice, 'OVERNETAUTH CHALLENGE');
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-backup authoritative server pumps the auth challenge request';
    my $challenge_line = _read_client_line($alice, 1_000);
    like $challenge_line, qr/\A:\Q$server_name\E\ NOTICE\ alice\ :OVERNETAUTH\ CHALLENGE\ [0-9a-f]{64}\z/mx,
        'alice receives an authoritative auth challenge for relay backup coverage';
    $challenge_line =~ /([0-9a-f]{64})\z/mx;
    my $challenge = $1;
    _write_client_line(
        $alice,
        'OVERNETAUTH AUTH '
            . _build_authoritative_auth_payload(
            key       => $alice_key,
            challenge => $challenge,
            scope     => _authoritative_auth_scope(
                server_name => $server_name,
                network     => $network,
            ),
            )
    );
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0, 'relay-backup authoritative server pumps the auth response';
    is _read_client_line($alice, 1_000), ":$server_name NOTICE alice :OVERNETAUTH AUTH $alice_pubkey",
        'alice authenticates her authoritative pubkey for relay backup coverage';

    _write_client_line($alice, 'OVERNETAUTH DELEGATE');
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-backup authoritative server pumps the delegation parameter request';
    my $delegate_line = _read_client_line($alice, 3_000);
    like $delegate_line,
qr/\A:\Q$server_name\E\ NOTICE\ alice\ :OVERNETAUTH\ DELEGATE\ ([0-9a-f]{64})\ ([0-9a-f]{64})\ \Q$relay_url\E\ (\d+)\z/mx,
        'alice receives relay-backed delegation parameters for backup coverage';
    my ($delegate_pubkey, $session_id, $expires_at) =
        $delegate_line =~ /([0-9a-f]{64})\ ([0-9a-f]{64})\ \Q$relay_url\E\ (\d+)\z/mx;
    _write_client_line(
        $alice,
        'OVERNETAUTH DELEGATE '
            . _build_authoritative_delegate_payload(
            key       => $alice_key,
            relay_url => $relay_url,
            scope     => _authoritative_auth_scope(
                server_name => $server_name,
                network     => $network,
            ),
            delegate_pubkey => $delegate_pubkey,
            session_id      => $session_id,
            expires_at      => $expires_at,
            nick            => 'alice',
            )
    );
    my $delegate_ack = _pump_hosts_until_client_lines(
        hosts           => [$host],
        client          => $alice,
        count           => 1,
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
    );
    ok $delegate_ack, 'relay-backup authoritative server emits the delegation acknowledgement';
    is $delegate_ack->[0], ":$server_name NOTICE alice :OVERNETAUTH DELEGATE",
        'alice establishes a relay-backed delegation before joining restored state';

    _write_client_line($alice, "JOIN $channel");
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0, 'relay-backup authoritative server pumps the restored JOIN';
    my $join_bootstrap = _pump_hosts_until_client_lines(
        hosts           => [$host],
        client          => $alice,
        count           => 4,
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
    );
    ok $join_bootstrap, 'joined client receives the restored authoritative bootstrap';
    is $join_bootstrap,
        [
        ":alice JOIN $channel",
        ":$server_name TOPIC $channel :Backed Up Topic",
        ":$server_name 353 alice = $channel :\@alice",
        ":$server_name 366 alice $channel :End of /NAMES list.",
        ],
        'restored authoritative JOIN bootstrap rebuilds topic and retained membership';

    my @extra_lines;
    for (1 .. 6) {
        $host->pump(timeout_ms => $relay_host_pump_ms);
        while (defined(my $line = _read_client_line_optional($alice, 20))) {
            push @extra_lines, $line;
        }
        sleep 0.05;
    }
    ok !grep { $_ eq ":alice JOIN $channel" } @extra_lines,
        'restored relay history does not duplicate the client JOIN bootstrap';

    _write_client_line($alice, "MODE $channel +b");
    ok $host->pump(timeout_ms => $relay_host_pump_ms) >= 0,
        'relay-backup authoritative server pumps the restored ban-list query';
    my $ban_lines = _pump_hosts_until_client_lines(
        hosts           => [$host],
        client          => $alice,
        count           => 2,
        pump_timeout_ms => $relay_host_pump_ms,
        timeout_ms      => $relay_propagation_timeout_ms,
    );
    ok $ban_lines, 'restored authoritative ban-list query returns lines';
    is $ban_lines,
        [
        ":$server_name 367 alice $channel *!*\@blocked.example $server_name 0",
        ":$server_name 368 alice $channel :End of channel ban list",
        ],
        'restored authoritative ban list survives backup and restore';

    my $shutdown = $host->request_shutdown(reason => 'relay backup authoritative test complete');
    is $shutdown->{state},     'shutdown_complete', 'relay-backup authoritative server handles runtime shutdown';
    is $shutdown->{exit_code}, 0,                   'relay-backup authoritative server exits cleanly';

    close $alice->{socket};
    _stop_authoritative_nip29_relay($relay);
};

done_testing;
