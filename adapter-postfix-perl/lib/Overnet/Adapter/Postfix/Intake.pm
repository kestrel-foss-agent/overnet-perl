# SPDX-License-Identifier: GPL-3.0-only
package Overnet::Adapter::Postfix::Intake;

use v5.40;
use DBI                    ();
use DBD::SQLite 1.60       ();
use DBD::SQLite::Constants qw(SQLITE_OPEN_READWRITE);
use Errno                  qw(ECONNREFUSED ENOENT EWOULDBLOCK);
use Fcntl                  qw(LOCK_EX LOCK_NB O_CREAT O_EXCL O_NOFOLLOW O_RDONLY O_RDWR O_WRONLY);
use File::Basename         qw(dirname);
use File::Spec             ();
use File::Temp             qw(tempfile);
use IO::Handle             ();
use IO::Select             ();
use IO::Socket::UNIX       ();
use JSON::PP               ();
use POSIX                  qw(WNOHANG);
use Sendmail::PMilter 1.28 qw(:all);
use Socket                 qw(SOCK_STREAM);
use Time::HiRes            qw(CLOCK_MONOTONIC clock_gettime sleep);

use constant HEADER           => 'X-Overnet-Intake-Token';
use constant MAX_BYTES        => 65536;
use constant MAX_QUEUE_BYTES  => MAX_BYTES + 16384;
use constant MAX_RECIPIENTS   => 32;
use constant DELIVERY_TIMEOUT => 15;

sub _defer ($reason) { die "intake $reason\n" }

sub recipient ($value) {
    _defer('recipient')
        unless defined($value)
        && $value =~ /\A([A-Za-z0-9][A-Za-z0-9._+\-]{0,63})\@([A-Za-z0-9.\-]{1,190})\z/a;
    return $1 . '@' . lc($2);
}

sub _random_hex ($count) {
    open my $random, '<:raw', '/dev/urandom' or _defer('random');
    my $bytes = '';
    while (length($bytes) < $count) {
        my $got = sysread $random, $bytes, $count - length($bytes), length($bytes);
        _defer('random') unless $got;
    }
    close $random or _defer('random');
    return unpack 'H*', $bytes;
}

sub _ledger_path ($path) {

    # DBD::SQLite splits the DSN on semicolons. Do not create an unusable file.
    die "Ledger path must be nonempty and contain no semicolons or control characters\n"
        unless defined($path) && length($path) && $path !~ /[;[:cntrl:]]/a;
    return File::Spec->rel2abs($path);
}

sub _require_sqlite () {
    die "SQLite runtime 3.24.0 or newer is required\n"
        unless $DBD::SQLite::sqlite_version_number >= 3_024_000;
}

sub _db ($path, $write = 1) {
    $path = _ledger_path($path);
    _require_sqlite();
    my $db = DBI->connect(
        "dbi:SQLite:dbname=$path",
        '', '',
        {
            RaiseError                       => 1,
            PrintError                       => 0,
            AutoCommit                       => 1,
            sqlite_open_flags                => SQLITE_OPEN_READWRITE,
            sqlite_use_immediate_transaction => $write,
        }
    ) or _defer('ledger');
    $db->sqlite_busy_timeout(2000);
    if ($write) {
        $db->do('PRAGMA synchronous = FULL');
        $db->do('PRAGMA journal_mode = DELETE');
    }
    return $db;
}

sub _transaction ($db, $work) {
    my $result = eval {
        $db->begin_work;
        my $value = $work->($db);
        $db->commit;
        $value;
    };
    my $failed = $@;
    eval { $db->rollback } if $failed && !$db->{AutoCommit};
    my $closed = eval { $db->disconnect };
    _defer('ledger') if $failed || !$closed;
    return $result;
}

sub _source ($db) {
    my ($version) = $db->selectrow_array('PRAGMA user_version');
    _defer('ledger') unless ($version // 0) == 1;
    my $rows = $db->selectall_arrayref('SELECT source FROM identity');
    _defer('ledger') unless @$rows == 1 && $rows->[0][0] =~ /\Aintake-[0-9a-f]{32}\z/a;
    return $rows->[0][0];
}

sub initialize ($path) {
    $path = _ledger_path($path);
    _require_sqlite();
    sysopen my $file, $path, O_WRONLY | O_CREAT | O_EXCL, 0600 or _defer('provisioning');
    close $file or _defer('provisioning');
    my $db = _db($path);
    _transaction(
        $db,
        sub ($db) {
            $db->do('CREATE TABLE identity (source TEXT NOT NULL)');
            $db->do(
'CREATE TABLE intake (token TEXT PRIMARY KEY, message BLOB NOT NULL, recipients TEXT NOT NULL, received_at INTEGER NOT NULL)'
            );
            $db->do('PRAGMA user_version = 1');
            $db->do('INSERT INTO identity VALUES (?)', undef, 'intake-' . _random_hex(16));
            return;
        }
    );
    sysopen my $parent, dirname($path), O_RDONLY or _defer('provisioning');
    $parent->sync or _defer('provisioning');
    close $parent or _defer('provisioning');
    return;
}

sub issue ($path, $message, $recipients, $received_at) {
    _defer('size') if utf8::is_utf8($message) || !length($message) || length($message) > MAX_BYTES;
    _defer('time') unless defined($received_at) && $received_at =~ /\A[0-9]{1,10}\z/a;
    my %routes = map { recipient($_) => 1 } @$recipients;
    my @routes = sort keys %routes;
    _defer('recipient') unless @routes && @routes <= MAX_RECIPIENTS;
    my $db = _db($path);
    return _transaction(
        $db,
        sub ($db) {
            _source($db);

            # A collision must never replace an existing binding.
            my $stmt = $db->prepare('INSERT INTO intake VALUES (?, ?, ?, ?) ON CONFLICT(token) DO NOTHING');
            $stmt->bind_param(2, $message, DBI::SQL_BLOB());
            $stmt->bind_param(3, JSON::PP::encode_json(\@routes));
            $stmt->bind_param(4, $received_at, DBI::SQL_BIGINT());
            for (1 .. 8) {
                my $token = _random_hex(32);
                $stmt->bind_param(1, $token);
                return $token if $stmt->execute > 0;
            }
            _defer('collision');
        }
    );
}

sub resolve ($path, $token, $address, $message) {
    _defer('token') unless $token =~ /\A[0-9a-f]{64}\z/a;
    $address = recipient($address);

    # Keep both reads in one snapshot without acquiring a writer lock.
    my $db = _db($path, 0);
    my ($source, $row) = @{
        _transaction(
            $db,
            sub ($db) {
                return [
                    _source($db),
                    $db->selectrow_arrayref(
                        'SELECT message, recipients, received_at FROM intake WHERE token = ?',
                        undef, $token,
                    )
                ];
            }
        )
    };
    _defer('binding')
        unless $row
        && $message eq $row->[0]
        && grep { $_ eq $address } @{JSON::PP::decode_json($row->[1])};
    return (
        {
            source_id       => $source,
            idempotency_key => $token,
            recipient       => $address,
            received_at     => 0 + $row->[2]
        },
        $row->[0]
    );
}

sub queue_boundary ($raw) {
    _defer('size') if utf8::is_utf8($raw) || !length($raw) || length($raw) > MAX_QUEUE_BYTES;
    my ($head, $body) = split /\r\n\r\n/, $raw, 2;
    _defer('framing') unless defined $body;
    my @fields;
    for my $line (split /\r\n/, $head, -1) {
        _defer('framing') if $line =~ /[\r\n]/;
        if ($line =~ /\A[ \t]/) {
            _defer('framing') unless @fields;
            $fields[-1] .= "\r\n" . $line;
        } else {
            _defer('framing') unless $line =~ /\A[!-9;-~]+:/a;
            push @fields, $line;
        }
    }
    _defer('trace') unless @fields && shift(@fields) =~ /\AReceived:/ai;
    my $token;
    my $token_header = HEADER;
    my @message;
    for my $field (@fields) {
        if ($field =~ /\A\Q$token_header\E:/ai) {
            _defer('token') if defined $token || $field !~ /\A(?i:\Q$token_header\E): ([0-9a-f]{64})\z/a;
            $token = $1;
        } else {
            push @message, $field;
        }
    }
    _defer('token') unless defined $token;
    my $headers = join q{}, map {"$_\r\n"} @message;
    my $message = $headers . "\r\n" . $body;
    _defer('size') if length($message) > MAX_BYTES;
    return ($token, $message);
}

sub _now () { return clock_gettime(CLOCK_MONOTONIC) }

sub _read ($input, $limit, $deadline) {
    my $select = IO::Select->new($input);
    my $data   = '';
    while (1) {
        my $left = $deadline - _now();
        _defer('deadline') unless $left > 0 && $select->can_read($left);
        my $count = sysread $input, my $chunk, $limit + 1 - length($data);
        _defer('read') unless defined($count);
        return $data   unless $count;
        $data .= $chunk;
        _defer('size') if length($data) > $limit;
    }
}

sub _reap ($pid, $deadline) {
    while (_now() < $deadline) {
        my $result = waitpid($pid, WNOHANG);
        return ($?, 1) if $result == $pid;
        return (-1, 1) if $result == -1;
        sleep 0.005;
    }
    return (-1, 0);
}

sub _backend ($backend, $config, $metadata, $message) {
    _defer('backend')
        unless ref($backend) eq 'ARRAY'
        && @$backend
        && !(grep { !defined($_) || ref($_) || !length($_) || /\0/ } @$backend);
    my $input = tempfile();
    binmode $input;
    print {$input} $message or _defer('backend');
    $input->flush           or _defer('backend');
    seek $input, 0, 0 or _defer('backend');
    pipe my $read, my $write or _defer('backend');
    my $pid = fork;
    _defer('backend') unless defined($pid);

    if (!$pid) {
        close $read;
        open STDIN,  '<&', $input or POSIX::_exit(75);
        open STDOUT, '>&', $write or POSIX::_exit(75);
        close $write;
        close $input;
        open STDERR, '>', '/dev/null' or POSIX::_exit(75);
        exec {$backend->[0]} @$backend, File::Spec->rel2abs($config), JSON::PP::encode_json($metadata)
            or POSIX::_exit(75);
    }
    close $write;
    close $input;
    my $deadline = _now() + DELIVERY_TIMEOUT;
    my $receipt  = eval { _read($read, length("received\n"), $deadline) };
    close $read;
    my ($status, $reaped) = _reap($pid, defined($receipt) ? $deadline : _now() + 0.05);
    if (!$reaped) {
        kill 'TERM', $pid;
        (undef, $reaped) = _reap($pid, _now() + 0.2);
        if (!$reaped) {
            kill 'KILL', $pid;
            _reap($pid, _now() + 0.2);
        }
        _defer('store');
    }
    _defer('store') unless $status == 0 && defined($receipt) && $receipt eq "received\n";
    return;
}

sub deliver ($path, $config, $address, $raw, $backend) {
    my ($token,    $message)  = queue_boundary($raw);
    my ($metadata, $recorded) = resolve($path, $token, $address, $message);
    return _backend($backend, $config, $metadata, $recorded);
}

sub _append ($state, $bytes, $store = 1) {
    $state->{size} += length($bytes);
    if ($state->{size} > MAX_BYTES) {
        $state->{failed} = 1;
        return SMFIS_TEMPFAIL;
    }
    $state->{message} .= $bytes if $store;
    return SMFIS_CONTINUE;
}

sub callbacks ($path, $routes) {
    my %allowed = map { recipient($_) => 1 } @$routes;
    _defer('routes') unless %allowed && keys(%allowed) <= MAX_RECIPIENTS;
    my $need = SMFIF_ADDHDRS | SMFIF_CHGHDRS;
    return {
        negotiate => sub ($ctx, $version, $actions, $flags) {

            # A callback return status is not propagated for negotiation by PMilter.
            # Close the connection on incompatible negotiation. Postfix is configured to defer.
            _defer('negotiation')
                unless $$version == 6
                && ($$actions & $need) == $need
                && $$flags & SMFIP_HDR_LEADSPC;
            $$actions = $need;
            $$flags   = SMFIP_HDR_LEADSPC;    # no suppressed callbacks or replies
            $ctx->setpriv({negotiated => 1});
            return SMFIS_CONTINUE;
        },
        envfrom => sub ($ctx, @) {
            return SMFIS_TEMPFAIL unless $ctx->getpriv && $ctx->getpriv->{negotiated};
            $ctx->setpriv(
                {
                    negotiated   => 1,
                    message      => '',
                    size         => 0,
                    recipients   => {},
                    headers      => 0,
                    tokens       => 0,
                    headers_done => 0,
                    failed       => 0
                }
            );
            return SMFIS_CONTINUE;
        },
        envrcpt => sub ($ctx, $recipient, @) {
            my $state = $ctx->getpriv;
            return SMFIS_TEMPFAIL unless $state && exists $state->{recipients};
            $recipient =~ s/\A<|>\z//g;
            my $r = eval { recipient($recipient) };
            if (!defined($r) || !$allowed{$r}) {
                $ctx->setreply('550', '5.1.1', 'Unknown synthetic recipient');
                return SMFIS_REJECT;
            }
            return SMFIS_TEMPFAIL if keys(%{$state->{recipients}}) >= MAX_RECIPIENTS && !$state->{recipients}{$r};
            $state->{recipients}{$r} = 1;
            return SMFIS_CONTINUE;
        },
        header => sub ($ctx, $field, $value) {
            my $state = $ctx->getpriv;
            return SMFIS_TEMPFAIL unless $state && exists $state->{headers};
            if (++$state->{headers} > 512 || $field !~ /\A[!-9;-~]+\z/a) {
                $state->{failed} = 1;
                return SMFIS_TEMPFAIL;
            }
            if (lc($field) eq lc(HEADER)) {
                ++$state->{tokens};
                return _append($state, "$field:$value\r\n", 0);
            }
            $value =~ s/\r?\n/\r\n/g;
            if ($value =~ /\r(?!\n)|\n(?![ \t])/) {
                $state->{failed} = 1;
                return SMFIS_TEMPFAIL;
            }
            return _append($state, "$field:$value\r\n");
        },
        eoh => sub ($ctx) {
            my $state = $ctx->getpriv;
            return SMFIS_TEMPFAIL unless $state && exists $state->{headers_done};
            $state->{headers_done} = 1;
            return _append($state, "\r\n");
        },
        body => sub ($ctx, $bytes, $size) {
            my $state = $ctx->getpriv;
            return SMFIS_TEMPFAIL unless $state && $state->{headers_done};
            return _append($state, $bytes);
        },
        eom => sub ($ctx) {
            my $state = $ctx->getpriv;
            $ctx->setpriv({negotiated => ($state && $state->{negotiated}) ? 1 : 0});
            return SMFIS_TEMPFAIL
                unless $state
                && !$state->{failed}
                && $state->{headers_done}
                && keys %{$state->{recipients}};
            my $ok = eval {
                my $token = issue($path, $state->{message}, [keys %{$state->{recipients}}], time);
                for (my $i = $state->{tokens} ; $i > 0 ; --$i) {
                    $ctx->chgheader(HEADER, $i, '') or _defer('header');
                }
                $ctx->addheader(HEADER, ' ' . $token) or _defer('header');
                1;
            };
            return $ok ? SMFIS_CONTINUE : SMFIS_TEMPFAIL;
        },
        abort => sub ($ctx) {
            my $state = $ctx->getpriv;
            $ctx->setpriv({negotiated => ($state && $state->{negotiated}) ? 1 : 0});
            return SMFIS_CONTINUE;
        },
    };
}

sub _listen ($socket_path) {

    # All instances in the restricted socket directory share a persistent
    # startup lock. Keep it open in the parent and prefork workers.
    sysopen my $lock, "$socket_path.lock", O_RDWR | O_CREAT | O_NOFOLLOW, 0600
        or _defer('socket lock');
    _defer('socket lock') unless -f $lock;

    # A cleanly stopped parent may briefly leave exiting workers holding the
    # lock. Wait only a bounded time and never displace a running owner.
    my $deadline = _now() + 1;
    until (flock($lock, LOCK_EX | LOCK_NB)) {
        _defer('socket lock') unless $! == EWOULDBLOCK && _now() < $deadline;
        sleep 0.01;
    }

    my @before = lstat $socket_path;
    if (@before) {
        _defer('socket path') unless -S _;
        my $peer = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $socket_path, Blocking => 0);

        # Only a definite refusal identifies a stale socket. In particular, a
        # full backlog or an inaccessible listener must not be removed.
        _defer('socket in use') unless !$peer && $! == ECONNREFUSED;
        my @after = lstat $socket_path;
        _defer('socket path changed')
            unless @after
            && -S _
            && $before[0] == $after[0]
            && $before[1] == $after[1];
        unlink $socket_path or _defer('stale socket');
    } else {
        _defer('socket path') unless $! == ENOENT;
    }
    my $socket = IO::Socket::UNIX->new(Type => SOCK_STREAM, Local => $socket_path, Listen => 16)
        or _defer('socket');
    return ($socket, $lock);
}

sub serve ($path, $socket_path, @routes) {
    my $db = _db($path);
    _source($db);
    $db->disconnect;
    my $callbacks = callbacks($path, \@routes);
    my $milter    = Sendmail::PMilter->new;
    my ($socket, $lock) = _listen($socket_path);
    $milter->set_socket($socket);
    $milter->register('overnet-intake', $callbacks, SMFIF_ADDHDRS | SMFIF_CHGHDRS);
    $milter->set_dispatcher(Sendmail::PMilter::prefork_dispatcher());
    $milter->main(4, 100);
    _defer('listener');
}

sub main (%options) {
    my @args    = @{$options{args} // \@ARGV};
    my $command = shift(@args) // '';
    my $ok      = eval {
        if    ($command eq 'init' && @args == 1) { initialize($args[0]); }
        elsif ($command eq 'serve' && @args >= 3) {
            serve(File::Spec->rel2abs(shift @args), File::Spec->rel2abs(shift @args), @args);
        } elsif ($command eq 'deliver' && @args == 3) {
            my $raw = _read($options{input} // \*STDIN, MAX_QUEUE_BYTES, _now() + DELIVERY_TIMEOUT);
            deliver($args[0], $args[1], $args[2], $raw, $options{backend});
        } else {
            _defer('arguments');
        }
        1;
    };
    return 0 if $ok;
    my $error = $@;
    if (   $command eq 'init'
        && !ref($error)
        && $error =~ /\A(?:Ledger path must |SQLite runtime 3\.24\.0 or newer is required\n\z)/) {
        print STDERR $error;
    } else {
        print STDERR "Temporary intake failure\n";
    }
    return 75;
}

1;
