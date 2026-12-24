use v5.40;
use File::Temp                 qw(tempdir);
use Cwd                        qw(abs_path);
use Sendmail::PMilter 1.28     qw(:all);
use Sendmail::PMilter::Context ();
use Time::HiRes                qw(CLOCK_MONOTONIC clock_gettime sleep);
use POSIX                      qw(WNOHANG);
use Socket                     qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use Test::More;
use Overnet::Adapter::Postfix::Intake ();

my $dir    = tempdir(CLEANUP => 1);
my $ledger = "$dir/ledger.sqlite";
my $to     = 'Alice@example.invalid';
my $second = 'bob@example.invalid';
my $mime   = "Subject:  two\r\nX-Empty:\r\nX-Fold: first\r\n\tsecond\r\n\r\nbody\x00\xff\r\n";
my $wrap   = sub ($token, $bytes = $mime) {
    my ($headers, $body) = split /\r\n\r\n/, $bytes, 2;
    return "Received: local fixture\r\n$headers\r\nX-Overnet-Intake-Token: $token\r\n\r\n$body";
};

sub rejects ($f, $name) {
    ok !eval { $f->(); 1 }, $name;
}

rejects(sub { Overnet::Adapter::Postfix::Intake::issue($ledger, $mime, [$to], 19) },
    'delivery path cannot create an absent ledger');
ok !-e $ledger, 'no empty database created';
Overnet::Adapter::Postfix::Intake::initialize($ledger);
rejects(sub { Overnet::Adapter::Postfix::Intake::initialize($ledger) }, 'explicit init cannot replace a ledger');
my $token       = Overnet::Adapter::Postfix::Intake::issue($ledger, $mime, [$to, $second, $to], 19);
my $independent = Overnet::Adapter::Postfix::Intake::issue($ledger, $mime, [$to],               19);
isnt $independent, $token, 'independently submitted identical bytes use a different delivery token';
is_deeply [Overnet::Adapter::Postfix::Intake::queue_boundary($wrap->($token))], [$token, $mime],
    'the sole transport header and token are removed without loss of bytes';
my ($meta, $bytes) = Overnet::Adapter::Postfix::Intake::resolve($ledger, $token, $to, $mime);
is $bytes, $mime, 'SQLite BLOB preserves binary payload';
is_deeply scalar [Overnet::Adapter::Postfix::Intake::resolve($ledger, $token, $to, $mime)],
    [$meta, $mime], 'queue retry yields original metadata and timestamp';
rejects(sub { Overnet::Adapter::Postfix::Intake::resolve($ledger, $token, $to, "$mime ") },
    'changed bytes cannot be acknowledged');
rejects(sub { Overnet::Adapter::Postfix::Intake::resolve($ledger, $independent, $second, $mime) },
    'recipient is taken from the trusted binding');

open my $backend, '>', "$dir/backend.pl" or die $!;
print {$backend} <<'BACKEND';
use v5.40;
use JSON::PP qw(decode_json);
my ($cfg, $metadata) = @ARGV;
die "routing" unless $cfg =~ m{/config\z} && decode_json($metadata)->{received_at} == 19;
binmode STDIN;
my $bytes = do { local $/; <STDIN> };
die "bytes" unless $bytes =~ /body\x00\xff\r\n\z/;
print "received\n";
BACKEND
close $backend;
ok eval {
    Overnet::Adapter::Postfix::Intake::deliver($ledger, "$dir/config", $to, $wrap->($token), [$^X, "$dir/backend.pl"]);
    1;
}, 'exact receipt accepts delivery';
subtest 'delivery reads the committed ledger during an intake write' => sub {
    my $writer = DBI->connect(
        "dbi:SQLite:dbname=$ledger",
        '', '',
        {
            RaiseError                       => 1,
            PrintError                       => 0,
            sqlite_use_immediate_transaction => 1,
        }
    ) or die 'writer connection';
    $writer->begin_work;

    # Force the writer to hold a RESERVED lock through the entire delivery.
    $writer->do('UPDATE intake SET received_at = 999 WHERE token = ?', undef, $token);
    my ($seen) = $writer->selectrow_array('SELECT received_at FROM intake WHERE token = ?', undef, $token);
    is $seen, 999, 'writer sees its own uncommitted change';
    my $ok = eval {
        Overnet::Adapter::Postfix::Intake::deliver($ledger, "$dir/config", $to, $wrap->($token),
            [$^X, "$dir/backend.pl"]);
        1;
    };
    my $error = $@;
    ok $ok, 'delivery reads original timestamp and bytes before the writer releases its lock' or diag $error;
    ok !$writer->{AutoCommit}, 'writer still has an open transaction';
    $writer->rollback;
    $writer->disconnect;
};

subtest 'invalid ledger settings fail before creating a file' => sub {
    my $bad_path = "$dir/intake;archive.sqlite";
    my $err      = '';
    {
        local *STDERR;
        open STDERR, '>', \$err or die $!;
        is Overnet::Adapter::Postfix::Intake::main(args => ['init', $bad_path]), 75,
            'init refuses unsupported filename';
    }
    like $err, qr/semicolon/, 'init reports why the path is unsupported';
    ok !-e $bad_path,     'unsupported filename did not leave an empty file';
    ok !-e "$dir/intake", 'truncated path was not created either';

    my $old_path = "$dir/old-runtime.sqlite";
    {
        local $DBD::SQLite::sqlite_version_number = 3_023_001;
        local *STDERR;
        $err = '';
        open STDERR, '>', \$err or die $!;
        is Overnet::Adapter::Postfix::Intake::main(args => ['init', $old_path]), 75,
            'init refuses an older SQLite runtime';
    }
    like $err, qr/SQLite runtime 3\.24\.0 or newer is required/, 'init reports the runtime floor';
    ok !-e $old_path, 'unsupported SQLite did not leave an empty file';
    {
        local $DBD::SQLite::sqlite_version_number = 3_024_000;
        is Overnet::Adapter::Postfix::Intake::main(args => ['init', $old_path]), 0,
            'init accepts the exact minimum runtime version';
    }
};

subtest 'backend receives an unnamed message input on Linux' => sub {
    plan skip_all => 'requires Linux procfs' unless $^O eq 'linux' && -d '/proc/self/fd';
    my $private = "$dir/tmp";
    mkdir $private or die $!;
    local $ENV{TMPDIR} = abs_path($private);
    ok eval {
        Overnet::Adapter::Postfix::Intake::deliver(
            $ledger,
            "$dir/config",
            $to,
            $wrap->($token),
            [
                $^X, '-e', q{
        my $target = readlink '/proc/self/fd/0';
        die "message input is still named" unless defined $target && $target =~ / \(deleted\)\z/;
        binmode STDIN;
        my $bytes = do { local $/; <STDIN> };
        die "bytes" unless $bytes =~ /body\x00\xff\r\n\z/;
        print "received\n";
      },
            ]
        );
        1;
    }, 'backend reads exact bytes from an already unlinked descriptor';
    is_deeply [glob "$private/*"], [], 'no path persists in the temp directory';
};
rejects(
    sub {
        Overnet::Adapter::Postfix::Intake::deliver($ledger, "$dir/config", $to, $wrap->($token),
            [$^X, '-e', 'print "received\nextra\n"']);
    },
    'ambiguous receipt defers'
);
rejects(
    sub {
        Overnet::Adapter::Postfix::Intake::deliver($ledger, "$dir/config", $to, $wrap->($token),
            [$^X, '-e', 'print "received\n"; exit 75']);
    },
    'failing backend cannot acknowledge delivery'
);

subtest 'collision and bad ledger handling' => sub {
    {
        no warnings 'redefine';
        local *Overnet::Adapter::Postfix::Intake::_random_hex = sub {$token};
        rejects(sub { Overnet::Adapter::Postfix::Intake::issue($ledger, "other", [$to], 23) },
            'exhausted collisions defer rather than changing a binding');
    }
    my @tokens = ($token, 'b' x 64);
    {
        no warnings 'redefine';
        local *Overnet::Adapter::Postfix::Intake::_random_hex = sub { shift @tokens };
        is Overnet::Adapter::Postfix::Intake::issue($ledger, "other", [$to], 23),
            'b' x 64, 'collision retries with a fresh token';
    }
    my ($original, $raw) = Overnet::Adapter::Postfix::Intake::resolve($ledger, $token, $to, $mime);
    is $raw,                     $mime, 'old collision victim is unchanged';
    is $original->{received_at}, 19,    'old timestamp unchanged';
    Overnet::Adapter::Postfix::Intake::initialize("$dir/bad-version");
    my $db = DBI->connect("dbi:SQLite:dbname=$dir/bad-version", '', '', {RaiseError => 1});
    $db->do('PRAGMA user_version = 99');
    $db->disconnect;
    rejects(sub { Overnet::Adapter::Postfix::Intake::issue("$dir/bad-version", $mime, [$to], 19) },
        'unsupported ledger version defers');
    rejects(sub { Overnet::Adapter::Postfix::Intake::issue($ledger, $mime, [],    19) }, 'empty route set defers');
    rejects(sub { Overnet::Adapter::Postfix::Intake::issue($ledger, $mime, [$to], -1) }, 'invalid timestamp defers');
    rejects(sub { Overnet::Adapter::Postfix::Intake::issue($ledger, 'x' x 65537, [$to], 19) }, 'oversize MIME defers');
};

subtest 'bounded read and queue validation' => sub {
    pipe my $r, my $w or die $!;
    syswrite $w, "abc";
    close $w;
    is Overnet::Adapter::Postfix::Intake::_read($r, 3, clock_gettime(CLOCK_MONOTONIC) + 1),
        'abc', 'exact input limit accepted';
    close $r;
    pipe $r, $w or die $!;
    syswrite $w, "abcd";
    close $w;
    rejects(sub { Overnet::Adapter::Postfix::Intake::_read($r, 3, clock_gettime(CLOCK_MONOTONIC) + 1) },
        'over-limit input defers');
    close $r;
    pipe $r, $w or die $!;
    rejects(sub { Overnet::Adapter::Postfix::Intake::_read($r, 3, clock_gettime(CLOCK_MONOTONIC) + .03) },
        'open writer without input hits the deadline');
    close $w;
    close $r;
    rejects(sub { Overnet::Adapter::Postfix::Intake::queue_boundary($mime) }, 'no transport trace defers');
    my $duplicated = $wrap->($token);
    $duplicated =~ s/\r\n\r\n/\r\nX-Overnet-Intake-Token: $token\r\n\r\n/;
    rejects(sub { Overnet::Adapter::Postfix::Intake::queue_boundary($duplicated) }, 'ambiguous token defers');

    for my $value ("prefix: $token", "prefix\r\n : $token", " $token", uc $token) {
        my $bad = $wrap->($token);
        $bad =~ s/(: )\Q$token\E/$1$value/;
        rejects(sub { Overnet::Adapter::Postfix::Intake::queue_boundary($bad) }, 'entire token value must match');
    }
};

sub frame ($type, $data = '') { return pack('N', length($data) + 1) . $type . $data; }

sub exactly ($fh, $size) {
    my $out = '';
    while (length($out) < $size) {
        my $read = sysread $fh, $out, $size - length($out), length($out);
        die "unexpected Milter EOF" unless $read;
    }
    return $out;
}
sub answer ($fh) { return exactly($fh, unpack('N', exactly($fh, 4))); }

sub say_frame ($fh, @parts) {
    my $f = frame(@parts);
    die "test write" unless syswrite($fh, $f) == length($f);
    return answer($fh);
}

sub start_peer () {
    socketpair my $client, my $server, AF_UNIX, SOCK_STREAM, PF_UNSPEC or die "socketpair: $!";
    my $pid = fork;
    die $! unless defined $pid;
    if (!$pid) {
        close $client;
        local $SIG{PIPE}     = 'IGNORE';
        local $SIG{__WARN__} = sub { };
        alarm 5;
        my $ctx = Sendmail::PMilter::Context->new(
            $server,
            Overnet::Adapter::Postfix::Intake::callbacks($ledger, [$to, $second]),
            SMFIF_ADDHDRS | SMFIF_CHGHDRS, 6,
        );
        eval { $ctx->main };
        close $server;
        POSIX::_exit(0);
    }
    close $server;
    return ($client, $pid);
}

subtest 'real PMilter dispatch and raw header/queue contract' => sub {
    local $SIG{ALRM} = sub { die "test timeout\n" };
    alarm 8;
    my ($socket, $pid) = start_peer();
    my $needed = SMFIF_ADDHDRS | SMFIF_CHGHDRS;
    is say_frame($socket, 'O', pack('NNN', 6, $needed | SMFIF_QUARANTINE, SMFIP_HDR_LEADSPC | SMFIP_NR_MAIL)),
        frame('O', pack('NNN', 6, $needed, SMFIP_HDR_LEADSPC)) =~ s/\A.{4}//sr, 'only required option bits are echoed';
    is say_frame($socket, 'M', "\0"),                         'c', 'null MAIL FROM still initializes transaction';
    is say_frame($socket, 'R', "<$to>\0"),                    'c', 'known envelope recipient authorized';
    is say_frame($socket, 'L', "Subject\0  two\0"),           'c', 'leading spaces accepted';
    is say_frame($socket, 'L', "X-Empty\0\0"),                'c', 'empty value accepted';
    is say_frame($socket, 'L', "X-Fold\0 first\n\tsecond\0"), 'c', 'folded header accepted';
    is say_frame($socket, 'L', "X-Overnet-Intake-Token\0ignored synthetic header\0"), 'c',
        'a harmless duplicate-token fixture is not part of stored bytes';
    is say_frame($socket, 'N'), 'c', 'header boundary';
    is say_frame($socket, 'B', "body\x00\xff\r\n"), 'c', 'binary body accepted';
    my $removed = say_frame($socket, 'E');
    is $removed, 'm' . pack('N', 1) . "X-Overnet-Intake-Token\0\0", 'existing token header removed first';
    my $header = answer($socket);
    like $header, qr/\AhX-Overnet-Intake-Token\0 [a-f0-9]{64}\0\z/a, 'emits a single leading space on the issued token';
    my ($wire_token) = $header =~ / ([0-9a-f]{64})\0\z/a;
    is answer($socket), 'c', 'Postfix may queue only after the binding is recorded';
    my (undef, $wire_bytes) = Overnet::Adapter::Postfix::Intake::resolve($ledger, $wire_token, $to, $mime);
    is $wire_bytes, $mime, 'wire callbacks reconstruct the expected exact bytes';
    close $socket;
    waitpid $pid, 0;
    ($socket, $pid) = start_peer();
    say_frame($socket, 'O', pack('NNN', 6, $needed, SMFIP_HDR_LEADSPC));
    is say_frame($socket, 'M', "\0"),          'c', 'begin message with no retained headers';
    is say_frame($socket, 'R', "<$second>\0"), 'c', 'authorize second envelope recipient';
    is say_frame($socket, 'N'), 'c', 'empty header section';
    my $body = "plain\r\n";
    is say_frame($socket, 'B', $body), 'c', 'body after empty header section';
    my $issued = say_frame($socket, 'E');
    my ($empty_token) = $issued =~ / ([0-9a-f]{64})\0\z/a;
    ok defined($empty_token), 'binding recorded for empty header section';
    is answer($socket), 'c', 'intake allows queueing';
    my $queued = "Received: local fixture\r\nX-Overnet-Intake-Token: $empty_token\r\n\r\n$body";
    my ($parsed_token, $parsed_bytes) = Overnet::Adapter::Postfix::Intake::queue_boundary($queued);
    is $parsed_bytes, "\r\n$body", 'delivery reconstructs the single separator';
    my ($empty_meta, $empty_bytes) =
        Overnet::Adapter::Postfix::Intake::resolve($ledger, $parsed_token, $second, $parsed_bytes);
    is $empty_bytes, $parsed_bytes, 'exact intake bytes resolve at delivery';
    close $socket;
    waitpid $pid, 0;
    ($socket, $pid) = start_peer();
    my $failure = say_frame($socket, 'O', pack('NNN', 6, $needed, 0));
    unlike $failure, qr/\AO/, 'missing required leading-space option cannot negotiate successfully';
    close $socket;
    waitpid $pid, 0;
    alarm 0;
};

subtest 'restart on a persistent Unix socket path' => sub {
    plan skip_all => 'local sandbox prohibits binding Unix listeners'
        if $ENV{OVERNET_TEST_NO_UNIX_LISTEN};
    my $path = "$dir/intake.sock";
    my %running;
    my $start = sub {
        my $pid = fork;
        die "fork: $!" unless defined $pid;
        if (!$pid) {
            open STDERR, '>', '/dev/null' or POSIX::_exit(75);
            my $status = Overnet::Adapter::Postfix::Intake::main(args => ['serve', $ledger, $path, $to, $second],);
            POSIX::_exit($status);
        }
        $running{$pid} = 1;
        return $pid;
    };
    my $wait = sub ($pid) {
        my $deadline = clock_gettime(CLOCK_MONOTONIC) + 5;
        while (clock_gettime(CLOCK_MONOTONIC) < $deadline) {
            if (waitpid($pid, WNOHANG) == $pid) {
                delete $running{$pid};
                return $?;
            }
            sleep .01;
        }
        die "listener process did not exit";
    };
    my $ready = sub ($pid) {
        my $deadline = clock_gettime(CLOCK_MONOTONIC) + 5;
        while (clock_gettime(CLOCK_MONOTONIC) < $deadline) {
            if (waitpid($pid, WNOHANG) == $pid) {
                delete $running{$pid};
                die "listener process exited before readiness: $?";
            }
            my $peer = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path, Blocking => 0);
            if ($peer) {
                $peer->blocking(1);
                my $flags = pack('NNN', 6, SMFIF_ADDHDRS | SMFIF_CHGHDRS, SMFIP_HDR_LEADSPC);
                is say_frame($peer, 'O', $flags), "O$flags", 'listener negotiates a real connection';
                close $peer;
                return;
            }
            sleep .01;
        }
        die "listener did not become ready";
    };
    my $ok;
    {
        local $SIG{ALRM} = sub { die "listener test timed out\n" };
        alarm 20;
        $ok = eval {

            # A listener not started by the adapter has no sibling lock.
            my $foreign = IO::Socket::UNIX->new(Type => SOCK_STREAM, Local => $path, Listen => 4)
                or die "cannot bind Unix socket: $!";
            my @identity = lstat $path;
            is $wait->($start->()), 75 << 8, 'does not replace a different live listener';
            is_deeply [(lstat $path)[0, 1]], [@identity[0, 1]], 'foreign socket remains in place';
            close $foreign;

            my $first = $start->();
            $ready->($first);
            @identity = lstat $path;
            is $wait->($start->()), 75 << 8, 'second adapter cannot acquire the live listener lock';
            is_deeply [(lstat $path)[0, 1]], [@identity[0, 1]], 'first adapter keeps its socket';
            kill 'TERM', $first;
            is $wait->($first), 0, 'PMilter listener stops cleanly';
            ok -S $path, 'ordinary shutdown leaves the socket pathname';

            my $second = $start->();
            $ready->($second);
            kill 'TERM', $second;
            is $wait->($second), 0, 'restarted listener stops cleanly again';

            unlink $path or die $!;
            open my $file, '>', $path or die $!;
            print {$file} "ordinary file\n";
            close $file;
            is $wait->($start->()), 75 << 8, 'does not replace a non-socket path';
            ok -f $path, 'non-socket pathname remains intact';
            1;
        };
        alarm 0;
    }
    my $error = $@;
    for my $pid (keys %running) {
        kill 'TERM', $pid;
        eval { $wait->($pid) };
        if ($running{$pid}) {
            kill 'KILL', -$pid, $pid;
            waitpid $pid, 0;
        }
    }
    ok $ok, 'listener lifecycle exercised' or diag $error;
};

done_testing;
