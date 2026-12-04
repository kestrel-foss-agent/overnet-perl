use strictures 2;
use Test2::V0;

use Errno qw(EAGAIN EINTR EINVAL EWOULDBLOCK);
use FindBin;
use IO::Socket::INET;
use IO::Socket::SSL qw(SSL_VERIFY_PEER);
use IO::Socket::SSL::Utils qw(CERT_create CERT_free KEY_free);
use IO::Select;
use POSIX qw(WNOHANG);
use Time::HiRes ();
use Overnet::Program::LiveHandoff;
use Overnet::Program::LiveHandoff::StreamHost;
use Overnet::Program::LiveHandoff::WorkerIPC;
use Overnet::Program::Runtime;
use Overnet::Program::Services;
use JSON ();
use Scalar::Util qw(refaddr);
use MIME::Base64 qw(encode_base64 decode_base64);
use Overnet::Authority::Delegation;
use Overnet::Core::Nostr;
use IPC::Open3 qw(open3);
use Symbol qw(gensym);
use File::Temp qw(tempdir);
use Digest::SHA qw(sha256_hex);
use File::Spec;
use Overnet::Program::LiveHandoff::ReleaseSelector;

{
  package Local::SocketWorker;

  use Moo;
  use Carp qw(croak);
  use English qw(-no_match_vars);
  use IO::Select;
  use IPC::Open3;
  use POSIX qw(WNOHANG);
  use Symbol qw(gensym);
  use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime sleep);

  has version  => (is => 'ro', required => 1);
  has generation => (is => 'ro');
  has staged_release => (is => 'ro');
  has trusted_libraries => (is => 'ro');
  has ipc        => (is => 'rw');
  has on_stage => (is => 'ro');
  has pid      => (is => 'rw');
  has reader   => (is => 'rw');
  has writer   => (is => 'rw');
  has errors   => (is => 'rw');

  no Moo;

  sub start {
    my ($self) = @_;
    my ($r, $w);
    my $err = gensym;
    my $pid;
    if ($self->staged_release) {
      my $launch = Overnet::Program::LiveHandoff::ReleaseSelector->launch(
        staged => $self->staged_release, generation => $self->generation, trusted_libraries => $self->trusted_libraries,
      );
      ($pid, $r, $w, $err) = @{$launch}{qw(pid reader writer errors)};
    } else {
      my @argv = $self->generation
        ? ("-I$FindBin::Bin/../lib", "$FindBin::Bin/program-fixtures/duplex-ipc-worker.pl", $self->version, $self->generation)
        : ("$FindBin::Bin/program-fixtures/handoff-worker.pl", $self->version);
      $pid = open3($w, $r, $err, $EXECUTABLE_NAME, @argv);
    }
    if ($self->generation) {
      $self->ipc(Overnet::Program::LiveHandoff::WorkerIPC->new(
        reader => $r, writer => $w, generation => $self->generation,
      ));
    }
    $self->errors($err);
    $self->pid($pid);
    $self->reader($r);
    $self->writer($w);
    return;
  }

  sub stop {
    my ($self) = @_;
    if ($self->pid) {
      close $self->writer;
      close $self->reader;
      close $self->errors;
      my $pid = $self->pid;
      if (!_wait_for_exit($pid, 0.1)) {
        kill 'TERM', $pid;
        if (!_wait_for_exit($pid, 0.2)) {
          kill 'KILL', $pid;
          croak "fixture worker was not reaped\n" if !_wait_for_exit($pid, 2);
        }
      }
      $self->pid(undef);
    }
    return;
  }

  sub _wait_for_exit {
    my ($pid, $seconds) = @_;
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + $seconds;
    while (clock_gettime(CLOCK_MONOTONIC) < $deadline) {
      my $reaped = waitpid $pid, WNOHANG;
      return 1 if $reaped != 0;
      sleep 0.01;
    }
    return 0;
  }

  sub DESTROY {
    my ($self) = @_;
    $self->stop;
    return;
  }

  sub rpc {
    my ($self, $msg, $deadline) = @_;
    local $SIG{PIPE} = 'IGNORE';
    my $wait = $deadline - clock_gettime(CLOCK_MONOTONIC);
    croak "IPC write deadline\n" if $wait <= 0 || !IO::Select->new($self->writer)->can_write($wait);
    # One short atomic pipe write per request; only one request is in flight.
    my $sent = syswrite $self->writer, "$msg\n";
    croak "IPC write failed\n" if !defined $sent || $sent != length($msg) + 1;
    $wait = $deadline - clock_gettime(CLOCK_MONOTONIC);
    croak "IPC read deadline\n" if $wait <= 0 || !IO::Select->new($self->reader)->can_read($wait);
    my $len = sysread $self->reader, my $reply, 256;
    croak "IPC worker failed\n" if !$len || $reply !~ /\A([^\n]*)\n\z/xsm;
    return $1;
  }

  sub ready {
    my ($self, $deadline) = @_;
    return $self->ipc->ready($deadline) if $self->ipc;
    return !$self->on_stage || $self->rpc('ready', $deadline) eq 'ready';
  }

  sub state_format {
    my ($self) = @_;
    return $self->ipc->state_format if $self->ipc;
    return 'total-v1';
  }

  sub accepts_state_format {
    my ($self, $format) = @_;
    return $self->ipc->accepts_state_format($format) if $self->ipc;
    return $format eq 'total-v1';
  }

  sub snapshot {
    my ($self, $deadline) = @_;
    return $self->ipc->snapshot($deadline) if $self->ipc;
    return $self->rpc('get', $deadline);
  }

  sub restore {
    my ($self, $format, $bytes, $deadline) = @_;
    $self->on_stage->() if $self->on_stage;
    return $self->ipc->restore($format, $bytes, $deadline) if $self->ipc;
    return $self->rpc("set $bytes", $deadline) eq 'stored';
  }

  sub dispatch {
    my ($self, $request) = @_;
    return $self->ipc->dispatch($request) if $self->ipc;
    return $self->rpc("request $request", clock_gettime(CLOCK_MONOTONIC) + 3);
  }
}

sub connection {
  my ($listener) = @_;
  my $client = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $listener->sockport, Timeout => 3)
    or die "fixture connect failed\n";
  my $server = $listener->accept or die "fixture accept failed\n";
  return ($client, $server);
}

sub send_line {
  my ($socket, $line) = @_;
  my $count = syswrite $socket, "$line\n";
  die "fixture write failed\n" if !defined $count || $count != length($line) + 1;
  return;
}

sub read_line {
  my ($socket) = @_;
  my $line = q{};
  # Read one framed line without consuming a later client's request.
  for (1 .. 256) {
    die "fixture read deadline\n" if !IO::Select->new($socket)->can_read(3);
    my $count = sysread $socket, my $byte, 1;
    die "fixture read failed\n" if !$count;
    return $line if $byte eq "\n";
    $line .= $byte;
  }
  die "fixture line exceeds limit\n";
}

sub serve_one {
  my ($controller, $server) = @_;
  send_line($server, $controller->dispatch(read_line($server)));
  return;
}

my $listener = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 4)
  or die "fixture listen failed\n";
my ($client, $server) = connection($listener);
my $old = Local::SocketWorker->new(version => 'one');
$old->start;
my $controller = Overnet::Program::LiveHandoff->new(worker => $old);
send_line($client, 1);
serve_one($controller, $server);
is(read_line($client), 'one:1:1', 'existing socket served by first subprocess');

my ($fresh, $fresh_server);
my $crash = Local::SocketWorker->new(version => 'crash', on_stage => sub { send_line($client, 2) });
$crash->start;
is($controller->replace_worker($crash), {status => 'restore_failed'}, 'real candidate exits during restore');
$crash->stop;
serve_one($controller, $server);
is(read_line($client), 'one:2:2', 'same socket resumes with old process, no replay');

my $new = Local::SocketWorker->new(
  version  => 'two',
  on_stage => sub {
    my $prefix = syswrite $client, '3';
    die "fixture partial frame write failed\n" if !defined $prefix || $prefix != 1;
    ($fresh, $fresh_server) = connection($listener);
    send_line($fresh, 4);
  },
);
$new->start;
isnt($old->pid, $new->pid, 'replacement runs in a different process');
is($controller->replace_worker($new), {status => 'committed', retired => $old}, 'restore and readiness commit');
$old->stop;
send_line($client, q{}); # Finish the request that began during staging.
serve_one($controller, $server);
serve_one($controller, $fresh_server);
is(read_line($client), 'two:3:3', 'same socket finishes a split frame with restored state');
is(read_line($fresh), 'two:4:4', 'new socket connects and sends while handoff is staged');
ok(!IO::Select->new($client, $fresh)->can_read(0), 'no extra replies');
$new->stop;

subtest 'production stream host keeps a partially read request across worker replacement' => sub {
  my ($client, $server) = connection($listener);
  my $active = Local::SocketWorker->new(version => 'one');
  $active->start;
  # Existing fixture RPC uses the frame as its first argument. Install the
  # thin host-facing adapter here rather than duplicating process management.
  no warnings 'redefine';
  my $worker_dispatch = Local::SocketWorker->can('dispatch');
  local *Local::SocketWorker::dispatch = sub {
    my ($worker, $id, $frame) = @_;
    die "unexpected session id\n" if $id ne 'irc-like-session';
    return $worker_dispatch->($worker, $frame);
  };
  my $host = Overnet::Program::LiveHandoff::StreamHost->new({
    worker => $active, max_sessions => 1, max_frame_bytes => 32, max_snapshot_bytes => 128,
  });
  $host->attach('irc-like-session', $server);
  send_line($client, 11);
  is($host->serve_one('irc-like-session'), 'served', 'host writes the old worker reply');
  is(read_line($client), 'one:11:1', 'original socket observes first worker');

  my $crash = Local::SocketWorker->new(
    version => 'crash', on_stage => sub { send_line($client, 12) },
  );
  $crash->start;
  is($host->replace_worker($crash)->{status}, 'restore_failed', 'failed candidate does not take over');
  is($host->serve_one('irc-like-session'), 'served', 'host still serves buffered client traffic');
  is(read_line($client), 'one:12:2', 'same socket, old worker, and preserved state after failed restore');
  $crash->stop;

  is(syswrite($client, '1'), 1, 'client starts next frame on the same socket');
  is($host->serve_one('irc-like-session', timeout_ms => 30), 'idle',
    'host reads but does not dispatch the incomplete frame');
  my $replacement = Local::SocketWorker->new(version => 'two');
  $replacement->start;
  isnt($replacement->pid, $active->pid, 'candidate has a different process');
  is($host->replace_worker($replacement), {status => 'committed', retired => $active},
    'healthy candidate receives and commits the old state');
  my $first_pid = $active->pid;
  $active->stop;
  is(waitpid($first_pid, WNOHANG), -1, 'old worker was reaped');
  send_line($client, '3');
  is($host->serve_one('irc-like-session'), 'served', 'host completes frame after replacement');
  is(read_line($client), 'two:13:3', 'same socket completes the split frame once with preserved count');
  ok(!IO::Select->new($client)->can_read(0), 'no duplicate reply');

  close $client;
  is($host->serve_one('irc-like-session'), 'closed', 'clean client EOF releases the session');
  $replacement->stop;
};

subtest 'duplex routing keeps two established peers across abort and commit' => sub {
  my ($alice, $as) = connection($listener);
  my ($bob, $bs) = connection($listener);
  my $active = Local::SocketWorker->new(version => 'old');
  $active->start;
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $active, duplex_max_bytes => 44);
  my $aid = $host->_attach_recipient($as);
  my $bid = $host->_attach_recipient($bs);
  no warnings 'redefine';
  my $original = Local::SocketWorker->can('dispatch');
  my @events;
  local *Local::SocketWorker::dispatch = sub {
    my ($worker, $event) = @_;
    push @events, join(':', @{$event}{qw(kind origin octets sequence)});
    my $proof = $original->($worker, $event->{sequence});
    return [
      {recipient => $aid, octets => "a:$proof"},
      {recipient => $aid, octets => 'x'},
      {recipient => $bid, octets => "b:$proof"},
    ];
  };
  is($host->_dispatch_source('relay-fixture', 'first')->{overflow}, [], 'source produces output without client input');
  is(syswrite($alice, 'par'), 3, 'client sends only the first part of its next frame');
  is($host->_dispatch_input($aid, 25), 'idle', 'incomplete input remains buffered');
  my $bad = Local::SocketWorker->new(version => 'crash');
  $bad->start;
  is($host->replace_worker($bad)->{status}, 'restore_failed', 'failed restore aborts');
  $bad->stop;
  is($host->_drain_recipient($bid, 1000), 'served', 'abort preserves pending output');
  is(read_line($bob), 'b:old:1:1', 'only Bob-specific source output reaches Bob');
  my $next = Local::SocketWorker->new(version => 'new');
  $next->start;
  is($host->replace_worker($next)->{status}, 'committed', 'different worker takes over');
  $active->stop;
  send_line($alice, 'tial');
  is($host->_dispatch_input($aid, 1000)->{status}, 'settled', 'original Alice socket completes split frame');
  is($host->_drain_recipient($aid, 1000), 'served', 'commit preserves pending output');
  is([map { read_line($alice) } 1..4], [qw(a:old:1:1 x a:new:2:2 x)], 'per-recipient bytes stay in order');
  is($host->_drain_recipient($bid, 1000), 'served', 'Bob gets next output on original socket too');
  is(read_line($bob), 'b:new:2:2', 'only Bob-specific later output reaches Bob');
  is(\@events, ['source:relay-fixture:first:1', "client:$aid:partial:2"], 'each settled event dispatched once');
  ok(!IO::Select->new($alice, $bob)->can_read(0), 'no crossing or duplicate output');
  $host->close_session($_) for ($aid, $bid);
  close $alice;
  close $bob;
  $next->stop;
};

subtest 'backpressure isolates the slow peer and uncertain dispatch never retries' => sub {
  my ($fast, $fs) = connection($listener);
  my ($slow, $ss) = connection($listener);
  my $worker = Local::SocketWorker->new(version => 'unused');
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker, duplex_max_bytes => 8);
  my $fid = $host->_attach_recipient($fs);
  my $sid = $host->_attach_recipient($ss);
  no warnings 'redefine';
  my $attempts = 0;
  local *Local::SocketWorker::dispatch = sub {
    my ($ignored, $event) = @_;
    ++$attempts;
    die "private worker exception\n" if $event->{octets} eq 'uncertain';
    return [{recipient => $fid, octets => 'FAST'}, {recipient => $sid, octets => 'SLOW'}];
  };
  is($host->_dispatch_source('mock', 'one')->{overflow}, [], 'both peers accept first batch');
  is($host->_drain_recipient($fid, 1000), 'served', 'only fast peer drains');
  is(read_line($fast), 'FAST', 'fast peer receives first output');
  is($host->_dispatch_source('mock', 'two')->{overflow}, [$sid], 'only slow peer exceeds bound');
  is($host->_drain_recipient($fid, 1000), 'served', 'fast peer can still drain');
  is(read_line($fast), 'FAST', 'fast peer receives second output');
  is(sysread($slow, my $unused, 1), 0, 'slow peer observes connection close');
  my ($fresh, $fresh_server) = connection($listener);
  my $rid = $host->_attach_recipient($fresh_server);
  isnt($rid, $sid, 'new peer does not reuse the closed recipient ID');
  is($host->_dispatch_source('mock', 'three')->{overflow}, [], 'stale recipient output is ignored');
  ok(!IO::Select->new($fresh)->can_read(0), 'new peer gets no prior recipient bytes');
  my $error = dies { $host->_dispatch_source('mock', 'uncertain') };
  like($error, qr/duplex settlement failed/, 'uncertain settlement is detected');
  unlike($error, qr/private worker exception/, 'uncertain result is sanitized');
  like(dies { $host->_dispatch_source('mock', 'uncertain') }, qr/duplex dispatch unavailable/, 'never redispatch uncertainty');
  is($host->replace_worker(Local::SocketWorker->new(version => 'next'))->{status},
    'dispatch_uncertain', 'uncertainty also prevents replacement');
  is($attempts, 4, 'exactly one uncertain dispatch was attempted');
  is($host->_drain_recipient($fid, 1000), 'served', 'previously queued bytes still drain');
  is(read_line($fast), 'FAST', 'previously settled output still arrives');
  ok(!IO::Select->new($fast)->can_read(0), 'uncertainty yields no extra output');
  $host->close_session($_) for ($fid, $rid);
  close $fast;
  close $slow;
  close $fresh;
};

subtest 'invalid batch admits no prefix' => sub {
  my ($peer, $server) = connection($listener);
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => Local::SocketWorker->new(version => 'unused'));
  my $id = $host->_attach_recipient($server);
  no warnings 'redefine';
  local *Local::SocketWorker::dispatch = sub {
    return [{recipient => $id, octets => 'valid'}, {recipient => $id, octets => "invalid\nframe"}];
  };
  like(dies { $host->_dispatch_source('mock', 'event') }, qr/duplex settlement failed/, 'batch rejected whole');
  is($host->_drain_recipient($id, 1000), 'served', 'no pending output');
  ok(!IO::Select->new($peer)->can_read(0), 'valid prefix was not queued');
  $host->close_session($id);
  close $peer;
};

sub tls_fixture {
  my ($ca, $ca_key) = CERT_create(CA => 1, subject => {commonName => 'Loopback handoff-only CA'});
  my ($cert, $key) = CERT_create(
    issuer => [$ca, $ca_key], purpose => 'server', subject => {commonName => 'localhost'},
    subjectAltNames => [['DNS', 'localhost']],
  );
  my $pair = sub {
    my ($client, $server) = connection($listener);
    my $ssl_server = IO::Socket::SSL->start_SSL(
      $server, SSL_server => 1, SSL_startHandshake => 0, SSL_cert => $cert, SSL_key => $key,
    ) or die "fixture TLS server setup failed";
    my $ssl_client = IO::Socket::SSL->start_SSL(
      $client, SSL_startHandshake => 0, SSL_verify_mode => SSL_VERIFY_PEER,
      SSL_ca => [$ca], SSL_verifycn_name => 'localhost', SSL_verifycn_scheme => 'http',
    ) or die "fixture TLS client setup failed";
    $ssl_server->blocking(0);
    $ssl_client->blocking(0);
    my ($client_done, $server_done);
    for (1 .. 300) {
      $client_done ||= $ssl_client->connect_SSL;
      $server_done ||= $ssl_server->accept_SSL;
      return ($ssl_client, $ssl_server) if $client_done && $server_done;
      Time::HiRes::sleep(0.01);
    }
    die "fixture TLS handshake deadline";
  };
  my $line = sub {
    my ($sock) = @_;
    my $buffer = q{};
    my $until = Time::HiRes::time() + 2;
    my $wants_write = 0;
    while (length($buffer) < 1024 && Time::HiRes::time() < $until) {
      my $poll = IO::Select->new($sock);
      my $ready = $wants_write ? $poll->can_write(0.1) : ($sock->pending || $poll->can_read(0.1));
      next if !$ready;
      my $n = $sock->sysread(my $byte, 1);
      if (!defined $n && ($sock->want_read || $sock->want_write)) {
        $wants_write = $sock->want_write;
        next;
      }
      die "fixture TLS read failed: " . $sock->errstr if !$n;
      $wants_write = 0;
      return $buffer if $byte eq "\n";
      $buffer .= $byte;
    }
    die "fixture TLS line limit";
  };
  return ($pair, $line, $ca, $ca_key, $cert, $key);
}

subtest 'host keeps two verified TLS connections across abort and worker replacement' => sub {
  my ($pair, $line, $ca, $ca_key, $cert, $key) = tls_fixture();
  my ($alice, $as) = $pair->();
  my ($bob, $bs) = $pair->();
  my $worker = Local::SocketWorker->new(version => 'old', generation => 31);
  $worker->start;
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker, max_frame_bytes => 16);
  my $aid = $host->_attach_recipient($as, tls => 1);
  my $bid = $host->_attach_recipient($bs, tls => 1);
  my ($unopened_peer, $unopened_socket) = connection($listener);
  my $unopened = IO::Socket::SSL->start_SSL(
    $unopened_socket, SSL_server => 1, SSL_startHandshake => 0, SSL_cert => $cert, SSL_key => $key,
  ) or die "fixture pending TLS setup failed";
  like(dies { $host->_attach_recipient($unopened, tls => 1) }, qr/completed TLS handshake required/,
    'host refuses a wrapped socket without a completed handshake');
  $unopened->close(SSL_no_shutdown => 1);
  close $unopened_peer;
  my @before = map { [fileno($_), $_->get_sslversion, $_->get_fingerprint] } ($alice, $bob);
  no warnings 'redefine';
  my $record = ('x' x 16) . "\nfollow\n";
  is($alice->syswrite($record), length($record), 'two application frames written in one encrypted operation');
  is($host->_dispatch_input($aid, 1000)->{status}, 'settled', 'first TLS frame routed');
  ok($as->pending > 0, 'TLS library holds decrypted bytes beyond socket readiness');
  ok(!IO::Select->new($as)->can_read(0), 'kernel fd has no additional encrypted bytes to read');
  is($host->_dispatch_input($aid, 1000)->{status}, 'settled', 'decrypted frame routed without fd readiness');
  is($bob->syswrite('par'), 3, 'other peer sends only a split TLS frame prefix');
  is($host->_dispatch_input($bid, 25), 'idle', 'host retains partial decrypted input');
  my $bad = Local::SocketWorker->new(version => 'crash', generation => 32);
  $bad->start;
  is($host->replace_worker($bad)->{status}, 'restore_failed', 'failed restore aborts without changing TLS');
  $bad->stop;
  is($host->_drain_recipient($bid, 1000), 'served', 'queued TLS output remains after abort');
  is([$line->($bob), $line->($bob)], [qw(b:old:1:1 b:old:2:2)], 'Bob receives only his own queued TLS records');
  my $next = Local::SocketWorker->new(version => 'next', generation => 33);
  $next->start;
  isnt($next->pid, $worker->pid, 'candidate is a different worker process');
  is($host->replace_worker($next)->{status}, 'committed', 'new worker commits without touching TLS connections');
  $worker->stop;
  is($bob->syswrite("tial\n"), 5, 'original Bob connection completes split frame');
  is($host->_dispatch_input($bid, 1000)->{status}, 'settled', 'candidate handles split frame once');
  is($host->_dispatch_source('tls-fixture', 'event')->{status}, 'settled', 'source event fans out through TLS');
  is($host->_drain_recipient($aid, 1000), 'served', 'Alice queue survived abort and commit');
  is([map { $line->($alice) } 1 .. 4], [qw(a:old:1:1 a:old:2:2 a:next:3:3:p a:next:4:4)], 'Alice sees ordered TLS output from both workers');
  is($host->_drain_recipient($bid, 1000), 'served', 'Bob continues on his original TLS stream');
  is([$line->($bob), $line->($bob)], [qw(b:next:3:3:p b:next:4:4)], 'Bob sees only his own post-commit output');
  is([map { [fileno($_), $_->get_sslversion, $_->get_fingerprint] } ($alice, $bob)], \@before,
    'both original client TLS objects, descriptors and verified peers are unchanged');
  is($next->snapshot(Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + 1), '4:4',
    'real worker settled four consecutive events across the swap');
  subtest 'cross-direction WANT is retried with the same TLS payload' => sub {
    my $original_write = IO::Socket::SSL->can('syswrite');
    my $original_read  = IO::Socket::SSL->can('sysread');
    my $original_wants_read = IO::Socket::SSL->can('want_read');
    my $original_wants_write = IO::Socket::SSL->can('want_write');
    my $write_need_read = 0;
    my $read_need_write = 0;
    my @writes;
    local *IO::Socket::SSL::syswrite = sub {
      my ($sock, $payload) = @_;
      return $original_write->(@_) if $sock != $as;
      push @writes, $payload;
      if (@writes == 1) {
        $write_need_read = 1;
        return undef;
      }
      $write_need_read = 0;
      return $original_write->(@_);
    };
    local *IO::Socket::SSL::sysread = sub {
      my ($sock) = @_;
      return $original_read->(@_) if $sock != $as;
      if ($read_need_write == 0) {
        $read_need_write = 1;
        return undef;
      }
      $read_need_write = 2;
      return $original_read->(@_);
    };
    local *IO::Socket::SSL::want_read = sub {
      return 1 if $_[0] == $as && $write_need_read;
      return $original_wants_read->(@_);
    };
    local *IO::Socket::SSL::want_write = sub {
      return 1 if $_[0] == $as && $read_need_write == 1;
      return $original_wants_write->(@_);
    };
    is($host->_dispatch_source('tls-fixture', 'one')->{status}, 'settled', 'first TLS frame queued');
    is($host->_drain_recipient($aid, 25), 'pending', 'write waits for read readiness, not write readiness');
    is($host->_dispatch_input($aid, 25), 'pending', 'no application read while TLS write must be retried');
    is($host->_dispatch_source('tls-fixture', 'two')->{status}, 'settled', 'more output can queue during WANT');
    is($alice->syswrite("forced\n"), 7, 'peer supplies read readiness');
    is($host->_drain_recipient($aid, 1000), 'served', 'TLS write retries and drains');
    is(\@writes, ["a:next:5:5\n", "a:next:5:5\n", "a:next:6:6\n"], 'retry sees identical bytes, no appended payload');
    is([$line->($alice), $line->($alice)], [qw(a:next:5:5 a:next:6:6)], 'real TLS sends the two outputs once in order');
    is($host->_dispatch_input($aid, 1000)->{status}, 'settled', 'TLS read can ask for write readiness before completion');
    is($read_need_write, 2, 'read retried after injected cross-direction WANT');
    is($next->snapshot(Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + 1), '7:7',
      'worker consumes retried TLS input only once');
  };
  $host->close_session($_) for ($aid, $bid);
  $_->close(SSL_no_shutdown => 1) for ($alice, $bob);
  $next->stop;
  CERT_free($_) for ($cert, $ca);
  KEY_free($_) for ($key, $ca_key);
};

{
  package Local::StableIRCFixture;

  our @ISA = ('Overnet::Program::IRC::Server');

  sub _request {
    my ($self, %args) = @_;
    return $self->{fixture_services}->dispatch_request(
      $args{method}, $args{params},
      permissions => [qw(subscriptions.read overnet.emit_private_message adapters.use nostr.read nostr.write overnet.emit_event overnet.emit_state overnet.emit_capabilities events.read events.append)],
      session_id => 'stable-irc-fixture',
      program_id => 'overnet.program.irc_server',
    );
  }

  sub _send_client_line {
    my ($self, $id, $line) = @_;
    return 0 if !defined $line;
    push @{$self->{fixture_actions}}, {recipient => $id, octets => "$line\r"};
    return 1;
  }
}

sub stage_test_irc_release {
  my ($directory, $marker, %args) = @_;
  die "invalid fixture release marker" if $marker !~ /\Airc-(?:old|next|crash|broken)\z/mxs;
  open my $source, '<:raw', "$FindBin::Bin/program-fixtures/duplex-ipc-worker.pl" or die "read release template";
  my $bytes;
  my $size = sysread($source, $bytes, 65_537);
  close $source or die "close release template";
  die "fixture release template exceeds limit" if !defined $size || !$size || $size > 65_536;
  $bytes =~ s/my \(\$version, \$generation\) = \@ARGV;/my \$version = '$marker'; my (\$generation) = \@ARGV;/ms
    or die "fixture release template is incompatible";
  $bytes = qq{BEGIN { die "fixture startup failure" }\n} . $bytes if $marker eq 'irc-broken';
  my $expected = sha256_hex($bytes);
  my $selected = "$directory/$expected.pl";
  open my $out, '>:raw', "$directory/artifact.pending" or die "stage release";
  print {$out} $bytes, ($args{damaged} ? "# damaged\n" : q{}) or die "write release";
  close $out or die "close staged release";
  chmod 0400, "$directory/artifact.pending" or die "protect fixture release";
  rename "$directory/artifact.pending", $selected or die "stage fixture artifact atomically";
  open my $selector, '>:raw', "$directory/desired.pending" or die "open pending fixture selector";
  print {$selector} "$expected\n" or die "write fixture selector";
  close $selector or die "close fixture selector";
  rename "$directory/desired.pending", "$directory/desired" or die "select desired fixture release atomically";
  my $stage = eval {
    Overnet::Program::LiveHandoff::ReleaseSelector->stage(selector => "$directory/desired", releases => $directory);
  };
  if (!$stage) {
    return {status => 'digest_mismatch'} if $@ =~ /local release digest mismatch/;
    die $@;
  }
  if ($args{replace_after_verify}) {
    open my $different, '>:raw', "$directory/replacement" or die "open alternate fixture bytes";
    print {$different} "die qq{not the authorized worker\\n};\n" or die "write alternate fixture bytes";
    close $different or die "close alternate fixture bytes";
    rename "$directory/replacement", $selected or die "replace artifact pathname";
  }
  return {status => 'staged', handle => $stage, digest => $expected};
}

subtest 'local release selector rejects untrusted input shapes' => sub {
  my $directory = tempdir(CLEANUP => 1);
  my $selector = "$directory/desired";
  my $stage = sub { return Overnet::Program::LiveHandoff::ReleaseSelector->stage(selector => $selector, releases => $directory) };
  like(dies { $stage->() }, qr/could not open/, 'missing selector fails closed');
  open my $out, '>:raw', "$directory/alternate" or die "open fixture selector";
  print {$out} "../not-a-digest\n" or die "write fixture selector";
  close $out or die "close fixture selector";
  symlink "$directory/alternate", $selector or die "make symlink";
  like(dies { $stage->() }, qr/could not open/, 'selector never follows final symlink');
  unlink $selector or die "remove symlink";
  rename "$directory/alternate", $selector or die "install invalid selector";
  like(dies { $stage->() }, qr/invalid local release selector/, 'selector cannot name a path or command');
  my $large_script = 'x' x 32_769;
  my $large_digest = sha256_hex($large_script);
  open my $selection, '>', $selector or die "open bounded fixture selector";
  print {$selection} "$large_digest\n" or die "write bounded fixture selector";
  close $selection or die "close bounded fixture selector";
  open my $large, '>', "$directory/$large_digest.pl" or die "open oversized fixture";
  print {$large} $large_script or die "write oversized fixture";
  close $large or die "close oversized fixture";
  like(dies { $stage->() }, qr/invalid local release input size/, 'oversized artifact is rejected before accepting its bytes');
  like(dies { Overnet::Program::LiveHandoff::ReleaseSelector->launch(staged => {}, generation => 1) },
    qr/invalid staged local release/, 'launch requires an opaque handle from successful verification');
};

subtest 'actual IRC SASL and registered commands survive on the original verified TLS sockets' => sub {
  skip_all 'Opt-in proof needs IRC Server on PERL5LIB' if !$ENV{OVERNET_TEST_IRC_HANDOFF};
  my $has_irc = eval { require Overnet::Program::IRC::Server; 1 };
  ok($has_irc, 'IRC Server source checkout is loadable') or return;
  my ($pair, $line, $ca, $ca_key, $cert, $key) = tls_fixture();
  my ($alice, $as) = $pair->();
  my ($bob, $bs) = $pair->();
  my $release_dir = $ENV{OVERNET_TEST_IRC_RELEASE} ? tempdir(CLEANUP => 1) : undef;
  my $release = sub {
    my ($version, $generation) = @_;
    return Local::SocketWorker->new(version => $version, generation => $generation) if !$release_dir;
    my $staged = stage_test_irc_release($release_dir, $version);
    is($staged->{status}, 'staged', "$version staged as separate digest-pinned artifact");
    is(Overnet::Program::LiveHandoff::ReleaseSelector->digest($staged->{handle}), $staged->{digest},
      'verified staged handle is bound to the operator-selected digest');
    my @libs = grep { -d $_ } map { File::Spec->rel2abs($_) } grep { !ref $_ } @INC;
    return Local::SocketWorker->new(version => 'ignored', generation => $generation,
      staged_release => $staged->{handle}, trusted_libraries => \@libs);
  };
  my $stable_pid = $$;
  my $active = $release->('irc-old', 61);
  $active->start;
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $active->ipc);
  my $aid = $host->_attach_recipient($as, tls => 1);
  my $bid = $host->_attach_recipient($bs, tls => 1);
  my %nick = ($aid => 'alice', $bid => 'bob');
  my %peer = ($aid => $alice, $bid => $bob);
  my %client_keys = map { $_ => Overnet::Core::Nostr->generate_key } ($aid, $bid);
  my ($relay_proc, $relay_url, $snap_key);
  if ($ENV{OVERNET_TEST_IRC_RELAY}) {
    require Net::Nostr::Client;
    require Net::Nostr::Group;
    my $reserve = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1)
      or die "fixture relay port reservation failed";
    my $port = $reserve->sockport;
    close $reserve;
    $relay_url = "ws://127.0.0.1:$port";
    $snap_key = Overnet::Core::Nostr->generate_key;
    my $err = gensym;
    my $pid = open3(my $in, my $out, $err, $^X, "$FindBin::Bin/../../relay-perl/t/authoritative-nip29-relay.pl",
      '--host', '127.0.0.1', '--port', $port, '--relay-url', $relay_url, '--snapshot-pubkey', $snap_key->pubkey_hex);
    $relay_proc = Local::SocketWorker->new(version => 'relay', pid => $pid, reader => $out, writer => $in, errors => $err);
    my $connected;
    for (1 .. 100) {
      $connected = eval {
        my $probe = Net::Nostr::Client->new;
        $probe->connect($relay_url);
        $probe->disconnect;
        1;
      };
      last if $connected;
      Time::HiRes::sleep(0.03);
    }
    die "authority relay fixture did not become ready" if !$connected;
    my @members = map { $client_keys{$_}->pubkey_hex } ($aid, $bid);
    my $now = int(time) - 10;
    my @seed = (
      Net::Nostr::Group->metadata(pubkey => $snap_key->pubkey_hex, group_id => 'ops', created_at => $now, closed => 1),
      Net::Nostr::Group->admins(pubkey => $snap_key->pubkey_hex, group_id => 'ops', created_at => $now + 1,
        members => [{pubkey => $members[0], roles => ['irc.operator']}]),
      Net::Nostr::Group->members(pubkey => $snap_key->pubkey_hex, group_id => 'ops', created_at => $now + 2, members => \@members),
    );
    for my $item (@seed) {
      my $unsigned = $item->to_hash;
      my $event = $snap_key->create_event_hash(map { $_ => $unsigned->{$_} } qw(kind content tags created_at));
      ok(Overnet::Core::Nostr->publish_event(relay_url => $relay_url, event => $event, timeout_ms => 1000)->{accepted},
        'real loopback relay accepts seeded authority snapshot');
    }
  }
  my $runtime = Overnet::Program::Runtime->new;
  my $services = Overnet::Program::Services->new(runtime => $runtime);
  my $irc = Local::StableIRCFixture->new;
  $irc->{fixture_services} = $services;
  $irc->{config} = {
    network => 'overnet', server_name => 'irc.example.test', adapter_config => {authority_profile => 'nip29'},
  };
  my (%key_addr, %route_addr, %identity);
  if ($relay_url) {
    $irc->{config}{adapter_id} = 'irc.private-handoff';
    $irc->{config}{adapter_config} = {
      authority_profile => 'nip29', network => 'overnet', group_host => 'groups.example.test',
      channel_groups => {'#ops' => 'ops'}, snapshot_pubkeys => [$snap_key->pubkey_hex],
    };
    $irc->{config}{authority_relay} = {url => $relay_url, poll_interval_ms => 50, query_timeout_ms => 1000};
    $irc->{instance_id} = 'stable-irc-fixture';
    $irc->{signing_key} = Overnet::Core::Nostr->generate_key;
    $runtime->register_adapter_definition(
      adapter_id => 'irc.private-handoff', definition => {kind => 'class', class => 'Overnet::Adapter::IRC',
        lib_dirs => ["$FindBin::Bin/../../adapter-irc-perl/lib"], constructor_args => {}},
    );
    $irc->_open_adapter_session;
  }
  my %observed;
  my $flush = sub {
    my $actions = delete $irc->{fixture_actions};
    my %counts;
    ++$counts{$_->{recipient}} for @{$actions};
    my %output;
    $host->_enqueue_batch($host->_validate_batch($actions));
    for my $target (sort keys %counts) {
      $host->_drain_recipient($target, 1000);
      $output{$target} = [map { $line->($peer{$target}) } 1 .. $counts{$target}];
      push @{$observed{$target}}, @{$output{$target}};
    }
    return \%output;
  };
  my $pump = sub {
    $irc->{fixture_actions} = [];
    my $events = $runtime->drain_runtime_notifications('stable-irc-fixture');
    for my $event (@{$events}) {
      next if $event->{method} ne 'runtime.subscription_event';
      $irc->_handle_subscription_event($event->{params});
    }
    return $flush->();
  };
  # Explicit test embedding: control-plane frames go to the stable production
  # Dispatcher, not by direct calls from the worker or by setting auth fields.
  my $control = sub {
    my ($id, $wire) = @_;
    my $client_side = $peer{$id};
    my $sent = $client_side->syswrite("$wire\r\n");
    die "incomplete control fixture write" if !defined $sent || $sent != length($wire) + 2;
    my $session = $host->{sessions}{$id};
    my $ready = $host->_read_frame($id, $session, Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + 1);
    die "control fixture did not obtain a frame" if $ready ne 'frame';
    my $frame = substr($session->{input}, 0, index($session->{input}, "\n") + 1, q{});
    $frame =~ s/\r?\n\z//mxs;
    $irc->{fixture_actions} = [];
    $irc->_handle_client_line($id, $frame);
    return $flush->()->{$id} || [];
  };
  for my $id ($aid, $bid) {
    my $nick = $nick{$id};
    my $client = $irc->{clients}{$id} = {id => $id, registered => 0, capabilities => {}};
    like(join(q{}, @{$control->($id, 'CAP LS 302')}), qr/\bsasl\b/, "$nick negotiates SASL from original TLS client");
    like(join(q{}, @{$control->($id, 'CAP REQ :sasl')}), qr/\bACK\s+:sasl/, "$nick receives SASL capability ACK");
    $control->($id, "NICK $nick");
    $control->($id, "USER $nick 0 * :$nick");
    like(join(q{}, @{$control->($id, 'WHOIS unavailable')}), qr/\b451\b/, 'registered command unavailable before registration');

    my $challenge_lines = $control->($id, 'AUTHENTICATE NOSTR');
    my @challenge_chunks = map { /\AAUTHENTICATE ([A-Za-z0-9+\/=]+)\r\z/ ? $1 : () } @{$challenge_lines};
    my $challenge = JSON::decode_json(decode_base64(join(q{}, grep { $_ ne '+' } @challenge_chunks)));
    my $key = $client_keys{$id};
    my $auth = Overnet::Authority::Delegation->create_auth_event(
      key => $key, challenge => $challenge->{challenge}, scope => $challenge->{scope},
    );
    $identity{$id} = $key->pubkey_hex;
    my $auth_payload = {auth_event => $auth};
    if ($relay_url) {
      is($challenge->{relay_url}, $relay_url, 'actual SASL challenge binds local relay URL');
      $auth_payload->{delegate_event} = Overnet::Authority::Delegation->create_delegation_grant_event(
        key => $key, relay_url => $relay_url, scope => $challenge->{scope}, delegate_pubkey => $challenge->{delegate_pubkey},
        session_id => $challenge->{session_id}, expires_at => $challenge->{expires_at}, kind => $challenge->{grant_kind}, nick => $nick,
      );
    }
    my $encoded = encode_base64(JSON::encode_json($auth_payload), q{});
    my @chunks = $encoded =~ /.{1,400}/g;
    push @chunks, '+' if length($chunks[-1]) == 400;
    my @auth_output = map { @{$control->($id, "AUTHENTICATE $_")} } @chunks;
    like(join(q{}, @auth_output), qr/\b903\b/, "$nick receives real SASL success over TLS");
    like(join(q{}, @{$control->($id, 'CAP END')}), qr/\b001\b/, "$nick registers over TLS after CAP ends");
    is($client->{authority_pubkey}, $identity{$id}, 'stable host binds verified synthetic identity to the connection');
    $route_addr{$id} = refaddr($runtime->{subscriptions}{'stable-irc-fixture'}{"dm:$id"});
    $key_addr{$id} = refaddr($client->{dm_key});
    ok($key_addr{$id} && $route_addr{$id}, 'real registration creates stable identity and route');
  }
  my ($channel_sub_id, $channel_sub_ref);
  if ($relay_url) {
    for my $id ($aid, $bid) {
      like(join(q{}, @{$control->($id, 'JOIN #ops')}), qr/\bJOIN #ops\b/, "$nick{$id} joins authoritative channel");
      $pump->();
    }
    my $subscriptions = $runtime->{nostr_subscriptions}{'stable-irc-fixture'};
    ($channel_sub_id) = grep { /ops/mxs } keys %{$subscriptions};
    ok(defined $channel_sub_id, 'existing Runtime owner has NIP-29 channel subscription');
    $channel_sub_ref = refaddr($subscriptions->{$channel_sub_id});
  }
  my $channel_message = sub {
    my ($from, $to, $marker) = @_;
    return if !$relay_url;
    $control->($from, "PRIVMSG #ops :$marker");
    my $limit = Time::HiRes::time() + 3;
    while (Time::HiRes::time() < $limit) {
      $pump->();
      last if grep { /\Q$marker\E/mxs } @{$observed{$to} || []};
      Time::HiRes::sleep(0.05);
    }
    $pump->() for (1 .. 2);
    my @to = grep { /\bPRIVMSG #ops :\Q$marker\E\r\z/ms } @{$observed{$to} || []};
    is(scalar @to, 1, "$marker rendered exactly once on recipient's original TLS stream");
    is(scalar(grep { /\bPRIVMSG #ops :\Q$marker\E\r\z/ms } @{$observed{$from} || []}), 0,
      "$marker not echoed back to its origin");
    my @recorded = grep {
      my $payload = $_->{item_type} eq 'event' ? eval { JSON::decode_json($_->{data}{content}) } : undef;
      ref($payload) eq 'HASH' && ($payload->{body}{text} || q{}) eq $marker
    } @{$runtime->emitted_items};
    is(scalar @recorded, 1, "$marker recorded once as a real Overnet Runtime event");
  };
  $channel_message->($aid, $bid, 'before-relay-swap');
  my $wrong_scope = dies {
    $services->dispatch_request('subscriptions.close', {
      session_id => 'stable-irc-fixture', subscription_id => "dm:$bid",
    }, permissions => ['subscriptions.read'], session_id => 'staging-worker');
  };
  is($wrong_scope->{code}, 'protocol.invalid_params', 'claimed session ID cannot override the trusted Runtime owner');
  my $denied = dies {
    $services->dispatch_request('subscriptions.close', {subscription_id => "dm:$bid"},
      permissions => [], session_id => 'stable-irc-fixture');
  };
  is($denied->{code}, 'runtime.permission_denied', 'stable ownership does not bypass method permissions');
  my $alias = Overnet::Program::LiveHandoff::WorkerIPC->new(
    generation => 99, reader => $active->reader, writer => $active->writer,
  );
  is($host->replace_worker($alias)->{status}, 'unbound_candidate', 'cannot relabel the active pipes as another generation');

  my @before = map { [fileno($_), $_->get_sslversion, $_->get_fingerprint] } ($alice, $bob);
  my $ping = sub {
    my ($peer, $recipient, $wire, $token) = @_;
    is($peer->syswrite($wire), length($wire), "write $token on existing TLS connection");
    my $settled = $host->_dispatch_input($recipient, 1000);
    is($settled->{status}, 'settled', "IRC worker settles $token");
    is($host->_drain_recipient($recipient, 1000), 'served', "host flushes result for $token");
    is($line->($peer), "PONG :$token\r", "actual IRC PONG for $token");
  };

  $ping->($alice, $aid, "PING :alice-before\r\n", 'alice-before');
  $ping->($bob, $bid, "PING bob-before\r\n", 'bob-before');
  is($alice->syswrite('PING :alice-'), 12, 'Alice starts a split IRC frame');
  is($host->_dispatch_input($aid, 25), 'idle', 'partial IRC frame remains in the stable host');
  if ($release_dir) {
    is(stage_test_irc_release($release_dir, 'irc-next', damaged => 1)->{status}, 'digest_mismatch',
      'damaged release rejected before launching worker');
    $channel_message->($bid, $aid, 'after-rejected-artifact');
    my $broken = $release->('irc-broken', 62);
    $broken->start;
    is($host->replace_worker($broken->ipc)->{status}, 'candidate_not_ready', 'invalid startup does not displace healthy worker');
    $broken->stop;
    $channel_message->($bid, $aid, 'after-rejected-startup');
  }
  my $abort = $release->('irc-crash', 63);
  $abort->start;
  is($host->replace_worker($abort->ipc)->{status}, 'restore_failed', 'candidate exits during restore');
  is($host->replace_worker($abort->ipc)->{status}, 'stale_generation', 'failed candidate generation is not reused');
  $abort->stop;
  my $after_abort = join(q{}, @{$control->($bid, 'WHOIS alice')});
  like($after_abort, qr/\b311 bob alice\b/, 'production registered WHOIS answers after aborted worker restore');
  like($after_abort, qr/\b330 bob alice\b/, 'WHOIS still reports authenticated account after abort');
  $channel_message->($bid, $aid, 'after-aborted-relay-swap');
  $ping->($bob, $bid, "PING :bob-after-abort\r\n", 'bob-after-abort');
  is($active->snapshot(Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + 1), '3:3',
    'old worker settled the request after failed restore');

  my $next = $release->('irc-next', 64);
  {
    local $ENV{PERL5OPT} = '-MThisMustNeverLoad' if $release_dir;
    $next->start;
  }
  isnt($next->pid, $active->pid, 'exec worker actually replaced');
  is($host->replace_worker($next->ipc)->{status}, 'committed', 'new IRC dispatcher generation activated');
  is($host->replace_worker($active->ipc)->{status}, 'stale_generation', 'retired binding cannot be reactivated');
  $active->stop;
  my $after_commit = join(q{}, @{$control->($bid, 'WHOIS alice')});
  like($after_commit, qr/\b311 bob alice\b/, 'production registered WHOIS answers after worker commit');
  like($after_commit, qr/\b330 bob alice\b/, 'WHOIS still reports authenticated account after commit');
  $ping->($alice, $aid, "after-commit\r\n", 'alice-after-commit');
  my $alice_whois = join(q{}, @{$control->($aid, 'WHOIS bob')});
  like($alice_whois, qr/\b330 alice bob\b/, 'other original client also retains registered account visibility');
  $channel_message->($aid, $bid, 'after-committed-relay-swap');
  $channel_message->($bid, $aid, 'reverse-after-committed-relay-swap');

  $ping->($bob, $bid, "PING bob-after-commit\r\n", 'bob-after-commit');
  is($next->snapshot(Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + 1), '5:5',
    'worker saw five consecutive complete input events once');
  is([map { [fileno($_), $_->get_sslversion, $_->get_fingerprint] } ($alice, $bob)], \@before,
    'same two client sockets and negotiated verified TLS peers');
  ok(!$alice->pending && !$bob->pending && !IO::Select->new($alice, $bob)->can_read(0),
    'no duplicate, cross-recipient, or welcome bytes');
  for my $id ($aid, $bid) {
    is(refaddr($irc->{clients}{$id}{dm_key}), $key_addr{$id}, 'identical key object stays in stable process');
    is(refaddr($runtime->{subscriptions}{'stable-irc-fixture'}{"dm:$id"}), $route_addr{$id},
      'same runtime subscription object survives abort and commit');
  }
  my $candidate = {
    content => JSON::encode_json({
      provenance => {type => 'adapted', protocol => 'irc', origin => 'irc:overnet',
        external_identity => 'alice', limitations => []},
      body => {text => 'bounded local fixture'},
    }),
    tags => [['overnet_ot', 'chat.dm'], ['overnet_oid', 'irc:overnet:dm:bob'], ['overnet_et', 'chat.dm_message']],
  };
  my $accepted = $irc->_emit_private_message_candidate($candidate, originating_client_id => $aid);
  ok($accepted->{accepted}, 'existing stable IRC owner wraps and submits through actual Runtime validation');
  my $notifications = $runtime->drain_runtime_notifications('stable-irc-fixture');
  is([map { $_->{params}{subscription_id} } @{$notifications}], ["dm:$bid"], 'stable recipient route saw exactly one local notification');
  is($runtime->drain_runtime_notifications('retired-worker'), [], 'no worker-owned subscription or notification');
  is($host->_dispatch_source('fixture-ready', 'route-notification')->{status}, 'settled',
    'only a neutral source signal enters the committed worker, not DM credentials or content');
  is($next->snapshot(Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) + 1), '6:6',
    'new bound worker receives source signal once');
  if ($relay_url) {
    my $topic = 'Private post-commit authority topic';
    $control->($aid, "TOPIC #ops :$topic");
    my $deadline = Time::HiRes::time() + 3;
    while (Time::HiRes::time() < $deadline) {
      $pump->();
      last if grep { /\Q$topic\E/mxs } @{$observed{$bid} || []};
      Time::HiRes::sleep(0.05);
    }
    my $topics = Overnet::Core::Nostr->query_events(relay_url => $relay_url,
      filters => [{kinds => [9002], '#h' => ['ops']}], timeout_ms => 1000);
    my @matching = grep {
      my %tags = map { $_->[0] => $_->[1] } @{$_->{tags}};
      ($tags{topic} || q{}) eq $topic && ($tags{overnet_actor} || q{}) eq $identity{$aid}
        && ($tags{overnet_authority} || q{}) eq $irc->{clients}{$aid}{authority_delegate_event_id};
    } @{$topics};
    is(scalar @matching, 1, 'actual relay stores one TOPIC tied to the original authenticated delegation');
    $pump->() for (1 .. 2);
    is(scalar(grep { /\bTOPIC #ops :\Q$topic\E\r\z/ms } @{$observed{$bid} || []}), 1,
      'recipient receives actual relay-carried TOPIC only once');
  }
  if ($relay_url) {
    is(refaddr($runtime->{nostr_subscriptions}{'stable-irc-fixture'}{$channel_sub_id}), $channel_sub_ref,
      'exact channel subscription retained through failed and successful replacement');
  }
  if ($release_dir) {
    is($host->_dispatch_source('release-fixture', 'identity')->{status}, 'settled', 'active staged release answers identity fixture');
    is($host->_drain_recipient($aid, 1000), 'served', 'identity marker uses original TLS stream');
    is($line->($alice), "NOTICE AUTH :fixture worker irc-next\r", 'replacement marker comes from artifact bytes, not launcher argument');
    is($$, $stable_pid, 'stable TLS owner process did not restart');
    like(Overnet::Program::LiveHandoff::ReleaseSelector->digest($next->staged_release), qr/\A[0-9a-f]{64}\z/,
      'healthy process runs the verified release even after replacement of the pathname');
  }
  $irc->_disconnect_client($_) for ($aid, $bid);
  $relay_proc->stop if $relay_proc;
  ok(!$runtime->has_subscription(session_id => 'stable-irc-fixture', subscription_id => "dm:$bid"),
    'explicit client disconnect closes stable runtime subscription');
  $host->close_session($_) for ($aid, $bid);
  $_->close(SSL_no_shutdown => 1) for ($alice, $bob);
  $next->stop;
  CERT_free($_) for ($cert, $ca);
  KEY_free($_) for ($key, $ca_key);
};

subtest 'actual worker reply bounds and generation fence are fail closed' => sub {
  for my $case (qw(stale wrong-id wrong-op oversize truncated late)) {
    my ($client, $server) = connection($listener);
    my $worker = Local::SocketWorker->new(version => $case, generation => 42);
    $worker->start;
    my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker->ipc);
    my $id = $host->_attach_recipient($server);
    like(dies { $host->_dispatch_source('private-fixture', 'safe') }, qr/duplex settlement failed/,
      "$case reply never admits an output batch");
    like(dies { $host->_dispatch_source('private-fixture', 'safe') }, qr/duplex dispatch unavailable/,
      "$case uncertainty is not retried");
    ok(!IO::Select->new($client)->can_read(0), "$case emitted no client bytes");
    is($worker->ipc->request_id, 1, "$case worker was called exactly once");
    $host->close_session($id);
    close $client;
    $worker->stop;
  }
};

subtest 'stream host bounds sessions and preserves pending replies' => sub {
  my $worker = Local::SocketWorker->new(version => 'unused');
  like(dies { Overnet::Program::LiveHandoff::StreamHost->new('invalid') }, qr/constructor arguments/,
    'rejects malformed constructor arguments');
  like(dies { Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker, max_sessions => 0) },
    qr/invalid session count/, 'rejects nonpositive limits');
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker, max_sessions => 2, max_frame_bytes => 4);
  my ($client, $server) = connection($listener);
  like(dies { $host->attach('bad id', $server) }, qr/invalid stream identifier/, 'rejects malformed session ID');
  like(dies { $host->attach('caller', $listener) }, qr/connected raw stream socket required/,
    'does not take ownership of listening sockets');
  my $datagram = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $listener->sockport, Proto => 'udp')
    or die "fixture UDP socket failed\n";
  like(dies { $host->attach('caller', $datagram) }, qr/connected raw stream socket required/,
    'does not treat a connected datagram socket as a stream');
  $host->attach('caller', $server);
  like(dies { $host->attach('caller', $server) }, qr/stream identifier in use/, 'rejects duplicated session ID');
  like(dies { $host->attach('other', $server) }, qr/stream socket already attached/, 'rejects duplicate socket');
  my ($aside, $aside_server) = connection($listener);
  $host->attach('other', $aside_server);
  my ($overflow, $overflow_server) = connection($listener);
  like(dies { $host->attach('overflow', $overflow_server) }, qr/stream session limit reached/, 'enforces bounded admission');
  close $overflow;
  close $overflow_server;
  like(dies { $host->serve_one('missing') }, qr/unknown stream session/, 'missing sessions are rejected');
  like(dies { $host->serve_one('caller', timeout_ms => 0) }, qr/invalid stream I\/O timeout/, 'rejects invalid timeout');

  no warnings 'redefine';
  my @requests;
  local *Local::SocketWorker::dispatch = sub {
    my ($self, $id, $frame) = @_;
    push @requests, $frame;
    Time::HiRes::sleep(0.15) if $frame eq 'first';
    return "R$frame";
  };
  # Buffer at most one frame and retain the reply if dispatch settled after
  # the transport write deadline. It gets flushed on the next turn.
  $host->close_session('caller');
  close $client;
  ($client, $server) = connection($listener);
  my $wide = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker, max_frame_bytes => 8);
  $wide->attach('caller', $server);
  is(syswrite($client, "first\nnext\n"), 11, 'two frames already arriving on the same TCP stream');
  is($wide->serve_one('caller', timeout_ms => 100), 'pending', 'settled reply survives expired output deadline');
  is($wide->serve_one('caller'), 'served', 'next turn flushes the original reply only');
  is(read_line($client), 'Rfirst', 'old reply bytes are sent unchanged');
  is($wide->serve_one('caller'), 'served', 'next request is still available');
  is(read_line($client), 'Rnext', 'second reply follows first');
  is(\@requests, ['first', 'next'], 'each complete frame dispatched once');

  send_line($aside, '12345');
  like(dies { $host->serve_one('other') }, qr/stream request exceeds frame limit/, 'oversized frame closes only its session');
  like(dies { $host->serve_one('other') }, qr/unknown stream session/, 'failed session not reusable');
  $wide->close_session('caller');
  close $client;
  close $aside;
};

subtest 'interrupted polling preserves the admitted frame' => sub {
  my $worker = Local::SocketWorker->new(version => 'unused');
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker);
  my ($client, $server) = connection($listener);
  $host->attach('caller', $server);
  send_line($client, 'kept');
  my $poll = IO::Select->can('can_read');
  my $attempts = 0;
  no warnings 'redefine';
  local *IO::Select::can_read = sub {
    return $poll->(@_) if $attempts++;
    $! = EINTR;
    return;
  };
  local *Local::SocketWorker::dispatch = sub { return $_[2] };
  is($host->serve_one('caller'), 'served', 'poll retries after EINTR');
  is(read_line($client), 'kept', 'frame not lost while retrying');
  for my $error (EINTR, EAGAIN, EWOULDBLOCK, EINVAL) {
    local $! = $error;
    is(!!Overnet::Program::LiveHandoff::StreamHost::_retryable(), $error != EINVAL, "I/O retry classification: $error");
  }
  $host->close_session('caller');
  $host->close_session('caller');
  close $client;
};

subtest 'truncated inputs and worker failures are not replayed' => sub {
  my $worker = Local::SocketWorker->new(version => 'unused');
  my $host = Overnet::Program::LiveHandoff::StreamHost->new(worker => $worker);
  my ($client, $server) = connection($listener);
  $host->attach('caller', $server);
  is(syswrite($client, 'partial'), 7, 'client started a frame');
  close $client;
  like(dies { $host->serve_one('caller') }, qr/truncated stream frame/, 'partial frame at EOF fails closed');

  no warnings 'redefine';
  local *Local::SocketWorker::dispatch = sub {
    my ($self, $id, $frame) = @_;
    return "has\nnewline" if $frame eq 'invalid';
    die "private worker context\n";
  };
  ($client, $server) = connection($listener);
  $host->attach('caller', $server);
  send_line($client, 'invalid');
  like(dies { $host->serve_one('caller') }, qr/invalid stream reply/, 'invalid reply is not sent');
  close $client;

  ($client, $server) = connection($listener);
  $host->attach('caller', $server);
  send_line($client, 'throws');
  is(dies { $host->serve_one('caller') } =~ /stream worker dispatch failed/ ? 1 : 0,
    1, 'worker exception is replaced with generic transport context');
  my $candidate = Local::SocketWorker->new(version => 'unused-candidate');
  is($host->replace_worker($candidate), {status => 'dispatch_uncertain'}, 'uncertain dispatch forbids handoff');
  close $client;
};

sub admit_one {
  my ($pending, $server) = @_;
  return 'full' if @{$pending} >= 1;
  push @{$pending}, read_line($server);
  return 'admitted';
}

for my $case (['commit', 'two', 'committed'], ['abort', 'crash', 'restore_failed']) {
  my ($label, $version, $status) = @{$case};
  subtest "bounded embedding queues preserve order on $label" => sub {
    my ($client, $server) = connection($listener);
    my $active = Local::SocketWorker->new(version => 'one');
    $active->start;
    my $handoff = Overnet::Program::LiveHandoff->new(worker => $active);

    send_line($client, 1);
    my @output = ($handoff->dispatch(read_line($server)));
    send_line($client, 2);
    my @pending;
    is(admit_one(\@pending, $server), 'admitted', 'second request parsed before handoff');
    my $candidate = Local::SocketWorker->new(
      version  => $version,
      on_stage => sub {
        send_line($client, 3);
        is(admit_one(\@pending, $server), 'full', 'do not consume third request when queue is full');
        is(\@pending, ['2'], 'exactly one request admitted during transfer');
        is(\@output, ['one:1:1'], 'settled old reply kept, not reconstructed');
      },
    );
    $candidate->start;
    is($handoff->replace_worker($candidate)->{status}, $status, "handoff reaches $status");
    my $serving = $status eq 'committed' ? 'two' : 'one';

    send_line($server, shift @output);
    push @output, $handoff->dispatch(shift @pending);
    is(admit_one(\@pending, $server), 'admitted', 'third request still waiting on same connection');
    push @output, $handoff->dispatch(shift @pending);
    send_line($server, shift @output) while @output;
    is([map { read_line($client) } 1 .. 3], ['one:1:1', "$serving:2:2", "$serving:3:3"],
      'replies arrive in request order, with one effect each');
    ok(!IO::Select->new($client)->can_read(0), 'no duplicate reply');
    $active->stop;
    $candidate->stop;
  };
}

subtest 'a living worker withholding restore acknowledgment times out and is reaped' => sub {
  my ($client, $server) = connection($listener);
  my $active = Local::SocketWorker->new(version => 'one');
  $active->start;
  my $handoff = Overnet::Program::LiveHandoff->new(worker => $active);
  send_line($client, 1);
  serve_one($handoff, $server);
  is(read_line($client), 'one:1:1', 'first request finishes on old worker');

  my $candidate = Local::SocketWorker->new(version => 'stall', on_stage => sub { send_line($client, 2) });
  $candidate->start;
  my $pid = $candidate->pid;
  is($handoff->replace_worker($candidate, timeout_ms => 1000), {status => 'timed_out'},
    'candidate does not acknowledge before bounded IPC deadline');
  is(read_line($candidate->errors), 'restore waiting', 'candidate reached restore without acknowledging');
  ok(kill(0, $pid), 'candidate remained alive after timeout');
  serve_one($handoff, $server);
  is(read_line($client), 'one:2:2', 'same socket resumes on old worker while candidate is stalled');
  $candidate->stop;
  is(waitpid($pid, WNOHANG), -1, 'candidate already reaped by bounded cleanup');
  ok(!kill(0, $pid), 'candidate does not linger');
  $active->stop;
};

done_testing;
