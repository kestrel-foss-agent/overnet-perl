use strictures 2;

use File::Temp qw(tempdir);
use FindBin;
use IO::Socket::UNIX;
use JSON ();
use Test2::V0;

use Net::Nostr::Key;
use Overnet::Relay::Store::File;

my $JSON = JSON->new->utf8->canonical;
my $KEY  = Net::Nostr::Key->new;

sub _event {
    my (%args) = @_;
    return $KEY->create_event(
        kind       => exists $args{kind}       ? $args{kind}       : 1,
        created_at => exists $args{created_at} ? $args{created_at} : 1_700_000_000,
        content    => exists $args{content}    ? $args{content}    : 'payload',
        tags       => exists $args{tags}       ? $args{tags}       : [],
    );
}

sub _lines {
    my ($path) = @_;
    open my $fh, '<:raw', $path or die "open $path: $!";
    my $raw = do { local $/ = undef; <$fh> };
    close $fh;
    if (!(defined $raw && length $raw)) {
        return [];
    }
    return [split /\n/mx, $raw];
}

sub _ids {
    my ($store) = @_;
    return [sort map { $_->id } @{$store->all_events || []}];
}

subtest 'assignment evidence is local, immutable and survives file compaction' => sub {
    my $path          = tempdir(CLEANUP => 1) . '/authority.json';
    my $store         = Overnet::Relay::Store::File->new(path => $path);
    my $event         = _event();
    my $assignment_id = 'a' x 64;
    for my $args ([undef, $assignment_id], [20, []], [20, 'bad'], ['bad', $assignment_id], [{}, undef]) {
        like dies { $store->store($event, @{$args}) }, qr/Invalid acceptance/, 'invalid local evidence refused';
    }
    ok !-f $path,                                 'invalid evidence never appended';
    ok $store->store($event, 20, $assignment_id), 'record acceptance under assignment';
    my $receipt = {event_id => $event->id, accepted_at => 20, assignment_id => $assignment_id};
    $store->acceptance_for($event->id)->{assignment_id} = 'c' x 64;
    ok !$store->store($event, 30, 'b' x 64), 'duplicate cannot replace admission evidence';
    is $store->acceptance_for($event->id), $receipt, 'stored receipt is independent of caller changes';
    $store = Overnet::Relay::Store::File->new(path => $path);
    is $store->acceptance_for($event->id), $receipt, 'original receipt after replay';
    $store->store(_event(content => 'force rewrite'), 21);
    $store = Overnet::Relay::Store::File->new(path => $path);
    is $store->acceptance_for($event->id), $receipt, 'original receipt after compaction';
    $store->delete_by_id($event->id);
    $store->store($event, 40);
    is $store->acceptance_for($event->id), {event_id => $event->id, accepted_at => 40}, 'no stale assignment';
    $store->clear;
    ok !$store->acceptance_for($event->id), 'clear removes evidence';
};

subtest 'appends one record per store instead of rewriting the whole file' => sub {
    my $dir   = tempdir(CLEANUP => 1);
    my $path  = "$dir/store.json";
    my $store = Overnet::Relay::Store::File->new(path => $path);

    $store->store(_event(content => 'one', created_at => 1_700_000_001));
    my $after_one = _lines($path);
    is scalar(@{$after_one}), 1, 'one record line after first store';
    my $first_line = $after_one->[0];

    $store->store(_event(content => 'two', created_at => 1_700_000_002));
    my $after_two = _lines($path);
    is scalar(@{$after_two}), 2,           'second store appends a second line';
    is $after_two->[0],       $first_line, 'the first record is not rewritten on the second store';
};

subtest 'round-trips stored events across reload' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $path = "$dir/store.json";

    my @events = map { _event(content => "e$_", created_at => 1_700_000_000 + $_) } (1 .. 3);
    my $store  = Overnet::Relay::Store::File->new(path => $path);
    $store->store($_) for @events;

    my $reloaded = Overnet::Relay::Store::File->new(path => $path);
    is _ids($reloaded), [sort map { $_->id } @events], 'reloaded store has the same events';
};

subtest 'replacement is one record and does not collapse other history' => sub {
    my $path    = tempdir(CLEANUP => 1) . '/replace.json';
    my $store   = Overnet::Relay::Store::File->new(path => $path, max_events => 3);
    my @history = map { _event(kind => 39000, tags => [[d => 'group']], created_at => $_) } 1, 2;
    $store->store($_, 20, 'a' x 64) for @history;
    my $old = _event(kind => 0, created_at => 3);
    my $new = _event(kind => 0, created_at => 4);
    $store->store($old, 30);
    ok $store->replace_event($old->id, $new, 40), 'replace in a full store without evicting unrelated history';
    is scalar @{_lines($path)}, 4, 'three additions and one replacement';
    my $ids      = [sort map { $_->id } (@history, $new)];
    my $reloaded = Overnet::Relay::Store::File->new(path => $path, max_events => 3, require_complete => 1);

    for my $copy ($store, $reloaded) {
        is _ids($copy), $ids, 'both historical versions and the new profile remain';
        is $copy->acceptance_for($new->id), {event_id => $new->id, accepted_at => 40}, 'new admission time';
        ok !$copy->acceptance_for($old->id), 'predecessor receipt removed';
        is $copy->acceptance_for($_->id)->{assignment_id}, 'a' x 64, 'assignment receipt preserved' for @history;
    }
    is scalar @{_lines($path)}, 4, 'replay never appends another record';
};

subtest 'invalid replacements cannot drop a different event' => sub {
    my $path     = tempdir(CLEANUP => 1) . '/invalid.json';
    my $store    = Overnet::Relay::Store::File->new(path => $path);
    my $old      = _event(kind => 30001, tags => [[d => 'A']]);
    my $new      = _event(kind => 30001, tags => [[d => 'A']], content => 'new');
    my $other    = _event(kind => 30001, tags => [[d => 'B']]);
    my $foreign  = Net::Nostr::Key->new->create_event(kind => 30001, tags => [[d => 'A']], content => 'foreign');
    my $ordinary = _event();
    $store->store($_) for ($old, $ordinary);

    for my $id (undef, [], '0' x 64) {
        ok !$store->replace_event($id, $new, 10), 'unknown predecessor refused';
    }
    for my $event ($old, $foreign, $other, _event(kind => 0)) {
        ok !$store->replace_event($old->id, $event, 10), 'duplicate or mismatched replacement refused';
    }
    ok !$store->replace_event($ordinary->id, _event(content => 'other'), 10),
        'ordinary records have no replacement slot';
    like dies { $store->replace_event($old->id, $new, 'bad') }, qr/Invalid acceptance time/, 'validate before writing';
    is scalar @{_lines($path)}, 2, 'all refusals leave the log unchanged';
    open my $fh, '>>:raw', $path or die "open $path: $!";
    print {$fh} $JSON->encode(['replace', $old->id, $other->to_hash, 10]) . "\n" or die "write: $!";
    close $fh                                                                    or die "close: $!";
    like dies { Overnet::Relay::Store::File->new(path => $path) }, qr/Invalid replacement/,
        'bad log cannot delete another slot';
};

subtest 'a delete tombstone survives reload' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $path = "$dir/store.json";

    my $keep   = _event(content => 'keep',   created_at => 1_700_000_010);
    my $remove = _event(content => 'remove', created_at => 1_700_000_011);

    my $store = Overnet::Relay::Store::File->new(path => $path);
    $store->store($keep);
    $store->store($remove);
    $store->delete_by_id($remove->id);

    my $reloaded = Overnet::Relay::Store::File->new(path => $path);
    is _ids($reloaded), [$keep->id], 'deleted event does not come back after reload';
};

subtest 'loads the legacy single-array store format' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $path = "$dir/store.json";

    my @events = map { _event(content => "legacy$_", created_at => 1_700_000_020 + $_) } (1 .. 2);
    open my $fh, '>:raw', $path or die "open $path: $!";
    print {$fh} $JSON->encode([map { $_->to_hash } @events]) or die "write $path: $!";
    close $fh;

    my $store = Overnet::Relay::Store::File->new(path => $path);
    is _ids($store), [sort map { $_->id } @events], 'legacy array format loads all events';

    # The first write normalizes the legacy file, and subsequent writes append.
    my $added = _event(content => 'legacy-add', created_at => 1_700_000_099);
    $store->store($added);
    my $reloaded = Overnet::Relay::Store::File->new(path => $path);
    is _ids($reloaded), [sort map { $_->id } (@events, $added)], 'normalized store keeps legacy plus new events';
};

subtest 'compacts the log so the file stays bounded under churn' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $path = "$dir/store.json";

    my $store = Overnet::Relay::Store::File->new(path => $path);
    my @all   = map { _event(content => "c$_", created_at => 1_700_100_000 + $_) } (0 .. 299);
    $store->store($_) for @all;
    $store->delete_by_id($all[$_]->id) for (0 .. 249);

    my $live = 300 - 250;
    is scalar(@{$store->all_events}), $live, 'live event count is correct after churn';

    my $lines = _lines($path);
    ok scalar(@{$lines}) < 550, 'compaction keeps the file well below the total operation count'
        or diag 'line count: ' . scalar(@{$lines});

    my $reloaded = Overnet::Relay::Store::File->new(path => $path);
    is scalar(@{$reloaded->all_events}), $live, 'reloaded store matches the live set after compaction';
};

subtest 'clear empties the persisted store' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $path = "$dir/store.json";

    my $store = Overnet::Relay::Store::File->new(path => $path);
    $store->store(_event(content => 'gone', created_at => 1_700_000_030));
    $store->clear;

    my $reloaded = Overnet::Relay::Store::File->new(path => $path);
    is scalar(@{$reloaded->all_events}), 0, 'cleared store is empty after reload';
};

subtest 'max_events eviction persists across reload' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $path = "$dir/store.json";

    my $store  = Overnet::Relay::Store::File->new(path => $path, max_events => 2);
    my @events = map { _event(content => "m$_", created_at => 1_700_000_040 + $_) } (1 .. 3);
    $store->store($_) for @events;

    is scalar(@{$store->all_events}), 2, 'store retains only max_events events';

    my $reloaded = Overnet::Relay::Store::File->new(path => $path, max_events => 2);
    is _ids($reloaded), _ids($store), 'reloaded store matches the evicted live set';
};

subtest 'constructor validates argument shapes' => sub {
    my $dir = tempdir(CLEANUP => 1);

    ok(Overnet::Relay::Store::File->new({path => "$dir/hashref.json"}), 'hashref arguments are accepted');
    like dies { Overnet::Relay::Store::File->new('odd') },
        qr/constructor\ arguments\ must\ be\ a\ hash\ or\ hash\ reference/mx,
        'odd argument lists are rejected';
    like dies { Overnet::Relay::Store::File->new }, qr/path\ is\ required/mx, 'a path is required';
    like dies { Overnet::Relay::Store::File->new(path => q{}) }, qr/path\ is\ required/mx, 'an empty path is rejected';
    like dies { Overnet::Relay::Store::File->new(path => {}) },  qr/path\ is\ required/mx, 'a ref path is rejected';
};

subtest 'duplicate stores and missing deletions append nothing' => sub {
    my $dir   = tempdir(CLEANUP => 1);
    my $path  = "$dir/store.json";
    my $store = Overnet::Relay::Store::File->new(path => $path);

    my $event = _event(content => 'once', created_at => 1_700_000_050);
    is $store->store($event), 1, 'the first store is accepted';
    ok !$store->store($event), 'a duplicate store is refused';
    is scalar(@{_lines($path)}), 1, 'the duplicate did not append a record';

    ok !$store->delete_by_id('f' x 64), 'deleting an unknown id reports nothing deleted';
    is scalar(@{_lines($path)}), 1, 'the missing deletion did not append a tombstone';
};

subtest 'load tolerates blank lines and a torn final record' => sub {
    my $dir   = tempdir(CLEANUP => 1);
    my $path  = "$dir/store.json";
    my $event = _event(content => 'survivor', created_at => 1_700_000_060);

    open my $fh, '>:raw', $path or die "open $path: $!";
    print {$fh} $JSON->encode([q{+}, $event->to_hash]) . "\n\n" . '["+", {"torn'
        or die "write $path: $!";
    close $fh;

    my $store = Overnet::Relay::Store::File->new(path => $path);
    is _ids($store), [$event->id], 'the intact record loads despite the blank and torn lines';

    my $added = _event(content => 'after torn', created_at => 1_700_000_061);
    $store->store($added);
    my $reloaded = Overnet::Relay::Store::File->new(path => $path);
    is _ids($reloaded), [sort ($event->id, $added->id)], 'the first write normalizes the file and drops the torn tail';
};

subtest 'load rejects genuinely corrupt store files' => sub {
    my $dir = tempdir(CLEANUP => 1);

    my $_written = sub {
        my ($name, $content) = @_;
        my $path = "$dir/$name";
        open my $fh, '>:raw', $path or die "open $path: $!";
        print {$fh} $content or die "write $path: $!";
        close $fh;
        return $path;
    };

    my $event      = _event(content => 'trailer', created_at => 1_700_000_070);
    my $event_line = $JSON->encode([q{+}, $event->to_hash]) . "\n";

    my $torn_middle = $_written->('torn-middle.json', '["+", {"torn' . "\n" . $event_line);
    like dies { Overnet::Relay::Store::File->new(path => $torn_middle) },
        qr/Invalid\ relay\ store\ file/mx, 'an undecodable non-final line is corruption';

    my $non_array = $_written->('non-array.json', "{\"not\":\"a record\"}\n");
    like dies { Overnet::Relay::Store::File->new(path => $non_array) },
        qr/must\ contain\ array\ records/mx, 'a non-array record is rejected';

    my $unrecognized = $_written->('unrecognized.json', "[\"x\",\"y\"]\n");
    like dies { Overnet::Relay::Store::File->new(path => $unrecognized) },
        qr/contains\ an\ unrecognized\ record/mx, 'an unknown record tag is rejected';

    my $bad_tombstone = $_written->('bad-tombstone.json', "[\"-\",{}]\n");
    like dies { Overnet::Relay::Store::File->new(path => $bad_tombstone) },
        qr/contains\ an\ unrecognized\ record/mx, 'a tombstone without a scalar id is rejected';
};

subtest 'legacy corruption fails closed and empty legacy stores stay appendable' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $path = "$dir/store.json";

    my $event = _event(content => 'legacy junk sibling', created_at => 1_700_000_080);
    open my $fh, '>:raw', $path or die "open $path: $!";
    print {$fh} $JSON->encode([$event->to_hash, 'junk', 42]) . "\n" or die "write $path: $!";
    close $fh;

    like dies { Overnet::Relay::Store::File->new(path => $path) },
        qr/Invalid event in legacy relay store/, 'corrupt legacy evidence is not silently discarded';

    my $empty_path = "$dir/empty-legacy.json";
    open my $empty_fh, '>:raw', $empty_path or die "open $empty_path: $!";
    print {$empty_fh} "[]\n" or die "write $empty_path: $!";
    close $empty_fh;

    my $empty_store = Overnet::Relay::Store::File->new(path => $empty_path);
    is scalar(@{$empty_store->all_events}), 0, 'an empty legacy array loads no events';

    my $added = _event(content => 'first real record', created_at => 1_700_000_081);
    $empty_store->store($added);
    my $reloaded = Overnet::Relay::Store::File->new(path => $empty_path);
    is _ids($reloaded), [$added->id], 'a store loaded from a recordless file accepts appends';
};

subtest 'unreadable store paths are reported' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $path = "$dir/store.sock";
    IO::Socket::UNIX->new(Local => $path, Listen => 1)
        or skip_all "Can't create a unix socket for the unreadable-path case: $!";

    like dies { Overnet::Relay::Store::File->new(path => $path) },
        qr/Can't\ open\ relay\ store\ file .* for\ reading/mx,
        'a path that exists but cannot be opened croaks on load';
};

subtest 'unopenable append paths are reported' => sub {
    my $dir   = tempdir(CLEANUP => 1);
    my $event = _event(content => 'never lands', created_at => 1_700_000_090);

    my $dir_backed = Overnet::Relay::Store::File->new(path => "$dir/blocked");
    mkdir "$dir/blocked" or die "mkdir $dir/blocked: $!";
    like dies { $dir_backed->store($event) },
        qr/Can't\ open\ relay\ store\ file .* for\ appending/mx,
        'an unopenable store path croaks on append';
};

subtest 'append write failures are reported' => sub {
    skip_all 'no writable /dev/full fault-injection device'
        if !(-c '/dev/full' && -w '/dev/full');

    my $dir   = tempdir(CLEANUP => 1);
    my $event = _event(content => 'never lands', created_at => 1_700_000_091);

    my $close_fail = Overnet::Relay::Store::File->new(path => "$dir/close-fail.json");
    $close_fail->path('/dev/full');
    like dies { $close_fail->store($event) },
        qr/Can't\ sync\ relay\ store\ file/mx,
        'a small append croaks when the durability flush fails';

    my $print_fail = Overnet::Relay::Store::File->new(path => "$dir/print-fail.json");
    $print_fail->path('/dev/full');
    my $oversized = _event(content => 'x' x 70_000, created_at => 1_700_000_092);
    like dies { $print_fail->store($oversized) },
        qr/Can't\ append\ to\ relay\ store\ file/mx,
        'an append larger than the write buffer croaks at print';
};

# Loading the legacy format leaves the store needing a full rewrite, so the
# next mutation compacts instead of appending.
sub _legacy_store {
    my ($dir, $name, %event_args) = @_;
    my $path  = "$dir/$name";
    my $event = _event(created_at => 1_700_000_100, %event_args);
    open my $fh, '>:raw', $path or die "open $path: $!";
    print {$fh} $JSON->encode([$event->to_hash]) . "\n" or die "write $path: $!";
    close $fh;
    return Overnet::Relay::Store::File->new(path => $path);
}

subtest 'unwritable compaction targets are reported' => sub {
    my $dir  = tempdir(CLEANUP => 1);
    my $next = _event(content => 'compaction trigger', created_at => 1_700_000_101);

    my $blocked_tmp = _legacy_store($dir, 'blocked-tmp.json', content => 'small');
    {
        no warnings 'redefine';
        local *Overnet::Relay::Store::File::tempfile = sub { die 'Cannot create temporary store' };
        like dies { $blocked_tmp->store($next) }, qr/Cannot create temporary store/,
            'temp creation failure prevents the mutation';
    }

    my $rename_fail = _legacy_store($dir, 'rename-fail.json', content => 'small');
    mkdir "$dir/rename-target" or die "mkdir: $!";
    $rename_fail->path("$dir/rename-target");
    like dies { $rename_fail->store($next) },
        qr/Can't\ rename\ relay\ store\ temp\ file/mx,
        'a store path that cannot be replaced croaks at rename';
};

subtest 'compaction write failures are reported' => sub {
    skip_all 'no writable /dev/full fault-injection device'
        if !(-c '/dev/full' && -w '/dev/full');

    my $dir  = tempdir(CLEANUP => 1);
    my $next = _event(content => 'compaction trigger', created_at => 1_700_000_102);

    for my $content ('small', 'y' x 70_000) {
        my $store = _legacy_store($dir, 'write-fail-' . length($content), content => $content);
        no warnings 'redefine';
        local *Overnet::Relay::Store::File::tempfile = sub {
            open my $fh, '>:raw', '/dev/full' or die $!;
            return ($fh, '/dev/full');
        };
        like dies { $store->store($next) }, qr/Can't (?:sync|write) relay store temp file/,
            'failed compaction write or sync prevents publication';
        like dies { $store->all_events }, qr/unavailable after a persistence failure/,
            'failed store refuses subsequent reads';
    }
};

subtest 'missing store directories are created on first write' => sub {
    my $dir   = tempdir(CLEANUP => 1);
    my $path  = "$dir/nested/deeper/store.json";
    my $store = Overnet::Relay::Store::File->new(path => $path);

    my $event = _event(content => 'nested', created_at => 1_700_000_110);
    $store->store($event);
    ok -f $path, 'the store file lands in the created directory';
    is _ids(Overnet::Relay::Store::File->new(path => $path)), [$event->id], 'the nested store reloads';
};

subtest 'periodic compaction failure poisons the store without losing its durable append' => sub {
    my $dir   = tempdir(CLEANUP => 1);
    my $path  = "$dir/periodic.json";
    my $store = Overnet::Relay::Store::File->new(path => $path);
    my $first = _event(content => 'first', created_at => 1_700_000_111);
    my $next  = _event(content => 'next',  created_at => 1_700_000_112);
    $store->store($first);
    $store->{_records_on_disk} = 127;
    {
        no warnings 'redefine';
        local *Overnet::Relay::Store::File::tempfile = sub { die 'Cannot compact store' };
        like dies { $store->store($next) }, qr/Cannot compact store/, 'failed periodic compaction is reported';
    }
    like dies { $store->all_events }, qr/unavailable after a persistence failure/,
        'the failed instance refuses subsequent reads';
    is [sort @{_ids(Overnet::Relay::Store::File->new(path => $path))}], [sort ($first->id, $next->id)],
        'reopening recovers both records already appended durably';
};

subtest 'new stores and backups limit access even under a permissive umask' => sub {
    my $dir     = tempdir(CLEANUP => 1);
    my $source  = "$dir/state/source.jsonl";
    my $backup  = "$dir/archive/backup.jsonl";
    my $mask    = umask 0000;
    my $missing = dies { Overnet::Relay::Store::File->new(path => $source, require_complete => 1) };
    like $missing, qr/Missing relay store/, 'an absent backup is not an empty store';
    my $event = _event();
    my $store = Overnet::Relay::Store::File->new(path => $source);
    $store->store($event, 1234, 'd' x 64);
    umask $mask;
    is((stat $source)[2] & 0777,      0600, 'owner-only source');
    is((stat "$dir/state")[2] & 0777, 0700, 'private new store directory');
    my $script = "$FindBin::Bin/../bin/overnet-relay-backup.pl";
    my $run    = sub {
        open my $pipe, '-|', 'sh', '-c', 'umask 000; exec "$@" 2>&1', 'sh', $^X, $script,
            '--source-store-file', $source, '--backup-file', $backup
            or die "backup: $!";
        my $output = do { local $/ = undef; <$pipe> };
        return [close($pipe) ? 1 : 0, $output];
    };
    is $run->(), [1, "$backup\n"], 'backup succeeds';
    is((stat $backup)[2] & 0777,        0600, 'new backup does not inherit loose umask');
    is((stat "$dir/archive")[2] & 0777, 0700, 'private new archive directory');
    my $saved = Overnet::Relay::Store::File->new(path => $backup, require_complete => 1);
    is $saved->acceptance_for($event->id), $store->acceptance_for($event->id), 'historical receipt preserved';
    my $original = _lines($backup);
    open my $broken, '>>:raw', $source or die $!;
    print {$broken} '["+",{"torn' or die $!;
    close $broken                 or die $!;
    like dies { Overnet::Relay::Store::File->new(path => $source, require_complete => 1) }, qr/Invalid relay store/,
        'strict replay rejects a torn tail';
    is $run->()->[0],   0,         'backup refuses interrupted append';
    is _lines($backup), $original, 'torn snapshot cannot replace a good backup';
    open my $forged, '>:raw', $source or die $!;
    print {$forged} $JSON->encode(['+', {%{$event->to_hash}, content => 'changed'}]) . "\n" or die $!;
    close $forged                                                                           or die $!;
    is $run->()->[0],                           0,         'a malformed signature or hash blocks replacement';
    is _lines($backup),                         $original, 'previous backup remains usable';
    is [glob "$dir/archive/.overnet-backup-*"], [],        'staged failures cleaned up';
};

subtest 'backup write failure preserves the previous file' => sub {
    plan skip_all => 'the injected file-size limit uses the Linux shell' if $^O ne 'linux';
    my $dir = tempdir(CLEANUP => 1);
    my ($source, $backup) = map {"$dir/$_"} qw(source.jsonl backup.jsonl);
    my $fresh = _event(content => 'x' x 4_096);
    my $old   = _event(content => 'previous backup');
    Overnet::Relay::Store::File->new(path => $source)->store($fresh);
    Overnet::Relay::Store::File->new(path => $backup)->store($old);
    chmod 0640, $backup or die "Can't set backup mode: $!";
    my $previous = _lines($backup);
    my $script   = "$FindBin::Bin/../bin/overnet-relay-backup.pl";
    my @args     = ($^X, $script, '--source-store-file', $source, '--backup-file', $backup);

    open my $limited, '-|', 'sh', '-c', 'trap "" XFSZ; ulimit -f 2 || exit 99; exec "$@" 2>&1', 'sh', @args
        or die "Can't start limited backup: $!";
    my $diagnostic = do { local $/ = undef; <$limited> };
    ok !close($limited), 'copy reports a failure';
    like $diagnostic, qr/File\ too\ large/mxs, 'a write failure interrupted the copy';
    is _lines($backup),                                         $previous,  'the previous backup bytes are intact';
    is _ids(Overnet::Relay::Store::File->new(path => $backup)), [$old->id], 'the previous event is readable';
    is [glob "$dir/.overnet-backup-*"],                         [],         'the failed copy leaves no temporary file';

    open my $normal, '-|', @args or die "Can't start backup: $!";
    is scalar <$normal>, "$backup\n", 'the successful command prints the backup path';
    ok close($normal), 'a normal backup succeeds';
    is _lines($backup), _lines($source), 'the replacement contains the complete source';
    my $backup_mode = (stat $backup)[2] & 0777;
    is $backup_mode,                                            0600, 'replacement removes preexisting group access';
    is _ids(Overnet::Relay::Store::File->new(path => $backup)), [$fresh->id], 'the new event is readable';

    my $link = "$dir/linked.jsonl";
    symlink $backup, $link or die "Can't set up backup symlink: $!";
    open my $alias, '-|', 'sh', '-c', 'exec "$@" 2>&1', 'sh', $^X, $script,
        '--source-store-file', $source, '--backup-file', $link
        or die "Can't start backup: $!";
    my $link_error = do { local $/ = undef; <$alias> };
    ok !close($alias), 'a symbolic link is not replaced or followed';
    like $link_error, qr/regular\ file/mxs, 'the diagnostic names the expected destination type';
    ok -l $link, 'the link stays in place';
};

done_testing;
