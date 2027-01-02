use strictures 2;
use File::Temp  qw(tempdir);
use File::Copy  qw(copy);
use DBI         ();
use DBD::SQLite ();
use JSON        ();
use Net::Nostr::Filter;
use Net::Nostr::Key;
use Test2::V0;
use Overnet::Relay;
use Overnet::Relay::Store::SQLite;

my $key = Net::Nostr::Key->new;

sub _event {
    my (%args) = @_;
    return $key->create_event(kind => 1, created_at => 1_750_000_000, content => 'test', tags => [], %args);
}

sub _state {
    my ($time, $text) = @_;
    my @tags = (
        [overnet_v   => '0.1.0'],
        [overnet_et  => 'chat.topic'],
        [overnet_ot  => 'chat.channel'],
        [overnet_oid => 'irc:sqlite:#room'],
        [v           => '0.1.0'],
        [t           => 'chat.topic'],
        [o           => 'chat.channel'],
        [d           => 'irc:sqlite:#room'],
    );
    return _event(
        kind       => 37800,
        created_at => $time,
        tags       => \@tags,
        content    => JSON::encode_json({provenance => {type => 'native'}, body => {text => $text}})
    );
}

sub _db {
    my ($path) = @_;
    return DBI->connect("dbi:SQLite:dbname=$path", q{}, q{}, {RaiseError => 1, PrintError => 0});
}

subtest 'durable exact events, receipts, state markers and quiescent backup' => sub {
    my $dir         = tempdir(CLEANUP => 1);
    my $path        = "$dir/store.sqlite";
    my $store       = Overnet::Relay::Store::SQLite->new(database => $path);
    my $original    = _state(1, 'original');
    my $replacement = _state(2, 'replacement');
    my $receipt_id  = 'a' x 64;
    for my $invalid ([undef, $receipt_id], [20, 'invalid'], ['bad', undef]) {
        like dies { $store->store($original, @{$invalid}) }, qr/Invalid acceptance/, 'invalid receipt rejected';
    }
    ok $store->store($original,  20, $receipt_id), 'stores exact event and assignment';
    ok !$store->store($original, 30, 'b' x 64),    'duplicate does not replace receipt';
    is $store->get_by_id($original->id)->to_hash, $original->to_hash, 'exact signed event retained';
    my $history  = _event(kind => 39000, tags => [[d => 'group']], created_at => 1);
    my $history2 = _event(kind => 39000, tags => [[d => 'group']], created_at => 2);
    ok $store->store($_, 20, $receipt_id),                     'exact versions coexist' for ($history, $history2);
    ok $store->replace_event($original->id, $replacement, 40), 'explicit replacement is atomic';
    ok !$store->get_by_id($original->id),                      'previous state retired';
    ok !$store->acceptance_for($original->id),                 'previous receipt removed';
    my $marker = {id => $original->id, created_at => 1};
    is $store->discarded_state('chat.channel', 'irc:sqlite:#room', $original->pubkey), $marker,
        'discard marker retained';
    my $removal = _event(kind => 7801, tags => [[e => $replacement->id]]);
    ok $store->store($removal, 50),                 'removal stored';
    ok $store->delete_by_id($removal->id),          'removal deleted';
    ok $store->discarded_removal($replacement->id), 'removal discard evidence retained';
    undef $store;

    ok copy($path, "$dir/backup.sqlite"), 'copy quiescent database for restore';
    $store = Overnet::Relay::Store::SQLite->new(database => "$dir/backup.sqlite");
    is $store->get_by_id($replacement->id)->to_hash, $replacement->to_hash, 'restored event exact';
    is $store->acceptance_for($replacement->id), {event_id => $replacement->id, accepted_at => 40}, 'restored receipt';
    is $store->acceptance_for($history->id)->{assignment_id}, $receipt_id, 'restored named assignment';
    ok $store->get_by_id($history2->id), 'restored authoritative version';
    is $store->discarded_state('chat.channel', 'irc:sqlite:#room', $original->pubkey), $marker,
        'restored state discard';
    ok $store->discarded_removal($replacement->id), 'restored removal discard';

    my $db = _db("$dir/backup.sqlite");
    $db->do('CREATE TABLE independent_app (value TEXT)');
    $db->do("INSERT INTO independent_app VALUES ('retained')");
    ok $store->clear, 'clear relay store';
    is $store->event_count, 0, 'all relay events cleared';
    ok !$store->has_named_receipts,                  'all receipts cleared';
    ok !$store->discarded_removal($replacement->id), 'discard evidence cleared';
    is $db->selectrow_array('SELECT value FROM independent_app'), 'retained', 'unrelated table untouched';
};

subtest 'callback exceptions roll back event and evidence; false returns commit' => sub {
    my $path   = tempdir(CLEANUP => 1) . '/transaction.sqlite';
    my $store  = Overnet::Relay::Store::SQLite->new(database => $path);
    my $first  = _state(1, 'first');
    my $second = _state(2, 'second');
    ok $store->store($first, 20), 'original committed';
    like dies {
        $store->with_transaction(
            sub {
                $store->replace_event($first->id, $second, 30);
                die "deliberate callback failure\n";
            }
        );
    }, qr/deliberate callback failure/, 'transaction exception propagated';
    ok $store->get_by_id($first->id),                                                'old event survived rollback';
    ok $store->acceptance_for($first->id),                                           'old receipt survived rollback';
    ok !$store->get_by_id($second->id),                                              'new event not retained';
    ok !$store->acceptance_for($second->id),                                         'new receipt not retained';
    ok !$store->discarded_state('chat.channel', 'irc:sqlite:#room', $first->pubkey), 'discard marker rolled back';
    my $result = $store->with_transaction(sub { $store->store($second, 30); return 0; });
    is $result, 0, 'false callback result returned';
    ok $store->get_by_id($second->id), 'normal false commits';
};

subtest 'bounded writer contention returns unavailable and retry succeeds' => sub {
    my $path  = tempdir(CLEANUP => 1) . '/busy.sqlite';
    my $store = Overnet::Relay::Store::SQLite->new(database => $path);
    my $relay = Overnet::Relay->new(store => $store);
    my $event = _state(time, 'locked');
    my $db    = _db($path);
    $db->do('BEGIN IMMEDIATE');
    my @warnings;
    my $result;
    {
        local $SIG{__WARN__} = sub { push @warnings, @_ };
        $result = $relay->accept_synced_event($event);
    }
    ok !$result->{accepted}, 'unavailable rather than accepted while locked';
    like $result->{message}, qr/^unavailable:/, 'wire error does not expose database details';
    ok @warnings, 'local storage failure diagnosed';
    $db->do('ROLLBACK');
    ok !$store->get_by_id($event->id),                'no event accepted on failed lock';
    ok !$store->acceptance_for($event->id),           'no receipt retained';
    ok $relay->accept_synced_event($event)->{stored}, 'retry after releasing lock succeeds';
    ok $store->acceptance_for($event->id),            'receipt recorded on success';
};

subtest 'transaction scopes and uncertain commit recovery' => sub {
    my $path  = tempdir(CLEANUP => 1) . '/uncertain.sqlite';
    my $store = Overnet::Relay::Store::SQLite->new({database => $path});
    is [$store->with_transaction(sub { return (1, 2) })], [1, 2], 'list results preserved';
    $store->with_transaction(sub { return; });
    like dies {
        $store->with_transaction(
            sub {
                $store->with_transaction(sub { return 1 });
            }
        )
    }, qr/nested transactions/, 'nested transactions refused';

    my $failed = _state(1, 'failed receipt');
    like dies {
        $store->with_transaction(
            sub {
                eval { $store->store($failed, '99999999999999999999999') };
                return 1;
            }
        );
    }, qr/CHECK constraint/i, 'caught receipt-write failure still rolls back the transaction';
    ok !$store->get_by_id($failed->id), 'receipt failure did not leave raw event';
    my $event = _state(2, 'commit outcome');
    {
        no warnings 'redefine';
        my $transaction = \&Net::Nostr::RelayStore::SQLite::with_transaction;
        local *Net::Nostr::RelayStore::SQLite::with_transaction = sub {
            $transaction->(@_);
            die "simulated loss of commit confirmation\n";
        };
        like dies { $store->store($event, 20) }, qr/loss of commit confirmation/, 'uncertain commit reported';
    }
    like dies { $store->get_by_id($event->id) }, qr/storage is unavailable/,
        'store cannot serve after uncertain commit';
    undef $store;
    $store = Overnet::Relay::Store::SQLite->new(database => $path);
    ok $store->get_by_id($event->id), 'reopening resolves durable outcome';
    is $store->acceptance_for($event->id), {event_id => $event->id, accepted_at => 20}, 'same durable receipt';
    ok !$store->store($event, 25), 'retry cannot replace committed receipt';
};

subtest 'bounded retention construction and ordinary backend selection' => sub {
    my $path      = tempdir(CLEANUP => 1) . '/content.sqlite';
    my $store     = Overnet::Relay::Store->configured(database => $path);
    my $authority = _event(kind => 39000, tags       => [[d => 'group']], created_at => 1);
    my $ordinary  = _event(kind => 0,     created_at => 2);
    my $ordinary2 = _event(kind => 1,     created_at => 3);
    $store->store($_) for ($authority, $ordinary, $ordinary2);
    is $store->find_replaceable($ordinary->pubkey, $ordinary->kind)->id, $ordinary->id, 'replaceable lookup';
    is $store->find_addressable($authority->pubkey, $authority->kind, $authority->d_tag)->id,
        $authority->id, 'addressable lookup';
    is scalar @{$store->all_events}, 3, 'all retained events';
    my $is_authority = sub { $_[0]->kind == 39000 };
    $store->configure_content_retention(undef, $is_authority);
    ok $store->retain_content($ordinary2, undef), 'unbounded retention leaves no queue';
    $store->configure_content_retention(2, $is_authority);
    my $third = _event(created_at => 4, content => 'third');
    $store->with_transaction(
        sub {
            $store->store($third);
            $store->retain_content($third, 2);
        }
    );
    ok !$store->get_by_id($ordinary->id), 'oldest ordinary event evicted';
    ok $store->get_by_id($authority->id), 'authority event untouched';
    ok $store->get_by_id($ordinary2->id), 'second ordinary retained';
    ok $store->get_by_id($third->id),     'new ordinary retained';

    isa_ok(Overnet::Relay::Store->configured(backend    => 'memory'),     ['Overnet::Relay::Store']);
    isa_ok(Overnet::Relay::Store->configured(store_file => "$path.json"), ['Overnet::Relay::Store::File']);
    for my $args (
        {backend => 'memory', database => $path},
        {backend => 'sqlite', database => $path, store_file => "$path.json"},
        {backend => 'file',   database => $path, store_file => "$path.json"},
        {backend => 'unknown'},
    ) {
        ok dies { Overnet::Relay::Store->configured(%{$args}) }, 'conflicting or unknown backend rejected';
    }
};

subtest 'history and ordinary query semantics' => sub {
    my $path    = tempdir(CLEANUP => 1) . '/history.sqlite';
    my $store   = Overnet::Relay::Store::SQLite->new(database => $path);
    my $expired = _event(created_at => 1, tags => [[expiration => '2'], [h => 'room']]);
    my $current = _event(created_at => 2, tags => [[h          => 'room']]);
    ok $store->store($_), 'event inserted' for ($expired, $current);
    my $filter = Net::Nostr::Filter->new('#h' => ['room']);
    is [map { $_->id } @{$store->query([$filter])}], [$current->id], 'ordinary query omits expired events';
    is $store->count([$filter]),                     1,              'count matches public query';
    my $history = $store->history_cursor($filter);
    is $history->()->id, $current->id, 'retained lookup newest first';
    is $history->()->id, $expired->id, 'retained lookup includes expired history';
    ok !$history->(), 'retained lookup ends normally';
};

subtest 'ordinary replacement and deletion inputs preserve nonmatching records' => sub {
    my $path      = tempdir(CLEANUP => 1) . '/replace.sqlite';
    my $store     = Overnet::Relay::Store::SQLite->new(database => $path);
    my $profile   = _event(kind => 0, created_at => 1);
    my $new       = _event(kind => 0, created_at => 2);
    my $other     = _event(kind => 1, tags => [['one']], content => 'ordinary');
    my $ordinary  = _event(kind => 1, content => 'not replaceable');
    my $delete    = _event(kind => 5);
    my $address   = _event(kind => 30001, tags => [[d => 'first'], [d => 'second']]);
    my $different = _event(kind => 30001, tags => [[d => 'different']]);
    $store->store($_, 20) for ($profile, $other, $ordinary, $delete, $address);
    ok !$store->replace_event(undef,        $new,       30), 'missing predecessor rejected';
    ok !$store->replace_event($profile->id, $profile,   30), 'duplicate replacement rejected';
    ok !$store->replace_event('0' x 64,     $new,       30), 'unknown predecessor rejected';
    ok !$store->replace_event($profile->id, $different, 30), 'different kind rejected';
    ok !$store->replace_event($address->id, $different, 30), 'different coordinate rejected';
    ok !$store->replace_event($other->id,   _event(kind => 1, content => 'new ordinary'), 30),
        'ordinary replacement rejected';
    ok $store->replace_event($profile->id, $new, 30), 'replaceable coordinate replaced';
    ok !$store->delete_by_id('0' x 64),               'missing deletion is idempotent';

    my $pk          = $new->pubkey;
    my @coordinates = (undef, [], 'not an address', "99999:$pk:", "0:$pk:", "1:$pk:", "30001:$pk:second");
    is $store->delete_matching($pk, [$other->id, '0' x 64, $delete->id], \@coordinates, 10_000_000_000),
        2, 'ordinary exact ID and replaceable coordinate deleted';
    ok $store->get_by_id($ordinary->id), 'ordinary event is not a coordinate';
    ok $store->get_by_id($delete->id),   'deletion request is retained';
    ok $store->get_by_id($address->id),  'nonmatching coordinate remains';
};

subtest 'coordinate deletion records discard evidence for retained versions' => sub {
    my $path   = tempdir(CLEANUP => 1) . '/delete.sqlite';
    my $store  = Overnet::Relay::Store::SQLite->new(database => $path);
    my @events = map { _state($_, "version $_") } 1 .. 3;
    $store->store($_, 20) for @events;
    my $coordinate = join ':', 37_800, $events[0]->pubkey, $events[0]->d_tag;
    is $store->delete_matching($events[0]->pubkey, [], [$coordinate], 2), 2, 'deletes retained versions up to cutoff';
    ok $store->get_by_id($events[2]->id),       'newer version retained';
    ok !$store->acceptance_for($events[0]->id), 'old receipt removed';
    is $store->discarded_state('chat.channel', 'irc:sqlite:#room', $events[0]->pubkey),
        {created_at => 2, id => $events[1]->id}, 'newest deleted state marker retained';
};

subtest 'independent write interrupts incomplete multi-page reads' => sub {
    my $path  = tempdir(CLEANUP => 1) . '/pages.sqlite';
    my $store = Overnet::Relay::Store::SQLite->new(database => $path);
    $store->store(_event(content => "event $_", created_at => $_)) for 1 .. 40;
    my $cursor = $store->query_cursor(Net::Nostr::Filter->new);
    ok $cursor->(), 'first page begins';
    my $db = _db($path);
    $db->do('CREATE TABLE independent_app (value TEXT)');
    my $error = dies { 1 while $cursor->(); };
    ok $error, 'interrupted scan is an explicit error, not successful exhaustion';
    is $store->event_count, 40, 'independent write did not remove events';
};

subtest 'initialization refuses invalid or non-database paths' => sub {
    my $dir = tempdir(CLEANUP => 1);
    for my $path (q{}, ':memory:', "$dir/missing/store.sqlite", "$dir") {
        ok dies { Overnet::Relay::Store::SQLite->new(database => $path) }, 'invalid persistent path fails';
    }
    my $path = "$dir/store.sqlite";
    ok dies { Overnet::Relay::Store::SQLite->new(database => $path, extra => 1) }, 'unknown SQLite option fails';
    ok dies { Overnet::Relay::Store::SQLite->new('database') },                    'odd constructor arguments fail';
    my $raw_path = "$dir/raw.sqlite";
    my $raw      = Net::Nostr::RelayStore::SQLite->new(database => $raw_path);
    $raw->deploy_schema;
    $raw->store(_event());
    undef $raw;
    like dies { Overnet::Relay::Store::SQLite->new(database => $raw_path) }, qr/without Overnet evidence schema/,
        'nonempty raw store cannot silently become an Overnet store';
    my $store = Overnet::Relay::Store::SQLite->new(database => $path);
    is((stat($path))[2] & 0777, 0600, 'new database is owner-only');
    undef $store;
    my $db = _db($path);
    $db->do('UPDATE overnet_schema SET version = 2');
    $db->disconnect;
    like dies { Overnet::Relay::Store::SQLite->new(database => $path) }, qr/unsupported Overnet SQLite schema/,
        'unknown schema version fails startup';
};

note 'SQLite driver '
    . DBD::SQLite->VERSION
    . ', engine '
    . _db(':memory:')->selectrow_array('SELECT sqlite_version()');
done_testing;
