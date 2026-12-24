use strictures 2;
use Test2::V0;

use Overnet::Program::LiveHandoff;

{

    package Local::Worker;

    use Moo;
    use Carp qw(croak);

    has label => (is => 'ro', required => 1);
    has seen  => (is => 'rw', default  => sub {0});
    has hooks => (is => 'ro', default  => sub { {} });

    no Moo;

    sub dispatch {
        my ($self, @args) = @_;
        my $callback = $self->hooks->{dispatch};
        $callback->(@args) if $callback;
        $self->seen($self->seen + 1);
        return [$self->label, $self->seen, @args];
    }

    sub ready {
        my ($self, $deadline) = @_;
        return $self->hooks->{ready}->($deadline) if $self->hooks->{ready};
        return 1;
    }

    sub state_format {
        my ($self, $deadline) = @_;
        return $self->hooks->{format}->($deadline) if $self->hooks->{format};
        return 'counter-v1';
    }

    sub accepts_state_format {
        my ($self, $format, $deadline) = @_;
        return $self->hooks->{accepts}->($format, $deadline) if $self->hooks->{accepts};
        return $format eq 'counter-v1';
    }

    sub snapshot {
        my ($self, $deadline, $max) = @_;
        return $self->hooks->{snapshot}->($deadline, $max) if $self->hooks->{snapshot};
        return '' . $self->seen;
    }

    sub restore {
        my ($self, $format, $state, $deadline) = @_;
        return $self->hooks->{restore}->($format, $state, $deadline) if $self->hooks->{restore};
        $self->seen(0 + $state);
        return 1;
    }

    package Local::ClockedHandoff;

    use Moo;
    extends 'Overnet::Program::LiveHandoff';

    no Moo;

    our $CLOCK = 100;

    sub _now {
        return $CLOCK;
    }
}

sub workers {
    my (%args)  = @_;
    my $old     = Local::Worker->new(label => 'old', hooks => ($args{old} // {}));
    my $new     = Local::Worker->new(label => 'new', hooks => ($args{new} // {}));
    my $handoff = Local::ClockedHandoff->new(worker => $old, max_snapshot_bytes => 4);
    return ($handoff, $old, $new);
}

subtest 'only complete requests can cross the ownership boundary' => sub {
    my ($handoff, $old, $new) = workers();
    $old->hooks->{dispatch} = sub {
        is($handoff->replace_worker($new), {status => 'busy'}, 'no update inside an in-flight request');
        like(dies { $handoff->dispatch('nested') }, qr/not accepting/, 'no nested dispatch');
    };
    is($handoff->dispatch('a', 1), ['old', 1, 'a', 1], 'old completed the first request');
    delete $old->hooks->{dispatch};
    my $ready_checks = 0;
    $new->hooks->{ready} = sub {
        ++$ready_checks;
        like(dies { $handoff->dispatch('b', 2) }, qr/not accepting/, 'admission is paused');
        is($handoff->replace_worker($new), {status => 'busy'}, 'overlapping handoff rejected');
        return 1;
    };
    is($handoff->replace_worker($new), {status => 'committed', retired => $old}, 'generation committed');
    is($ready_checks,                  2,                                        'readiness rechecked after restore');
    is($handoff->dispatch('b', 2),     ['new', 2, 'b', 2], 'new client resumes transferred counter');
    is($handoff->dispatch('a', 3),     ['new', 3, 'a', 3], 'existing client resumes without replay');
    is($old->seen,                     1,                  'old no longer receives requests');
    $new->hooks->{dispatch} = sub { die "worker gone\n" };
    like(dies { $handoff->dispatch('a', 4) }, qr/worker gone/, 'post-commit failure surfaces');
    is($old->seen, 1, 'old worker was not retried');
    is(
        $handoff->replace_worker($old),
        {status => 'dispatch_uncertain'},
        'ambiguous request forbids future ownership switch'
    );
};

subtest 'every precommit refusal keeps old ownership' => sub {
    for my $case (
        ['not ready',            {}, {ready => sub {0}},                                   'candidate_not_ready'],
        ['candidate exception',  {}, {ready => sub { die "private payload\n" }},           'candidate_not_ready'],
        ['invalid format',       {format => sub {'invalid format'}}, {},                   'incompatible'],
        ['incompatible schema',  {},                                 {accepts => sub {0}}, 'incompatible'],
        ['snapshot failure',     {snapshot => sub {undef}},          {},                   'snapshot_failed'],
        ['snapshot reference',   {snapshot => sub { [] }},           {},                   'snapshot_failed'],
        ['oversized snapshot',   {snapshot => sub {'12345'}},        {},                   'invalid_snapshot'],
        ['non-octet snapshot',   {snapshot => sub { chr 256 }},      {},                   'invalid_snapshot'],
        ['negative restore ack', {},                                 {restore => sub {0}}, 'restore_failed'],
        ['restore exception',    {}, {restore => sub { die "private payload\n" }},         'restore_failed'],
    ) {
        my ($label, $old_hooks, $new_hooks, $status) = @{$case};
        my ($handoff, $old, $new) = workers(old => $old_hooks, new => $new_hooks);
        is($handoff->dispatch('a', 1),     ['old', 1, 'a', 1],  "$label starts on old worker");
        is($handoff->replace_worker($new), {status => $status}, "$label refuses without sensitive details");
        is($handoff->dispatch('a', 2),     ['old', 2, 'a', 2],  "$label leaves old worker serving");
        is($new->seen,                     0,                   "$label does not dispatch to candidate");
    }

    my ($handoff, $old, $new) = workers();
    my $checks = 0;
    $new->hooks->{ready} = sub { ++$checks == 1 };
    is($handoff->replace_worker($new), {status => 'candidate_not_ready'}, 'candidate lost after staging');
    is($handoff->dispatch('a', 1),     ['old', 1, 'a', 1],                'late candidate loss leaves old serving');
};

subtest 'one monotonic deadline covers every step' => sub {
    my @phases = (['new', 'ready'], ['old', 'format'], ['new', 'accepts'], ['old', 'snapshot'], ['new', 'restore']);
    for my $phase (@phases, ['new', 'ready_after_restore']) {
        local $Local::ClockedHandoff::CLOCK = 100;
        my ($handoff, $old, $new) = workers();
        my ($actor, $method) = @{$phase};
        my $worker   = $actor eq 'old' ? $old : $new;
        my $calls    = 0;
        my $hook_key = $method eq 'ready_after_restore' ? 'ready' : $method;
        $worker->hooks->{$hook_key} = sub {
            my (@args) = @_;
            my $deadline = $method eq 'snapshot' ? $args[0] : $args[-1];
            is($deadline, 101, "$method has the absolute deadline");
            if ($method ne 'ready_after_restore' || ++$calls == 2) {
                $Local::ClockedHandoff::CLOCK = 101;
            }
            return 'counter-v1' if $method eq 'format';
            return '0'          if $method eq 'snapshot';
            return 1;
        };
        is($handoff->replace_worker($new, timeout_ms => 1000), {status => 'timed_out'}, "$method reached deadline");
        is($handoff->dispatch('a', 1), ['old', 1, 'a', 1], "$method timeout leaves old serving");
    }
};

subtest 'invalid configuration is rejected before dispatch' => sub {
    my ($handoff, $old, $new) = workers();
    like(dies { Overnet::Program::LiveHandoff->new('dangling') },     qr/arguments/,          'odd constructor list');
    like(dies { Overnet::Program::LiveHandoff->new({worker => {}}) }, qr/worker object/,      'requires worker');
    like(dies { $handoff->replace_worker($handoff) },                 qr/does not implement/, 'invalid interface');
    like(dies { Overnet::Program::LiveHandoff->new(worker => $old, max_snapshot_bytes => 0) },
        qr/max_snapshot_bytes/, 'reject zero byte cap');
    like(dies { $handoff->replace_worker($old) }, qr/must differ/, 'cannot replace current worker with itself');
    like(dies { $handoff->replace_worker($new, timeout_ms => []) }, qr/timeout_ms/, 'reject invalid time limit');
    my $default = Overnet::Program::LiveHandoff->new({worker => $old});
    is($default->replace_worker($new)->{status}, 'committed', 'default constructor limits permit a small snapshot');
};

done_testing;
