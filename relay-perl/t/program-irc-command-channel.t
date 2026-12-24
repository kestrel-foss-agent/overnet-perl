use strictures 2;
use File::Spec;
use FindBin;
use constant IRC_SERVER_ROOT => -f File::Spec->catfile($FindBin::Bin, '..', '..', 'irc-server', 'Makefile.PL')
    ? File::Spec->catdir($FindBin::Bin, '..', '..', 'irc-server')
    : File::Spec->catdir($FindBin::Bin, '..', '..', '..', 'irc-server');
use Test2::V0;

use lib File::Spec->catdir(IRC_SERVER_ROOT, 'lib');

my $module = 'Overnet::Program::IRC::Command::Channel';
my $path   = $module =~ s{::}{/}gr . '.pm';
my $loaded = eval {
    require $path;
    1;
};
ok $loaded, "$module loads"
    or diag $@;

for my $method (
    qw(
    handle_join
    handle_part
    handle_privmsg_or_notice
    handle_topic
    handle_mode
    handle_invite
    handle_kick
    handle_list
    handle_overnetchannel
    )
) {
    ok $module->can($method), "$module can $method";
}

{

    package Local::MockChannelCommandServer;

    use Moo;

    has called => (is => 'ro', reader => '_called', default => sub { [] });
    has clients => (
        is      => 'ro',
        default => sub {
            return {
                1 => {
                    id         => 1,
                    registered => 1,
                    nick       => 'alice',
                },
            };
        },
    );

    no Moo;

    sub called {
        return $_[0]{called};
    }

    sub _send_list_reply {
        my ($self, $client_id, $target) = @_;
        push @{$self->{called}}, [list => $client_id, $target];
        return 1;
    }

    sub _send_need_more_params {
        my ($self, $client_id, $command) = @_;
        push @{$self->{called}}, [need_more_params => $client_id, $command];
        return 1;
    }

    sub _send_unknown_command {
        my ($self, $client_id, $command) = @_;
        push @{$self->{called}}, [unknown_command => $client_id, $command];
        return 1;
    }
}

my $mock = Local::MockChannelCommandServer->new;
ok(
    Overnet::Program::IRC::Command::Channel::handle_list($mock, 1, ['#overnet']),
    'channel command module handles LIST delegation',
);
is($mock->called, [[list => 1, '#overnet'],], 'LIST delegation calls back into the server list renderer',);

$mock = Local::MockChannelCommandServer->new;
ok(
    Overnet::Program::IRC::Command::Channel::handle_overnetchannel($mock, 1, []),
    'channel command module handles OVERNETCHANNEL validation',
);
is(
    $mock->called,
    [[need_more_params => 1, 'OVERNETCHANNEL'],],
    'OVERNETCHANNEL delegation preserves the existing parameter validation path',
);

my $dispatcher_path = File::Spec->catfile(IRC_SERVER_ROOT, 'lib', 'Overnet', 'Program', 'IRC', 'Dispatcher.pm',);
open my $dispatcher_fh, '<', $dispatcher_path
    or die "Unable to read $dispatcher_path: $!";
my $dispatcher_source = do { local $/ = undef; <$dispatcher_fh> };
close $dispatcher_fh;

like $dispatcher_source, qr/use\ Overnet::Program::IRC::Command::Channel;/mx,
    'Dispatcher.pm loads the focused channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_join/mx,
    'Dispatcher.pm delegates JOIN handling to the channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_part/mx,
    'Dispatcher.pm delegates PART handling to the channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_privmsg_or_notice/mx,
    'Dispatcher.pm delegates PRIVMSG and NOTICE handling to the channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_topic/mx,
    'Dispatcher.pm delegates TOPIC handling to the channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_mode/mx,
    'Dispatcher.pm delegates MODE handling to the channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_invite/mx,
    'Dispatcher.pm delegates INVITE handling to the channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_kick/mx,
    'Dispatcher.pm delegates KICK handling to the channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_list/mx,
    'Dispatcher.pm delegates LIST handling to the channel command module';
like $dispatcher_source, qr/Overnet::Program::IRC::Command::Channel::handle_overnetchannel/mx,
    'Dispatcher.pm delegates OVERNETCHANNEL handling to the channel command module';

done_testing;
