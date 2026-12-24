use v5.40;
use ExtUtils::MakeMaker;

WriteMakefile(
    NAME             => 'Overnet::Adapter::Postfix',
    DISTNAME         => 'Overnet-Adapter-Postfix',
    VERSION_FROM     => 'lib/Overnet/Adapter/Postfix.pm',
    ABSTRACT         => 'Trusted inbound Postfix delivery boundary',
    LICENSE          => 'gpl_3',
    MIN_PERL_VERSION => '5.040',
    PREREQ_PM        => {
        'DBI'               => 0,
        'DBD::SQLite'       => '1.60',
        'Sendmail::PMilter' => '1.28',
    },
);
