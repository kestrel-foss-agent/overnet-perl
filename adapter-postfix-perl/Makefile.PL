use v5.40;
use ExtUtils::MakeMaker;

WriteMakefile(
  NAME         => 'Overnet::Adapter::Postfix',
  DISTNAME     => 'Overnet-Adapter-Postfix',
  VERSION_FROM => 'lib/Overnet/Adapter/Postfix.pm',
  ABSTRACT     => 'Trusted inbound Postfix delivery boundary',
  LICENSE      => 'gpl_3',
  MIN_PERL_VERSION => '5.040',
  PM => {
    'lib/Overnet/Adapter/Postfix.pm' => '$(INST_LIB)/Overnet/Adapter/Postfix.pm',
    'share/overnet_postfix_intake.py' => '$(INST_LIB)/auto/share/dist/Overnet-Adapter-Postfix/overnet_postfix_intake.py',
    'share/requirements.txt' => '$(INST_LIB)/auto/share/dist/Overnet-Adapter-Postfix/requirements.txt',
  },
);
