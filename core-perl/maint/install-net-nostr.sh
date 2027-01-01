#!/bin/sh
exec cpanm "$@" 'Net::Nostr::Core~>= 1.003001' 'Net::Nostr::Client~>= 1.003000' 'Net::Nostr::Relay~>= 1.004000' 'Net::Nostr~>= 2.004000'
