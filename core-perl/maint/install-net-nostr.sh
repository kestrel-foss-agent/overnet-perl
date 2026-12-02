#!/bin/sh
exec cpanm "$@" 'Net::Nostr::Core~>= 1.002002' Net::Nostr::Client Net::Nostr::Relay
