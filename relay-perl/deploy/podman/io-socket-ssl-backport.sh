#!/bin/sh
set -eu

# Upstream fixes for CVE-2026-129891 and CVE-2026-129892. The commit changes
# only this module and upstream has not released a new CPAN version yet.
revision=6e756466cd7005bcdb2e0e18eb140f33a2355c78
sha256=4bd65d6d14c0ed4925e0c34447428191be978712f117a3fca1f62cb3d481c884

[ "$#" -eq 2 ] || { echo "Usage: $0 install|verify PERL_LIB" >&2; exit 2; }
module="$2/IO/Socket/SSL/PublicSuffix.pm"

verify_checksum() {
    printf '%s  %s\n' "$sha256" "$1" | sha256sum --check --strict
}

case "$1" in
    install)
        # Refuse to replace a future CPAN release or a module outside this tree.
        PERL5LIB="$2" perl -MIO::Socket::SSL -e '
            die "expected IO::Socket::SSL 2.099 in $ARGV[0]\n"
                unless $IO::Socket::SSL::VERSION eq "2.099"
                    && $INC{"IO/Socket/SSL.pm"} eq "$ARGV[0]/IO/Socket/SSL.pm";
        ' "$2"
        [ -f "$module" ] && [ ! -L "$module" ]
        tmpfile=$(mktemp)
        trap 'rm -f "$tmpfile"' EXIT
        trap 'exit 1' HUP INT TERM
        curl --fail --silent --show-error --retry 3 --proto '=https' \
            "https://raw.githubusercontent.com/noxxi/p5-io-socket-ssl/$revision/lib/IO/Socket/SSL/PublicSuffix.pm" \
            --output "$tmpfile"
        verify_checksum "$tmpfile"
        install -m 0644 "$tmpfile" "$module"
        ;;
    verify) verify_checksum "$module" ;;
    *) echo "Unknown mode: $1" >&2; exit 2 ;;
esac
