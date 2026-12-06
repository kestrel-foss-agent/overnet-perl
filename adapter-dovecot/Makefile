DOVECOT_PREFIX ?=
BUILD_DIR ?= build

.PHONY: all check
all:
	@test -n "$(DOVECOT_PREFIX)" || { echo 'Set DOVECOT_PREFIX to a Dovecot 2.4.5 build prefix.' >&2; exit 2; }
	./build-plugin.sh "$(DOVECOT_PREFIX)" "$(BUILD_DIR)"

check: all
	$(CC) -std=gnu11 -Wall -Wextra -Werror -I. bridge-io.c test/bridge-lifecycle.c -o "$(BUILD_DIR)/bridge-lifecycle"
	timeout 20s "$(BUILD_DIR)/bridge-lifecycle"
	timeout 60s python3 test/imap-read.py --prefix "$(DOVECOT_PREFIX)" --plugin-dir "$(BUILD_DIR)"
