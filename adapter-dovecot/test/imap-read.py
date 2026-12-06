#!/usr/bin/env python3
"""Exercise the real Dovecot IMAP executable over local pipes with a synthetic mailbox."""
import argparse
import imaplib
import os
from pathlib import Path
import pwd
import select
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
PARSER = argparse.ArgumentParser()
PARSER.add_argument('--prefix', type=Path, required=True)
PARSER.add_argument('--plugin-dir', type=Path, required=True)
ARGS, UNIT_ARGS = PARSER.parse_known_args()
MESSAGE = b'\r\n'.join([
    b'From: sender@example.invalid',
    b'To: reader@example.invalid',
    b'Subject: Adapter fixture',
    b'MIME-Version: 1.0',
    b'Content-Type: multipart/mixed; boundary="outer"',
    b'',
    b'--outer',
    b'Content-Type: text/plain',
    b'',
    b'outer body',
    b'--outer',
    b'Content-Type: message/rfc822',
    b'',
    b'From: embedded@example.invalid',
    b'Subject: Nested message',
    b'MIME-Version: 1.0',
    b'Content-Type: multipart/mixed; boundary="inner"',
    b'',
    b'--inner',
    b'Content-Type: text/plain',
    b'',
    b'inner fixture text',
    b'--inner--',
    b'--outer--',
    b'',
])


RESET_MESSAGE = MESSAGE.replace(b'Adapter fixture', b'Replacement mailbox message')

class LocalIMAP(imaplib.IMAP4_stream):
    def open(self, host=None, port=None, timeout=None):
        self.host = self.port = self.sock = self.file = None
        self.process = subprocess.Popen(
            self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, shell=False, close_fds=True,
            env={'PATH': '/usr/bin:/bin', 'USER': pwd.getpwuid(os.geteuid()).pw_name},
        )
        self.writefile = self.process.stdin
        self.readfile = self.process.stdout

    def read(self, size):
        return self.record(super().read(size))

    def readline(self):
        return self.record(super().readline())

    def record(self, response):
        if hasattr(self, 'transcript'):
            self.transcript.extend(response)
        return response


class ReadOnlyAdapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='overnet-dovecot-')
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        for directory in ('run', 'state', 'home'):
            (root / directory).mkdir()
        self.mailbox_path = message_path = root / 'mailbox.fixture'
        message_path.write_bytes(b'73\n' + MESSAGE)
        helper = root / 'fixture-helper'
        helper.write_text(
            f'#!{sys.executable}\n'
            'from pathlib import Path\n'
            'import sys\n'
            'request = sys.stdin.buffer.read()\n'
            'out = sys.stdout.buffer\n'
            'mailbox = Path(sys.argv[1])\n'
            'generation, msg = mailbox.read_bytes().split(b"\\n", 1)\n'
            'if request == b"SNAPSHOT\\n":\n'
            '    if generation == b"73" and mailbox.with_name("append").is_file():\n'
            '        out.write(b"OK 73 9 2\\n7 1700000000\\n8 1700000001\\n")\n'
            '    else:\n'
            '        out.write(b"OK " + generation + b" 8 1\\n7 1700000000\\n")\n'
            'elif request == b"FETCH " + generation + b" 7\\n":\n'
            '    out.write(f"DATA {len(msg)}\\n".encode() + msg)\n'
            'else:\n'
            '    sys.exit(1)\n'
        )
        helper.chmod(0o700)
        settings = (HERE / 'dovecot.conf.in').read_text()
        for key, value in {
            'TEST_ROOT': root, 'PLUGIN_DIR': ARGS.plugin_dir.resolve(),
            'HELPER': helper, 'STORE_CONFIG': message_path,
        }.items():
            settings = settings.replace(f'@{key}@', str(value))
        user = pwd.getpwuid(os.geteuid()).pw_name
        settings += f'\ndefault_internal_user = {user}\ndefault_login_user = {user}\n'
        config = root / 'dovecot.conf'
        config.write_text(settings)
        self.settings = settings
        self.command = self.command_for(config)

    def command_for(self, config):
        return [str(ARGS.prefix.resolve() / 'libexec/dovecot/imap'), '-c', str(config)]

    def maildir(self):
        path = self.root / 'Maildir'
        for folder in ('cur', 'new', 'tmp'):
            (path / folder).mkdir(parents=True)
        return path

    def connect(self, command=None):
        client = LocalIMAP(command or self.command)

        def cleanup():
            if client.process.poll() is None:
                client.process.kill()
            client.process.wait(timeout=3)
            client.readfile.close()
            client.writefile.close()

        self.addCleanup(cleanup)
        return client

    def fetch(self, client, selector):
        status, data = client.uid('FETCH', '7', f'({selector})')
        self.assertEqual(status, 'OK', data)
        return data

    def literal(self, client, selector):
        literals = [item[1] for item in self.fetch(client, selector) if isinstance(item, tuple)]
        self.assertEqual(len(literals), 1)
        return literals[0]

    def test_original_bytes_and_nested_mime_are_read_only(self):
        for _ in range(2):
            client = self.connect()
            self.assertEqual(client.select('INBOX', readonly=True), ('OK', [b'1']))
            self.assertEqual(client.response('UIDVALIDITY')[1], [b'73'])
            self.assertEqual(client.response('UIDNEXT')[1], [b'8'])
            self.assertEqual(client.uid('SEARCH', None, 'ALL'), ('OK', [b'7']))
            self.assertEqual(self.literal(client, 'BODY.PEEK[]'), MESSAGE)
            shape = b' '.join(item for item in self.fetch(client, 'BODYSTRUCTURE') if isinstance(item, bytes))
            self.assertIn(b'"MESSAGE" "RFC822"', shape.upper())
            nested_mime = self.literal(client, 'BODY.PEEK[2.1.MIME]')
            self.assertEqual(nested_mime, b'Content-Type: text/plain\r\n\r\n')
            self.assertEqual(self.literal(client, 'BODY.PEEK[2.1]<2.5>'), b'ner f')
            flags = b' '.join(item for item in self.fetch(client, 'FLAGS') if isinstance(item, bytes))
            self.assertNotIn(b'\\Seen', flags)
            self.assertEqual(client.logout()[0], 'BYE')

    def test_selected_uid_never_returns_bytes_from_new_generation(self):
        old = self.connect()
        self.assertEqual(old.select('INBOX', readonly=True), ('OK', [b'1']))
        self.assertEqual(old.response('UIDVALIDITY')[1], [b'73'])
        replacement = self.mailbox_path.with_suffix('.new')
        replacement.write_bytes(b'74\n' + RESET_MESSAGE)
        replacement.replace(self.mailbox_path)

        old.transcript = bytearray()
        try:
            status, _ = old.uid('FETCH', '7', '(BODY.PEEK[])')
        except imaplib.IMAP4.abort:
            pass  # Dovecot can also terminate a session with an invalid mailbox view.
        else:
            self.assertEqual(status, 'NO', old.transcript)
        self.assertNotIn(b'Replacement mailbox message', old.transcript)
        self.assertNotRegex(bytes(old.transcript), rb'BODY\[\] \{[0-9]+\}')

        fresh = self.connect()
        self.assertEqual(fresh.select('INBOX', readonly=True), ('OK', [b'1']))
        self.assertEqual(fresh.response('UIDVALIDITY')[1], [b'74'])
        self.assertEqual(self.literal(fresh, 'BODY.PEEK[]'), RESET_MESSAGE)
        self.assertEqual(fresh.logout()[0], 'BYE')

    def run_wire(self, command, data):
        return subprocess.run(command, input=data, capture_output=True, timeout=8,
                              env={'PATH': '/usr/bin:/bin',
                                   'USER': pwd.getpwuid(os.geteuid()).pw_name})

    def test_selected_inbox_does_not_set_seen_and_refuses_store(self):
        result = self.run_wire(
            self.command, b'a SELECT INBOX\r\n'
            b'b UID FETCH 7 (BODY[])\r\n'
            b'c UID FETCH 7 (FLAGS)\r\n'
            b'd UID STORE 7 +FLAGS (\\Seen)\r\n'
            b'e CREATE new-folder\r\n'
            b'f LOGOUT\r\n',
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'a OK [READ-ONLY]', result.stdout)
        self.assertIn(MESSAGE, result.stdout)
        self.assertRegex(result.stdout, rb'(?m)^\* 1 FETCH \(UID 7 FLAGS \(\)\)\r?$')
        self.assertIn(b'd NO [NOPERM]', result.stdout)
        self.assertIn(b'e NO', result.stdout)
        self.assertIn(b'f OK', result.stdout)

    def test_rejected_nonsync_saves_preserve_command_framing(self):
        message = b'Subject: ordinary test email\r\n\r\nFirst line.\r\nSecond line.\r\n'
        cases = [(b'APPEND INBOX', False), (b'APPEND INBOX', True),
                 (b'REPLACE 1 INBOX', True), (b'UID REPLACE 7 INBOX', True)]
        for command, already_selected in cases:
            with self.subTest(command=command, already_selected=already_selected):
                prelude = b'a SELECT INBOX\r\n' if already_selected else b''
                result = self.run_wire(
                    self.command, prelude
                    + b'b ' + command + b' {' + str(len(message)).encode('ascii') + b'+}\r\n'
                    + message + b'\r\nc NOOP\r\nd SELECT INBOX\r\n'
                    + b'e UID SEARCH ALL\r\nf LOGOUT\r\n',
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                rejected = [line for line in result.stdout.splitlines() if line.startswith(b'b ')]
                self.assertEqual(len(rejected), 1, result.stdout)
                self.assertTrue(rejected[0].startswith(b'b NO [NOPERM]'), result.stdout)
                self.assertNotRegex(result.stdout, rb'(?m)^[^\r\n]*\bBAD\b')
                self.assertNotIn(b'Second line.', result.stdout)
                self.assertIn(b'c OK', result.stdout)
                self.assertIn(b'd OK [READ-ONLY]', result.stdout)
                self.assertIn(b'* SEARCH 7\r\n', result.stdout)
                self.assertIn(b'e OK', result.stdout)
                self.assertIn(b'f OK', result.stdout)

    def test_maildir_only_is_writable_with_plugin_loaded(self):
        maildir = self.maildir()
        settings = self.settings.replace('mail_driver = overnet_readonly',
                                         f'mail_driver = maildir\nmail_path = {maildir}')
        settings = settings.replace('mailbox_list_layout = none', 'mailbox_list_layout = fs')
        config = self.root / 'maildir.conf'
        config.write_text(settings)
        client = self.connect(self.command_for(config))
        self.assertEqual(client.create('writable')[0], 'OK')
        self.assertEqual(client.append('writable', None, None, MESSAGE)[0], 'OK')
        self.assertEqual(client.select('writable'), ('OK', [b'1']))
        self.assertEqual(client.store('1', '+FLAGS', '(\\Seen)')[0], 'OK')
        self.assertEqual(client.logout()[0], 'BYE')

    def test_mixed_overnet_and_maildir_is_rejected_before_seeing_mail(self):
        maildir = self.maildir()
        config = self.root / 'mixed.conf'
        config.write_text(self.settings + f"""
namespace legacy {{
  type = private
  prefix = Legacy/
  separator = /
  mail_driver = maildir
  mailbox_list_layout = fs
  mail_path = {maildir}
}}
""")
        result = self.run_wire(self.command_for(config),
                               b'a SELECT INBOX\r\nb CREATE Legacy/writable\r\nc LOGOUT\r\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'requires a dedicated private INBOX namespace', result.stderr)
        self.assertNotIn(b'a OK', result.stdout)
        self.assertNotIn(b'b OK', result.stdout)

    def test_idle_reports_new_delivery_before_done(self):
        config = self.root / 'idle.conf'
        config.write_text(self.settings + '\nmailbox_idle_check_interval = 1s\n')
        with subprocess.Popen(self.command_for(config), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              bufsize=0, env={'PATH': '/usr/bin:/bin',
                                              'USER': pwd.getpwuid(os.geteuid()).pw_name}) as child:
            received = bytearray()

            def until(marker):
                deadline = time.monotonic() + 8
                while marker not in received:
                    remaining = deadline - time.monotonic()
                    self.assertGreater(remaining, 0, bytes(received))
                    readable, _, _ = select.select([child.stdout], [], [], remaining)
                    self.assertTrue(readable, bytes(received))
                    block = os.read(child.stdout.fileno(), 4096)
                    self.assertTrue(block, bytes(received))
                    received.extend(block)
                del received[:received.index(marker) + len(marker)]

            try:
                until(b'PREAUTH')
                child.stdin.write(b'a SELECT INBOX\r\n')
                until(b'a OK')
                child.stdin.write(b'b IDLE\r\n')
                until(b'+ idling\r\n')
                (self.root / 'append').touch()
                until(b'* 2 EXISTS\r\n')
                child.stdin.write(b'DONE\r\n')
                until(b'b OK')
                child.stdin.write(b'c LOGOUT\r\n')
                until(b'c OK')
                self.assertEqual(child.wait(timeout=3), 0)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=3)


if __name__ == '__main__':
    unittest.main(argv=[__file__] + UNIT_ARGS, verbosity=2)
