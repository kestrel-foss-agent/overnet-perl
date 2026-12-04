#!/usr/bin/env python3
"""Exercise the real Dovecot IMAP executable over local pipes with a synthetic mailbox."""
import argparse
import imaplib
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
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


class ReadOnlyAdapter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='overnet-dovecot-')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for directory in ('run', 'state', 'home'):
            (root / directory).mkdir()
        message_path = root / 'original.eml'
        message_path.write_bytes(MESSAGE)
        helper = root / 'fixture-helper'
        helper.write_text(
            f'#!{sys.executable}\n'
            'from pathlib import Path\n'
            'import sys\n'
            'request = sys.stdin.buffer.read()\n'
            'out = sys.stdout.buffer\n'
            'if request == b"SNAPSHOT\\n":\n'
            '    out.write(b"OK 73 8 1\\n7 1700000000\\n")\n'
            'elif request == b"FETCH 7\\n":\n'
            '    msg = Path(sys.argv[1]).read_bytes()\n'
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
        self.command = [str(ARGS.prefix.resolve() / 'libexec/dovecot/imap'), '-c', str(config)]

    def connect(self):
        client = LocalIMAP(self.command)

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


if __name__ == '__main__':
    unittest.main(argv=[__file__] + UNIT_ARGS, verbosity=2)
