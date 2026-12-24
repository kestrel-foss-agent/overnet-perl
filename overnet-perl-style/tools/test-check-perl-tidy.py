"""Integration tests for shared Perl::Tidy discovery, checking, and writing."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).with_name("check-perl-tidy").resolve()


class TidyCheck(unittest.TestCase):
    def test_tracked_perl_files_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            profile = root / "profile"
            profile.write_text("-i=4\n-ci=4\n")
            body = b'if (1) {\n  print "ok";\n}\n'
            cases = {
                "Example.pm": body,
                "test.t": body,
                "script.pl": body,
                "Makefile.PL": body,
                "cpanfile": body,
                "extensionless": b"#!/usr/bin/env perl\n" + body,
                "direct": b"#!/usr/bin/perl\n" + body,
                "not-perl": b"#!/bin/sh\n# perl\n" + body,
            }
            for name, content in cases.items():
                (repo / name).write_bytes(content)
            (repo / "extensionless").chmod(0o755)
            (repo / "linked.pm").symlink_to("not-perl")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            (repo / "untracked.pm").write_bytes(body)

            command = [sys.executable, str(TOOL), str(repo), "--profile", str(profile)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("Perl files: 7; not tidy: 7; errors: 0", result.stdout)
            self.assertEqual((repo / "Example.pm").read_bytes(), body)

            result = subprocess.run(command + ["--write"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Perl files: 7; formatted: 7; errors: 0", result.stdout)
            self.assertIn(b'\n    print "ok";', (repo / "Example.pm").read_bytes())
            self.assertEqual((repo / "not-perl").read_bytes(), cases["not-perl"])
            self.assertEqual((repo / "untracked.pm").read_bytes(), body)
            self.assertTrue((repo / "linked.pm").is_symlink())
            self.assertEqual(os.stat(repo / "extensionless").st_mode & 0o777, 0o755)

            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Perl files: 7; not tidy: 0; errors: 0", result.stdout)

            broken = repo / "broken.pl"
            broken.write_bytes(b"if (1) {\n")
            subprocess.run(["git", "-C", str(repo), "add", "broken.pl"], check=True)
            result = subprocess.run(command + ["--write"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("Perl::Tidy failed: broken.pl", result.stderr)
            self.assertEqual(broken.read_bytes(), b"if (1) {\n")


if __name__ == "__main__":
    unittest.main()
