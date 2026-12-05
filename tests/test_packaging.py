"""Packaging checks: the fetch modules load lazily and their --help still works."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run(*args):
    env = dict(os.environ, PYTHONPATH=ROOT)
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, env=env, cwd=ROOT)


class PackagingTests(unittest.TestCase):
    def test_fetch_modules_load_lazily(self):
        code = ("import sys, agenscan.__main__; "
                "bad = [m for m in ('agenscan.export_fetch', 'agenscan.claude_api') if m in sys.modules]; "
                "print(bad); sys.exit(1 if bad else 0)")
        done = _run("-c", code)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_fetch_help_still_works(self):
        for command in ("fetch-claude", "fetch-export"):
            done = _run("-m", "agenscan", command, "--help")
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("usage:", done.stdout)


if __name__ == "__main__":
    unittest.main()
