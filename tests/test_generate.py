"""training.generate: a call that fails 3 times makes the run fail, and good batches stay on disk."""
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from training import generate


class GenerateFailureTest(unittest.TestCase):
    def test_exhausted_retries_are_returned_and_good_batches_are_kept(self):
        names = [name for name, _ in generate.jobs("test")]
        bad = names[0]

        def fake_call(model, prompt):
            if prompt == dict(generate.jobs("test"))[bad]:
                raise ValueError("no JSON")
            return [{"text": "x", "labels": []}]

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(generate, "call", side_effect=fake_call), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            failed = generate.main("test", 4, Path(tmp))
            files = {p.stem for p in (Path(tmp) / "gen" / "test").glob("*.json")}
        self.assertEqual(failed, [bad])
        self.assertEqual(files, set(names) - {bad})
        self.assertIn("1 of", err.getvalue())

    def test_all_good_returns_no_failures(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(generate, "call", return_value=[{"text": "x", "labels": []}]), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(generate.main("test", 4, Path(tmp)), [])

    def test_the_command_exits_1_when_a_call_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            # No `claude` on PATH: every call fails, so the command must exit 1.
            r = subprocess.run([sys.executable, "-m", "training.generate", "test", "2", tmp],
                               capture_output=True, text=True, env={"PATH": tmp},
                               cwd=Path(generate.__file__).parent.parent, timeout=120)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("Do not train on this split yet", r.stderr)


if __name__ == "__main__":
    unittest.main()
