import contextlib
import io
import tempfile
import unittest

from agenscan import shape
from agenscan.__main__ import main
from agenscan.records import InputError
from tests import fixtures


def body_of(out):
    # The first line names the temp folder, a random string that can hold any
    # forbidden substring. Check only the body, which must never hold a value.
    header, _, body = out.partition("\n")
    assert header.startswith("shape of "), header
    return body


class ShapeTest(unittest.TestCase):
    def test_shape_has_keys_and_counts_but_no_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            for as_zip in (True, False):
                out = shape.describe(fixtures.claude_export(tmp, as_zip=as_zip))
                self.assertIn("conversations.json", out)
                self.assertIn("$[].chat_messages[].content[].text  <str>", out)
                self.assertIn("values of $[].chat_messages[].sender: human=2, assistant=1, robot=1", out)
                body = body_of(out)
                for secret in (fixtures.AWS_KEY, fixtures.CARD, fixtures.SSN, fixtures.GH_TOKEN, "Dana", "dana@",
                               "acquisition", "Payroll", "salaries", "customers.csv", "deploy", "u1", "c1",
                               "script", "2026-10"):
                    self.assertNotIn(secret, body)

    def test_odd_keys_and_file_names_are_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            import json, os
            with open(os.path.join(tmp, "Acme Corp chats.json"), "w") as fh:
                json.dump({"dana@example.com": {"sender": "Dana Levi", "type": "x" * 30}}, fh)
            with open(os.path.join(tmp, "notes.txt"), "w") as fh:
                fh.write("secret")
            out = shape.describe(tmp)
            self.assertIn("<name>.json", out)
            self.assertIn("$.<key>.sender  <str>", out)
            self.assertIn("not JSON", out)
            body = body_of(out)
            for leak in ("Acme", "dana", "Dana", "xxxx", "secret"):
                self.assertNotIn(leak, body)

    def test_bad_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(InputError):
                shape.describe(tmp + "/missing.zip")
            with self.assertRaises(InputError):
                shape.describe(tmp)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = fixtures.claude_export(tmp)
            buf, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
                self.assertEqual(main(["inspect", path]), 0)
                self.assertEqual(main(["inspect", tmp + "/nope"]), 2)
            self.assertIn("chat_messages", buf.getvalue())
            self.assertIn("error:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
