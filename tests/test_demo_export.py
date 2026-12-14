"""docs/demo/claude-export.zip is the README demo: it must stay the synthetic export of tests.synthetic."""
import os
import tempfile
import unittest
import zipfile

from tests import synthetic

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "docs", "demo", "claude-export.zip")


def _members(path):
    with zipfile.ZipFile(path) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


class DemoExportTest(unittest.TestCase):
    def test_demo_zip_is_the_synthetic_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            fresh = synthetic.write_claude_export(synthetic.make_world(), tmp)
            self.assertEqual(_members(DEMO), _members(fresh),
                             "regenerate: python3 -m tests.synthetic --out demo && cp demo/claude-export.zip docs/demo/")

    def test_readme_demo_downloads_this_file(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertIn("https://github.com/frontegg/agen-scan/raw/main/docs/demo/claude-export.zip", readme)


if __name__ == "__main__":
    unittest.main()
