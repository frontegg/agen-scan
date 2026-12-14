"""The README demo downloads the synthetic export from a published release."""
import os
import re
import unittest

import agenscan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RELEASE_TAG = re.compile(r"v\d+\.\d+\.\d+(rc\d+)?")  # a final or rc tag: a dev version has no release


class DemoExportTest(unittest.TestCase):
    def test_readme_demo_downloads_a_release_asset(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        tags = re.findall(r"https://github\.com/frontegg/agen-scan/releases/download/([^/\s]+)/claude-export\.zip", readme)
        self.assertEqual(len(tags), 2, "the macOS/Linux and the Windows demo")
        self.assertEqual(len(set(tags)), 1, tags)
        self.assertIsNotNone(RELEASE_TAG.fullmatch(tags[0]), tags[0])
        if ".dev" not in agenscan.__version__:   # a release commit pins its own tag; main after it keeps that tag
            self.assertEqual(tags[0], "v" + agenscan.__version__)


if __name__ == "__main__":
    unittest.main()
