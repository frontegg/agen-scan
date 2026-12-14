"""The README demo downloads the synthetic export from the release of this version."""
import os
import re
import unittest

import agenscan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class DemoExportTest(unittest.TestCase):
    def test_readme_demo_downloads_the_release_asset(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        urls = re.findall(r"https://github\.com/frontegg/agen-scan/releases/download/(v[^/\s]+)/claude-export\.zip", readme)
        self.assertEqual(len(urls), 2, "the macOS/Linux and the Windows demo")
        self.assertEqual(set(urls), {"v" + agenscan.__version__})


if __name__ == "__main__":
    unittest.main()
