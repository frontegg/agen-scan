"""Skip rules for tests that need optional packages.

`requires_numpy` skips a test when numpy is missing. In the CI model job
(`AGENSCAN_REQUIRE_MODEL=1`) it does nothing, so a missing numpy fails the test there.
It looks numpy up without importing it: importing numpy here would change what the tests see.
"""
import os
import unittest
from importlib.util import find_spec

HAVE_NUMPY = find_spec("numpy") is not None

if os.environ.get("AGENSCAN_REQUIRE_MODEL") == "1":
    def requires_numpy(obj):
        return obj
else:
    requires_numpy = unittest.skipUnless(HAVE_NUMPY, "numpy is not installed")
