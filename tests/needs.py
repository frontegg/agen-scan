"""Skip rules for tests that need optional packages.

`requires_numpy` skips a test when numpy is missing; `requires_setuptools(major)` skips it when setuptools is
older than `major` or missing. In the CI model job (`AGENSCAN_REQUIRE_MODEL=1`) both do nothing, so a missing
package fails the test there.
It looks numpy up without importing it: importing numpy here would change what the tests see.
"""
import importlib.metadata
import os
import unittest
from importlib.util import find_spec

HAVE_NUMPY = find_spec("numpy") is not None
REQUIRED = os.environ.get("AGENSCAN_REQUIRE_MODEL") == "1"


def setuptools_major() -> int:
    try:
        return int(importlib.metadata.version("setuptools").split(".")[0])
    except importlib.metadata.PackageNotFoundError:
        return 0


def requires_setuptools(major: int):
    if REQUIRED:
        return lambda obj: obj
    return unittest.skipUnless(setuptools_major() >= major, f"setuptools>={major} is not installed")


if REQUIRED:
    def requires_numpy(obj):
        return obj
else:
    requires_numpy = unittest.skipUnless(HAVE_NUMPY, "numpy is not installed")
