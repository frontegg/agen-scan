"""The local model classifier. This module holds the constants only; the loader comes later.

Importing it must stay free of numpy and of every heavy import.
"""

# Thresholds are valid only for the chunk values they were tuned with. MANIFEST.json,
# thresholds.json and gate.json record them, and load() checks them against these.
MAX_CHARS = 32_768
CHUNK_TOKENS = 512
MAX_CHUNKS = 8

# (version, sha256 of MANIFEST.json) of the one agenscan-model this core release uses,
# or None in a release without the model. Only the release PR sets it.
PINNED_MANIFEST = ("1.0.0rc1", "f27de70fb643a629d96e733c3049203efb1adb2871836333fb86bae5a620d165")
