"""The container build: pinned base image, numpy by hash, wheels from dist-local only."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / "Dockerfile"
NUMPY = ROOT / "docker" / "numpy-requirements.txt"


class DockerfileTests(unittest.TestCase):
    def test_base_image_is_pinned_by_digest(self):
        base = re.findall(r"(?m)^FROM (\S+)", DOCKERFILE.read_text())
        self.assertEqual(len(base), 1)
        self.assertRegex(base[0], r"^python:3\.13-alpine@sha256:[0-9a-f]{64}$")

    def test_numpy_comes_by_hash_and_only_with_the_model(self):
        text = DOCKERFILE.read_text()
        steps = [l for l in text.splitlines() if l.startswith("RUN ") and "numpy-requirements.txt" in l]
        self.assertEqual(len(steps), 1)
        step = steps[0]
        self.assertIn('if [ -n "$EXTRA" ]', step)
        for flag in ("--require-hashes", "--only-binary=:all:", "--no-deps", "-r /app/docker/numpy-requirements.txt"):
            self.assertIn(flag, step)
        # the core install keeps PIP_NO_INDEX; only the numpy step drops it
        self.assertIn("env -u PIP_NO_INDEX -u PIP_FIND_LINKS pip install", step)
        self.assertLess(text.index(step), text.index('pip install --no-cache-dir "${CORE_SPEC}'))

    def test_numpy_pin_is_in_the_supported_range_for_both_platforms(self):
        lines = [l.strip() for l in NUMPY.read_text().splitlines() if l.strip() and not l.startswith("#")]
        joined = " ".join(l.rstrip("\\").strip() for l in lines)
        m = re.fullmatch(r"numpy==(\d+)\.(\d+)\.(\d+)((?: --hash=sha256:[0-9a-f]{64})+)", joined)
        self.assertTrue(m, joined)
        major, minor = int(m.group(1)), int(m.group(2))
        self.assertTrue((1, 26) <= (major, minor) < (3, 0))
        self.assertEqual(len(re.findall(r"--hash=", m.group(4))), 2)   # musllinux x86_64 and aarch64
        self.assertIn("musllinux_1_2_x86_64", NUMPY.read_text())
        self.assertIn("musllinux_1_2_aarch64", NUMPY.read_text())

    def test_build_context_holds_the_numpy_pin(self):
        self.assertIn("!docker", (ROOT / ".dockerignore").read_text().splitlines())
        self.assertIn("COPY docker/numpy-requirements.txt /app/docker/", DOCKERFILE.read_text())


if __name__ == "__main__":
    unittest.main()
