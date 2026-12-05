"""Release workflow checks: the YAML as text, and verify_release.py on wheels built here."""
import base64
import csv
import hashlib
import importlib.util
import io
import json
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
SCRIPT = ROOT / ".github" / "scripts" / "verify_release.py"

MODEL_FILES = ["model.safetensors", "head.safetensors", "tokenizer.json",
               "config.json", "thresholds.json", "gate.json"]
ENTRY_POINTS = b"[console_scripts]\nagen-scan = agenscan.__main__:main\n"


def load_script():
    spec = importlib.util.spec_from_file_location("verify_release", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def record_hash(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def write_wheel(path, files, record=None):
    """Write a wheel; RECORD is computed unless `record` (name -> hash string) overrides entries."""
    files = dict(files)
    dist_info = next(n.split("/")[0] for n in files if ".dist-info/" in n)
    rows = []
    for name, data in files.items():
        rows.append([name, (record or {}).get(name, record_hash(data)), str(len(data))])
    rows.append([f"{dist_info}/RECORD", "", ""])
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    files[f"{dist_info}/RECORD"] = buf.getvalue().encode()
    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   cwd=repo, check=True, capture_output=True)


class Fixture:
    """A temp git repo at 'sha' plus builders for matching wheels."""

    def __init__(self, tmp, with_model=True):
        self.tmp = Path(tmp)
        self.repo = self.tmp / "repo"
        self.version = "1.0.0"
        self.model_version = "1.0.0"
        self.with_model = with_model
        self.core_sources = {
            "agenscan/__init__.py": f'__version__ = "{self.version}"\n'.encode(),
            "agenscan/__main__.py": b"def main():\n    pass\n",
            "agenscan/readers/__init__.py": b"",
            "agenscan/brand/logo.svg": b"<svg/>",
        }
        self.model_init = f'__version__ = "{self.model_version}"\n'.encode()
        self.model_payload = {n: f"payload of {n}".encode() for n in MODEL_FILES}
        self.model_payload["gate.json"] = json.dumps({"gate_set": "hand-labelled"}).encode()
        self.manifest = json.dumps(
            {"files": {n: sha256(d) for n, d in self.model_payload.items()}}).encode()
        self.model_card = b"# card\n"
        self.repo.mkdir(parents=True)
        git(self.repo, "init", "-q")
        sources = dict(self.core_sources)
        if with_model:
            sources["agenscan/classifier.py"] = (
                f'PINNED_MANIFEST = ("{self.model_version}", "{sha256(self.manifest)}")\n').encode()
            sources["packaging/agenscan-model/agenscan_model/__init__.py"] = self.model_init
        for name, data in sources.items():
            p = self.repo / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "x")
        self.consts = load_script().read_constants(self.repo)

    def core_files(self, **change):
        files = {n: d for n, d in self.core_sources.items()}
        if self.with_model:
            files["agenscan/classifier.py"] = (self.repo / "agenscan/classifier.py").read_bytes()
        d = f"agenscan-{self.version}.dist-info"
        requires = (f'Requires-Dist: agenscan-model=={self.model_version}; extra == "model"\n'
                    if self.with_model else "")
        files.update({
            f"{d}/METADATA": (f"Metadata-Version: 2.4\nName: agenscan\nVersion: {self.version}\n"
                              + requires).encode(),
            f"{d}/WHEEL": b"Wheel-Version: 1.0\n",
            f"{d}/top_level.txt": b"agenscan\n",
            f"{d}/entry_points.txt": ENTRY_POINTS,
            f"{d}/licenses/LICENSE": b"Apache\n",
        })
        files.update(change)
        return {k: v for k, v in files.items() if v is not None}

    def core_wheel(self, name="agenscan-1.0.0-py3-none-any.whl", record=None, **change):
        path = self.tmp / name
        write_wheel(path, self.core_files(**change), record)
        return path

    def model_files(self, **change):
        d = f"agenscan_model-{self.model_version}.dist-info"
        files = {f"agenscan_model/{n}": b for n, b in self.model_payload.items()}
        files["agenscan_model/__init__.py"] = self.model_init
        files["agenscan_model/MANIFEST.json"] = self.manifest
        files["agenscan_model/MODEL_CARD.md"] = self.model_card
        files.update({
            f"{d}/METADATA": f"Metadata-Version: 2.4\nName: agenscan-model\nVersion: {self.model_version}\n".encode(),
            f"{d}/WHEEL": b"Wheel-Version: 1.0\n",
            f"{d}/top_level.txt": b"agenscan_model\n",
            f"{d}/LICENSE": b"Apache\n",
        })
        files.update(change)
        return {k: v for k, v in files.items() if v is not None}

    def model_wheel(self, name="agenscan_model-1.0.0-py3-none-any.whl", record=None, **change):
        path = self.tmp / name
        write_wheel(path, self.model_files(**change), record)
        return path


def job_blocks():
    """Split release.yml into {job name: text} by indentation."""
    text = WORKFLOW.read_text()
    jobs = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z_-]+):\n", jobs, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def step_blocks(block):
    steps = block.split("    steps:\n", 1)[1]
    return re.split(r"^      - ", steps, flags=re.M)[1:]


class WorkflowTextTests(unittest.TestCase):
    def test_jobs_needs_and_permissions(self):
        text = WORKFLOW.read_text()
        for name in ("sha:", "draft:", "index:", "stage:", "testpypi", "model", "core"):
            self.assertIn(name, text)
        self.assertIn("workflow_dispatch:", text)
        self.assertNotRegex(text, r"(?m)^  (push|pull_request):")
        jobs = job_blocks()
        self.assertEqual(sorted(jobs), ["publish", "verify"])
        verify, publish = jobs["verify"], jobs["publish"]
        self.assertRegex(verify, r"permissions:\n\s+contents: write\n")
        self.assertNotIn("id-token", verify)
        self.assertNotIn("environment", verify)
        self.assertRegex(publish, r"needs: verify")
        self.assertRegex(publish, r"environment: \$\{\{ inputs\.index \}\}")
        self.assertRegex(publish, r"permissions:\n\s+id-token: write\n")
        self.assertNotIn("contents:", publish)
        self.assertNotIn("pypi-publish", verify)
        self.assertNotIn("twine", verify)
        self.assertIn("pypa/gh-action-pypi-publish@release/v1", publish)
        self.assertIn("https://test.pypi.org/legacy/", publish)
        self.assertNotIn("gh release", publish)
        self.assertIn("SHA256SUMS", publish)
        self.assertIn("sha256sum", publish)

    def test_verify_checkout_has_no_credentials(self):
        steps = [s for s in step_blocks(job_blocks()["verify"]) if "actions/checkout@v4" in s]
        self.assertEqual(len(steps), 1)
        self.assertIn("persist-credentials: false", steps[0])
        self.assertIn("ref: ${{ inputs.sha }}", steps[0])

    def test_token_only_on_release_download_step(self):
        text = WORKFLOW.read_text()
        steps = [s for s in step_blocks(job_blocks()["verify"]) + step_blocks(job_blocks()["publish"])
                 if "GH_TOKEN" in s]
        self.assertEqual(len(steps), 1)
        self.assertIn("gh release download", steps[0])
        self.assertIn("GH_TOKEN: ${{ github.token }}", steps[0])
        self.assertEqual(text.count("GH_TOKEN"), 1)
        self.assertEqual(text.count("github.token"), 1)
        self.assertEqual(text.count("secrets."), 0)

    def test_verify_never_installs_wheels(self):
        verify = job_blocks()["verify"]
        self.assertNotRegex(verify, r"pip\s+install")
        script = SCRIPT.read_text()
        self.assertIn('"pip", "download", "--no-deps", "--only-binary=:all:"', script)
        self.assertEqual(script.count('"download"'), 1)
        self.assertNotRegex(script, r"pip\W+install|\"install\"|'install'")
        for line in re.findall(r"pip download[^\n]*", verify):
            self.assertIn("--no-deps --only-binary=:all:", line)


class ConstantsTests(unittest.TestCase):
    def test_constants_are_read_without_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "agenscan").mkdir()
            (repo / "agenscan/__init__.py").write_text('"""doc"""\n__version__ = "2.3.4"\n')
            (repo / "agenscan/classifier.py").write_text(
                'raise SystemExit(9)\nPINNED_MANIFEST = ("1.2.3", "abcd")\n')
            model = repo / "packaging/agenscan-model/agenscan_model"
            model.mkdir(parents=True)
            (model / "__init__.py").write_text('raise SystemExit(9)\n__version__ = "1.2.3"\n')
            consts = load_script().read_constants(repo)
            self.assertEqual(consts["version"], "2.3.4")
            self.assertEqual(tuple(consts["PINNED_MANIFEST"]), ("1.2.3", "abcd"))
            self.assertEqual(consts["model_version"], "1.2.3")

    def test_core_only_when_classifier_or_model_package_is_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "agenscan").mkdir()
            (repo / "agenscan/__init__.py").write_text('__version__ = "1.0.0"\n')
            self.assertIsNone(load_script().read_constants(repo)["PINNED_MANIFEST"])
            (repo / "agenscan/classifier.py").write_text("PINNED_MANIFEST = None\n")
            self.assertIsNone(load_script().read_constants(repo)["PINNED_MANIFEST"])
            (repo / "agenscan/classifier.py").write_text('PINNED_MANIFEST = ("1.0.0", "ab")\n')
            self.assertIsNone(load_script().read_constants(repo)["PINNED_MANIFEST"])


class WheelCheckTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.mod = load_script()
        self.full = Fixture(Path(self._tmp.name) / "full")
        self.core_only = Fixture(Path(self._tmp.name) / "core", with_model=False)

    def check_core(self, fx, whl):
        return self.mod.check_core_wheel(whl, fx.repo, fx.consts)

    def check_model(self, fx, whl):
        return self.mod.check_model_wheel(whl, fx.repo, fx.consts)

    def test_good_wheels_pass(self):
        fx = self.full
        self.assertEqual(self.check_core(fx, fx.core_wheel()), [])
        self.assertEqual(self.check_model(fx, fx.model_wheel()), [])
        fx = self.core_only
        self.assertEqual(self.check_core(fx, fx.core_wheel()), [])

    def test_core_wheel_files_must_match_git(self):
        fx = self.full
        extra = self.check_core(fx, fx.core_wheel(**{"agenscan/brand/x.woff2": b"font"}))
        self.assertTrue(any("x.woff2" in p for p in extra), extra)
        missing = self.check_core(fx, fx.core_wheel(**{"agenscan/__main__.py": None}))
        self.assertTrue(any("__main__.py" in p for p in missing), missing)
        changed = self.check_core(fx, fx.core_wheel(**{"agenscan/__main__.py": b"def main():\n    pas\n"}))
        self.assertTrue(any("__main__.py" in p for p in changed), changed)

    def test_core_version_and_extra_pin(self):
        fx = self.full
        d = "agenscan-1.0.0.dist-info/METADATA"
        wrong_pin = b'Name: agenscan\nVersion: 1.0.0\nRequires-Dist: agenscan-model==9.9.9; extra == "model"\n'
        self.assertTrue(self.check_core(fx, fx.core_wheel(**{d: wrong_pin})))
        no_pin = b"Name: agenscan\nVersion: 1.0.0\n"
        self.assertTrue(self.check_core(fx, fx.core_wheel(**{d: no_pin})))
        wrong_version = b'Name: agenscan\nVersion: 1.0.1\nRequires-Dist: agenscan-model==1.0.0; extra == "model"\n'
        self.assertTrue(self.check_core(fx, fx.core_wheel(**{d: wrong_version})))
        fx = self.core_only
        with_pin = b'Name: agenscan\nVersion: 1.0.0\nRequires-Dist: agenscan-model==1.0.0; extra == "model"\n'
        self.assertTrue(self.check_core(fx, fx.core_wheel(**{d: with_pin})))

    def test_model_wheel_init_must_match_git(self):
        fx = self.full
        problems = self.check_model(fx, fx.model_wheel(**{"agenscan_model/__init__.py": b'__version__ = "1.0.0"\n# x\n'}))
        self.assertTrue(any("__init__.py" in p for p in problems), problems)

    def test_model_wheel_files_must_match_manifest(self):
        fx = self.full
        problems = self.check_model(fx, fx.model_wheel(**{"agenscan_model/head.safetensors": b"tampered"}))
        self.assertTrue(any("head.safetensors" in p for p in problems), problems)

    def test_model_wheel_manifest_pin_set_size_and_gate(self):
        fx = self.full
        other = json.dumps({"files": {}}).encode()
        problems = self.check_model(fx, fx.model_wheel(**{"agenscan_model/MANIFEST.json": other}))
        self.assertTrue(any("PINNED_MANIFEST" in p for p in problems), problems)
        problems = self.check_model(fx, fx.model_wheel(**{"agenscan_model/stray.bin": b"x"}))
        self.assertTrue(any("stray.bin" in p for p in problems), problems)
        problems = self.check_model(fx, fx.model_wheel(**{"agenscan_model/MODEL_CARD.md": None}))
        self.assertTrue(any("MODEL_CARD.md" in p for p in problems), problems)
        d = "agenscan_model-1.0.0.dist-info/METADATA"
        problems = self.check_model(fx, fx.model_wheel(**{d: b"Name: agenscan-model\nVersion: 1.0.1\n"}))
        self.assertTrue(any("version" in p.lower() for p in problems), problems)
        # a wrong gate_set, with MANIFEST.json and the pin kept consistent
        bad = Fixture(Path(self._tmp.name) / "badgate")
        gate = json.dumps({"gate_set": "synthetic"}).encode()
        bad.model_payload["gate.json"] = gate
        manifest = json.dumps({"files": {n: sha256(d) for n, d in bad.model_payload.items()}}).encode()
        bad.manifest = manifest
        (bad.repo / "agenscan/classifier.py").write_text(
            f'PINNED_MANIFEST = ("1.0.0", "{sha256(manifest)}")\n')
        bad.consts = self.mod.read_constants(bad.repo)
        problems = self.check_model(bad, bad.model_wheel())
        self.assertTrue(any("gate_set" in p for p in problems), problems)

    def test_model_wheel_must_be_under_100_mb(self):
        fx = self.full
        whl = fx.model_wheel()
        original = self.mod.MAX_MODEL_WHEEL_BYTES
        self.mod.MAX_MODEL_WHEEL_BYTES = whl.stat().st_size - 1
        try:
            self.assertTrue(any("MB" in p or "size" in p for p in self.check_model(fx, whl)))
        finally:
            self.mod.MAX_MODEL_WHEEL_BYTES = original
        self.assertEqual(original, 100 * 1024 * 1024)

    def test_dist_info_allows_only_known_files(self):
        fx = self.full
        problems = self.check_core(fx, fx.core_wheel(**{"agenscan-1.0.0.dist-info/x.pth": b"import os"}))
        self.assertTrue(any("x.pth" in p for p in problems), problems)
        problems = self.check_model(fx, fx.model_wheel(**{"agenscan_model-1.0.0.dist-info/x.pth": b"import os"}))
        self.assertTrue(any("x.pth" in p for p in problems), problems)
        two = ENTRY_POINTS + b"evil = os:system\n"
        problems = self.check_core(fx, fx.core_wheel(**{"agenscan-1.0.0.dist-info/entry_points.txt": two}))
        self.assertTrue(any("entry_points" in p for p in problems), problems)
        problems = self.check_model(fx, fx.model_wheel(**{"agenscan_model-1.0.0.dist-info/entry_points.txt": ENTRY_POINTS}))
        self.assertTrue(any("entry_points" in p for p in problems), problems)
        # licence files stay allowed
        self.assertEqual(self.check_core(fx, fx.core_wheel(**{"agenscan-1.0.0.dist-info/NOTICE.txt": b"n"})), [])

    def test_record_hashes_must_match(self):
        fx = self.full
        bad = {"agenscan/__main__.py": "sha256=AAAA"}
        problems = self.check_core(fx, fx.core_wheel(record=bad))
        self.assertTrue(any("RECORD" in p and "__main__.py" in p for p in problems), problems)
        bad = {"agenscan_model/head.safetensors": record_hash(b"other")}
        problems = self.check_model(fx, fx.model_wheel(record=bad))
        self.assertTrue(any("RECORD" in p for p in problems), problems)

    def test_record_must_list_every_file(self):
        fx = self.full
        whl = fx.core_wheel()
        with zipfile.ZipFile(whl, "a") as z:
            z.writestr("agenscan/unlisted.py", b"x")
        problems = self.check_core(fx, whl)
        self.assertTrue(any("unlisted.py" in p and "RECORD" in p for p in problems), problems)


class MainTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.mod = load_script()
        self.tmp = Path(self._tmp.name)

    def run_main(self, fx, wheels, stage, extra=()):
        draft = self.tmp / "draft"
        shutil.rmtree(draft, ignore_errors=True)
        draft.mkdir()
        shutil.rmtree(self.tmp / "out", ignore_errors=True)
        for w in wheels:
            (draft / w.name).write_bytes(w.read_bytes())
        out = self.tmp / "out"
        code = self.mod.main(["--repo", str(fx.repo), "--wheels", str(draft), "--stage", stage,
                              "--out", str(out), *extra])
        return code, out

    def test_stage_wheel_and_sums_are_written(self):
        fx = Fixture(self.tmp / "a")
        code, out = self.run_main(fx, [fx.core_wheel(), fx.model_wheel()], "model")
        self.assertEqual(code, 0)
        files = sorted(p.name for p in (out / "dist").iterdir())
        self.assertEqual(files, ["agenscan_model-1.0.0-py3-none-any.whl"])
        line = (out / "SHA256SUMS").read_text().strip()
        digest, name = line.split("  ")
        self.assertEqual(name, "dist/agenscan_model-1.0.0-py3-none-any.whl")
        self.assertEqual(digest, sha256((out / name).read_bytes()))

    def test_core_only_rejects_model_stage_and_model_wheel(self):
        fx = Fixture(self.tmp / "b", with_model=False)
        code, _ = self.run_main(fx, [fx.core_wheel()], "model")
        self.assertNotEqual(code, 0)
        other = Fixture(self.tmp / "c")
        code, _ = self.run_main(fx, [fx.core_wheel(), other.model_wheel()], "core")
        self.assertNotEqual(code, 0)
        code, _ = self.run_main(fx, [fx.core_wheel()], "core")
        self.assertEqual(code, 0)

    def test_core_hotfix_checks_the_published_model_wheel(self):
        fx = Fixture(self.tmp / "d")
        calls = []

        def fake_download(version, dest, index):
            calls.append(version)
            return fx.model_wheel()
        self.mod.download_model_wheel = fake_download
        code, out = self.run_main(fx, [fx.core_wheel()], "core")
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["1.0.0"])
        self.assertEqual([p.name for p in (out / "dist").iterdir()], ["agenscan-1.0.0-py3-none-any.whl"])
        code, _ = self.run_main(fx, [fx.core_wheel()], "model")
        self.assertNotEqual(code, 0)
        # the published model wheel is bad -> fail
        self.mod.download_model_wheel = lambda v, d, i: fx.model_wheel(**{"agenscan_model/head.safetensors": b"x"})
        code, _ = self.run_main(fx, [fx.core_wheel()], "core")
        self.assertNotEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
