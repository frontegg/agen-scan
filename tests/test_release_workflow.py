"""Release workflow checks: the YAML as text, and verify_release.py on wheels built here."""
import base64
import contextlib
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
CHECK_SHA = ROOT / ".github" / "scripts" / "check_release_sha.py"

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

    def __init__(self, tmp, with_model=True, model_version="1.0.0", gate_set="hand-labelled", version="1.0.0"):
        self.tmp = Path(tmp)
        self.repo = self.tmp / "repo"
        self.version = version
        self.model_version = model_version
        self.with_model = with_model
        self.core_sources = {
            "agenscan/__init__.py": f'__version__ = "{self.version}"\n'.encode(),
            "agenscan/__main__.py": b"def main():\n    pass\n",
            "agenscan/readers/__init__.py": b"",
            "agenscan/brand/logo.svg": b"<svg/>",
        }
        self.model_init = f'__version__ = "{self.model_version}"\n'.encode()
        self.model_payload = {n: f"payload of {n}".encode() for n in MODEL_FILES}
        self.model_payload["gate.json"] = json.dumps({"gate_set": gate_set}).encode()
        self.manifest = json.dumps(
            {"files": {n: sha256(d) for n, d in self.model_payload.items()}}).encode()
        self.model_card = b"# card\n"
        self.readme = b"# AgenScan\n\nThe README at the release commit.\n"
        self.repo.mkdir(parents=True)
        git(self.repo, "init", "-q")
        sources = dict(self.core_sources)
        sources["README.md"] = self.readme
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
        requires = ('Requires-Dist: numpy<3,>=1.26; extra == "model"\n'
                    f'Requires-Dist: agenscan-model=={self.model_version}; extra == "model"\n'
                    if self.consts["PINNED_MANIFEST"] else "")
        files.update({
            f"{d}/METADATA": (f"Metadata-Version: 2.4\nName: agenscan\nVersion: {self.version}\n"
                              + requires + "Description-Content-Type: text/markdown\n\n").encode() + self.readme,
            f"{d}/WHEEL": b"Wheel-Version: 1.0\n",
            f"{d}/top_level.txt": b"agenscan\n",
            f"{d}/entry_points.txt": ENTRY_POINTS,
            f"{d}/licenses/LICENSE": b"Apache\n",
        })
        files.update(change)
        return {k: v for k, v in files.items() if v is not None}

    def core_wheel(self, name=None, record=None, **change):
        path = self.tmp / (name or f"agenscan-{self.version}-py3-none-any.whl")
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

    def model_wheel(self, name=None, record=None, **change):
        path = self.tmp / (name or f"agenscan_model-{self.model_version}-py3-none-any.whl")
        write_wheel(path, self.model_files(**change), record)
        return path


def job_blocks():
    """Split release.yml into {job name: text} by indentation."""
    text = WORKFLOW.read_text()
    jobs = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z_-]+):\n", jobs, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def permission_lines(text, indent):
    """The 'key: value' lines under a `permissions:` key at `indent`; {'{}'} for `permissions: {}`."""
    pad = " " * indent
    m = re.search(rf"(?m)^{pad}permissions:(.*)\n((?:{pad}  .+\n)*)", text)
    assert m, "no permissions block"
    if m.group(1).strip():
        return {m.group(1).strip()}
    return {line.strip() for line in m.group(2).splitlines()}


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
        self.assertEqual(permission_lines(text.split("\njobs:\n", 1)[0], 0), {"{}"})
        jobs = job_blocks()
        self.assertEqual(sorted(jobs), ["publish", "verify"])
        verify, publish = jobs["verify"], jobs["publish"]
        self.assertEqual(permission_lines(verify, 4), {"contents: write", "pull-requests: read"})
        self.assertEqual(permission_lines(publish, 4), {"id-token: write"})
        self.assertNotIn("environment", verify)
        self.assertRegex(publish, r"(?m)^    needs: verify$")
        self.assertRegex(publish, r"(?m)^    environment: \$\{\{ inputs\.index \}\}$")
        self.assertNotIn("pypi-publish", verify)
        self.assertNotIn("twine", verify)
        self.assertNotIn("gh release", publish)
        self.assertRegex(publish, r"(?m)^    if: github\.ref == 'refs/heads/main'$")

    def test_every_action_is_pinned_by_sha(self):
        for name, block in job_blocks().items():
            uses = re.findall(r"(?m)^\s+(?:- )?uses: (\S+)(.*)$", block)
            self.assertTrue(uses, name)
            for ref, comment in uses:
                self.assertRegex(ref, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", name)
                self.assertRegex(comment, r"^ # v\d+\.\d+\.\d+$", name)
        text = WORKFLOW.read_text()
        self.assertEqual(len(re.findall(r"uses:", text)),
                         sum(len(re.findall(r"uses:", b)) for b in job_blocks().values()))

    def test_verify_accepts_main_or_an_approved_release_pr_head(self):
        steps = step_blocks(job_blocks()["verify"])
        src = [i for i, s in enumerate(steps) if "path: src" in s]
        self.assertEqual(len(src), 1)
        self.assertIn("fetch-depth: 0", steps[src[0]])  # brings origin/main; no credentials kept
        guard = [i for i, s in enumerate(steps) if "check_release_sha.py" in s]
        self.assertEqual(len(guard), 1)
        step = steps[guard[0]]
        self.assertGreater(guard[0], src[0])
        self.assertLess(guard[0], min(i for i, s in enumerate(steps) if "verify_release.py" in s))
        self.assertIn("SHA: ${{ inputs.sha }}", step)
        self.assertIn("GH_TOKEN: ${{ github.token }}", step)
        self.assertIn('python .github/scripts/check_release_sha.py --sha "$SHA" --src src --repo "$GITHUB_REPOSITORY"',
                      step)
        self.assertNotIn("${{ inputs.sha }}", step.split("run:")[1])
        script = CHECK_SHA.read_text()
        self.assertIn('"merge-base", "--is-ancestor"', script)   # path (a): on main
        self.assertIn("refs/remotes/origin/main", script)
        self.assertIn("reviews(last: 100)", script)              # path (b): an approved open PR into main
        self.assertIn("authorCanPushToRepository", script)
        self.assertIn("totalCount", script)
        self.assertNotIn("reviewDecision", script)               # null without branch protection
        self.assertIn('baseRefName: "main"', script)
        self.assertIn("states: OPEN", script)

    def test_publish_steps(self):
        steps = step_blocks(job_blocks()["publish"])
        uploads = [i for i, s in enumerate(steps) if "gh-action-pypi-publish" in s]
        self.assertEqual(len(uploads), 2)
        check = [i for i, s in enumerate(steps) if "sha256sum --check" in s and "SHA256SUMS" in s]
        self.assertEqual(len(check), 1)
        self.assertLess(check[0], min(uploads))
        by_index = {}
        for i in uploads:
            step = steps[i]
            self.assertRegex(step, r"pypa/gh-action-pypi-publish@[0-9a-f]{40} # v1\.")
            self.assertIn("packages-dir: release/dist", step)
            by_index["testpypi" if "test.pypi.org" in step else "pypi"] = step
        self.assertEqual(sorted(by_index), ["pypi", "testpypi"])
        self.assertIn("if: ${{ inputs.index == 'testpypi' }}", by_index["testpypi"])
        self.assertIn("repository-url: https://test.pypi.org/legacy/", by_index["testpypi"])
        self.assertIn("if: ${{ inputs.index == 'pypi' }}", by_index["pypi"])
        self.assertNotIn("repository-url", by_index["pypi"])

    def test_verify_checkout_has_no_credentials(self):
        steps = step_blocks(job_blocks()["verify"])
        checks = [i for i, s in enumerate(steps) if "actions/checkout@" in s]
        self.assertEqual(len(checks), 2)
        main_co, src_co = steps[checks[0]], steps[checks[1]]
        for step in (main_co, src_co):
            self.assertIn("persist-credentials: false", step)
        self.assertNotIn("ref:", main_co)
        self.assertNotIn("path:", main_co)
        self.assertIn("ref: ${{ inputs.sha }}", src_co)
        self.assertIn("path: src", src_co)
        # the sha is checked before any checkout, read from env
        guard = [i for i, s in enumerate(steps) if "40 lowercase hex" in s]
        self.assertEqual(len(guard), 1)
        self.assertLess(guard[0], checks[0])
        self.assertIn("SHA: ${{ inputs.sha }}", steps[guard[0]])
        self.assertIn("[0-9a-f]{40}", steps[guard[0]])
        self.assertNotIn("${{ inputs.sha }}", steps[guard[0]].split("run:")[1])
        # the verifier runs from the main checkout and reads the code at src
        runs = [s for s in steps if "verify_release.py" in s]
        self.assertEqual(len(runs), 1)
        self.assertIn("python .github/scripts/verify_release.py --repo src ", runs[0])
        self.assertNotIn("src/.github", runs[0])

    def test_token_only_on_release_download_and_sha_check_steps(self):
        text = WORKFLOW.read_text()
        steps = [s for s in step_blocks(job_blocks()["verify"]) + step_blocks(job_blocks()["publish"])
                 if "GH_TOKEN" in s]
        self.assertEqual(len(steps), 2)
        self.assertEqual(sum("gh release download" in s for s in steps), 1)
        self.assertEqual(sum("check_release_sha.py" in s for s in steps), 1)
        for step in steps:
            self.assertIn("GH_TOKEN: ${{ github.token }}", step)
        self.assertEqual(text.count("GH_TOKEN"), 2)
        self.assertEqual(text.count("github.token"), 2)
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


SHA = "a" * 40
OTHER = "b" * 40


def review(state="APPROVED", login="lee", oid=SHA, at="2026-12-06T10:00:00Z", kind="User", can_push=True):
    return {"state": state, "submittedAt": at, "author": {"__typename": kind, "login": login}, "commit": {"oid": oid},
            "authorCanPushToRepository": can_push}


def pr(head=SHA, base="main", reviews=None, number=7, author="dana", total=None):
    """An open PR as the query gives it. reviewDecision is null: main has no branch protection."""
    nodes = [review()] if reviews is None else reviews
    return {"number": number, "headRefOid": head, "baseRefName": base, "reviewDecision": None,
            "author": {"login": author},
            "reviews": {"totalCount": len(nodes) if total is None else total, "nodes": nodes}}


class ReleaseShaTests(unittest.TestCase):
    """check_release_sha.py with git and gh stubbed: no network, no repository."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("check_release_sha", CHECK_SHA)
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.calls = []

    def run_check(self, on_main, pages):
        """`on_main`: the merge-base exit code. `pages`: the pullRequests pages that the GraphQL stub returns."""
        pages = list(pages)

        def run(cmd, **kw):
            self.calls.append(cmd)
            if cmd[0] == "git":
                return subprocess.CompletedProcess(cmd, on_main, "", "")
            nodes, more = pages.pop(0)
            doc = {"data": {"repository": {"pullRequests": {
                "nodes": nodes, "pageInfo": {"hasNextPage": more, "endCursor": "c1" if more else None}}}}}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(doc), "")
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = self.mod.main(["--sha", SHA, "--src", "src", "--repo", "acme/scan"], run=run)
        return code, err.getvalue()

    def test_a_sha_on_main_is_ok_without_a_query(self):
        code, _ = self.run_check(0, [])
        self.assertEqual(code, 0)
        self.assertEqual([c[0] for c in self.calls], ["git"])

    def test_the_head_of_an_approved_open_pr_into_main_is_ok(self):
        code, _ = self.run_check(1, [([pr(head=OTHER, number=3)], True), ([pr()], False)])  # second page
        self.assertEqual(code, 0)
        query = [c for c in self.calls if c[0] == "gh"]
        self.assertEqual(len(query), 2)
        self.assertIn("after=c1", query[1])

    def test_an_approval_after_changes_requested_by_the_same_reviewer_is_ok(self):
        reviews = [review("CHANGES_REQUESTED", at="2026-12-06T09:00:00Z"), review("COMMENTED", login="kim"),
                   review(at="2026-12-06T10:00:00Z")]
        code, _ = self.run_check(1, [([pr(reviews=reviews)], False)])
        self.assertEqual(code, 0)

    def test_refused(self):
        cases = {
            "no review": [pr(reviews=[])],
            "only a comment": [pr(reviews=[review("COMMENTED")])],
            "approval of an older commit": [pr(reviews=[review(oid=OTHER)])],
            "approval by a bot": [pr(reviews=[review(login="agen-forge", kind="Bot")])],
            "approval by the PR author": [pr(reviews=[review(login="dana")])],
            "approval, then changes requested by another reviewer": [pr(reviews=[
                review(at="2026-12-06T10:00:00Z"), review("CHANGES_REQUESTED", login="kim", at="2026-12-06T11:00:00Z")])],
            "approval, then changes requested by the same reviewer": [pr(reviews=[
                review(at="2026-12-06T10:00:00Z"), review("CHANGES_REQUESTED", at="2026-12-06T11:00:00Z")])],
            "approval by a reviewer who cannot push": [pr(reviews=[review(can_push=False)])],
            "PR into another base": [pr(base="release")],
            "unknown sha": [pr(head=OTHER)],
            "no open PR": [],
        }
        for name, nodes in cases.items():
            with self.subTest(name):
                code, err = self.run_check(1, [(nodes, False)])
                self.assertEqual(code, 1)
                self.assertIn("is not on main", err)
                self.assertIn("approved", err)

    def test_more_than_100_reviews_is_refused(self):
        code, err = self.run_check(1, [([pr(total=101)], False)])
        self.assertEqual(code, 1)
        self.assertIn("more than 100 reviews", err)

    def test_a_failed_query_is_refused(self):
        def run(cmd, **kw):
            if cmd[0] == "git":
                return subprocess.CompletedProcess(cmd, 1, "", "")
            return subprocess.CompletedProcess(cmd, 1, "", "HTTP 401")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.mod.main(["--sha", SHA, "--src", "src", "--repo", "acme/scan"], run=run)
        self.assertEqual(code, 1)
        self.assertIn("HTTP 401", err.getvalue())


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

    def test_a_pre_release_pin_is_the_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "agenscan").mkdir()
            (repo / "agenscan/__init__.py").write_text('__version__ = "1.0.0"\n')
            (repo / "packaging/agenscan-model/agenscan_model").mkdir(parents=True)
            for pin in ("1.0.0rc1", "1.0.0.dev0", "1.0.0a2", "1.0.0b1", "1.0.0", "1.0.1"):
                with self.subTest(pin):
                    (repo / "agenscan/classifier.py").write_text(f'PINNED_MANIFEST = ("{pin}", "ab")\n')
                    consts = load_script().read_constants(repo)
                    self.assertEqual(consts["PINNED_MANIFEST"], (pin, "ab"))
                    self.assertEqual(consts["pin_in_code"], (pin, "ab"))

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

    def test_core_wheel_needs_the_console_script(self):
        fx = self.full
        problems = self.check_core(fx, fx.core_wheel(**{"agenscan-1.0.0.dist-info/entry_points.txt": None}))
        self.assertTrue(any("entry_points.txt" in p and "missing" in p for p in problems), problems)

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
        # Each bad METADATA keeps the valid README body: the check must fail on the pin or version, not the README.
        fx = self.full
        d = "agenscan-1.0.0.dist-info/METADATA"
        head = b"Name: agenscan\nVersion: 1.0.0\n"
        np = b'Requires-Dist: numpy<3,>=1.26; extra == "model"\n'
        pin = b'Requires-Dist: agenscan-model==1.0.0; extra == "model"\n'
        readme = b"\n" + fx.readme

        def problems(fixture, headers):
            got = self.check_core(fixture, fixture.core_wheel(**{d: headers + readme}))
            self.assertNotIn("the wheel's README differs from README.md at the release commit", got)
            return got
        self.assertEqual(problems(fx, head + pin + np), [])  # order is free
        for bad in (head + np + pin.replace(b"1.0.0", b"9.9.9"), head + np, head + pin,
                    head + np.replace(b"<3", b"<4") + pin,
                    head + np + pin + b'Requires-Dist: requests; extra == "model"\n'):
            with self.subTest(bad):
                got = problems(fx, bad)
                self.assertTrue(any(p.startswith("model extra must be exactly") for p in got), got)
        got = problems(fx, b"Name: agenscan\nVersion: 1.0.1\n" + np + pin)
        self.assertIn("core version 1.0.1 != agenscan.__version__ 1.0.0", got)
        got = problems(self.core_only, head + np + pin)
        self.assertTrue(any(p.startswith("model extra must be exactly") for p in got), got)

    def test_injected_dependency_is_a_problem(self):
        fx = self.full
        d = "agenscan-1.0.0.dist-info/METADATA"
        def inject(meta, line=b"Requires-Dist: requests\n"):  # a header: before the blank line that ends them
            return meta.replace(b"\n\n", b"\n" + line + b"\n", 1)
        problems = self.check_core(fx, fx.core_wheel(**{d: inject(fx.core_files()[d])}))
        self.assertTrue(any("requests" in p for p in problems), problems)
        core = self.core_only
        problems = self.check_core(core, core.core_wheel(**{d: inject(core.core_files()[d])}))
        self.assertTrue(any("requests" in p for p in problems), problems)
        md = "agenscan_model-1.0.0.dist-info/METADATA"
        base = fx.model_files()[md]
        for line in (b"Requires-Dist: requests\n", b'Requires-Dist: numpy; extra == "x"\n'):
            self.assertTrue(self.check_model(fx, fx.model_wheel(**{md: base + line})))

    def test_core_long_description_is_the_readme(self):
        fx = self.full
        d = "agenscan-1.0.0.dist-info/METADATA"
        self.assertEqual(self.check_core(fx, fx.core_wheel()), [])               # body form, as setuptools writes
        meta = fx.core_files()[d]
        headers = meta.split(b"\n\n", 1)[0] + b"\n"
        problem = "the wheel's README differs from README.md at the release commit"
        # A folded Description header: twine uploads it with its continuation prefixes, so PyPI shows another text.
        for prefix in (b"\n        ", b"\n       |"):
            folded = b"Description: " + fx.readme.rstrip(b"\n").replace(b"\n", prefix) + b"\n"
            with self.subTest(prefix):
                self.assertIn(problem, self.check_core(fx, fx.core_wheel(**{d: headers + folded})))
                self.assertIn(problem, self.check_core(fx, fx.core_wheel(**{d: headers + folded + b"\n" + fx.readme})))
        stale = headers + b"\n" + b"# AgenScan\n\nThe old README.\n"
        self.assertIn(problem, self.check_core(fx, fx.core_wheel(**{d: stale})))
        self.assertIn(problem, self.check_core(fx, fx.core_wheel(**{d: headers})))   # no description at all
        (fx.repo / "README.md").write_bytes(fx.readme + b"A line added at the release commit.\n")
        self.assertIn(problem, self.check_core(fx, fx.core_wheel()))           # README changed, wheel did not

    def test_name_and_filename_must_match_metadata(self):
        fx = self.full
        d = "agenscan-1.0.0.dist-info/METADATA"
        self.assertTrue(self.check_core(fx, fx.core_wheel(name="agenscan-1.0.1-py3-none-any.whl")))
        self.assertTrue(self.check_core(fx, fx.core_wheel(name="other-1.0.0-py3-none-any.whl")))
        bad = fx.core_files()[d].replace(b"Name: agenscan", b"Name: evil")
        self.assertTrue(any("Name" in p for p in self.check_core(fx, fx.core_wheel(**{d: bad}))))
        self.assertTrue(self.check_model(fx, fx.model_wheel(name="agenscan_model-1.0.1-py3-none-any.whl")))
        md = "agenscan_model-1.0.0.dist-info/METADATA"
        bad = fx.model_files()[md].replace(b"Name: agenscan-model", b"Name: agenscan")
        self.assertTrue(any("Name" in p for p in self.check_model(fx, fx.model_wheel(**{md: bad}))))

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
        # verify_release.py prints progress lines to stdout; keep the suite output clean.
        with contextlib.redirect_stdout(io.StringIO()):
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

    def test_rc_pin_runs_the_model_checks(self):
        fx = Fixture(self.tmp / "rc", model_version="1.0.0rc1")
        d = "agenscan-1.0.0.dist-info/METADATA"
        self.assertIn(b"agenscan-model==1.0.0rc1", fx.core_files()[d])   # the model extra follows the rc pin
        self.assertEqual(self.mod.check_core_wheel(fx.core_wheel(), fx.repo, fx.consts), [])
        rc = fx.model_wheel("agenscan_model-1.0.0rc1-py3-none-any.whl")
        self.assertEqual(self.mod.check_model_wheel(rc, fx.repo, fx.consts), [])
        synthetic = Fixture(self.tmp / "rcsyn", model_version="1.0.0rc1", gate_set="synthetic")
        whl = synthetic.model_wheel("agenscan_model-1.0.0rc1-py3-none-any.whl")
        self.assertEqual(self.mod.check_model_wheel(whl, synthetic.repo, synthetic.consts), [])   # rc: any gate
        final = Fixture(self.tmp / "finsyn", gate_set="synthetic")
        self.assertIn('gate.json gate_set must be "hand-labelled", got \'synthetic\'',
                      self.mod.check_model_wheel(final.model_wheel(), final.repo, final.consts))
        bare = b"Metadata-Version: 2.4\nName: agenscan\nVersion: 1.0.0\n\n" + fx.readme   # the README is valid
        got = self.mod.check_core_wheel(fx.core_wheel(**{d: bare}), fx.repo, fx.consts)
        self.assertTrue(any(p.startswith("model extra must be exactly") for p in got), got)  # no extra

    def test_rc_pin_goes_to_pypi_only_with_an_rc_version(self):
        # a final or a dev version with an rc pin: image stage only (sha-<commit> images)
        for version in ("1.0.0", "1.0.0.dev0"):
            fx = Fixture(self.tmp / f"rcpypi-{version}", model_version="1.0.0rc1", gate_set="synthetic",
                         version=version)
            rc = fx.model_wheel()
            self.mod.download_model_wheel = lambda *a: self.fail("downloaded agenscan-model for an rc pin")
            for stage, wheels in (("model", [rc]), ("core", [fx.core_wheel()])):
                with self.subTest(version=version, stage=stage), contextlib.redirect_stderr(io.StringIO()) as err:
                    code, _ = self.run_main(fx, wheels, stage)
                self.assertNotEqual(code, 0)
                self.assertIn(f"stage={stage}: the model pin 1.0.0rc1 is a pre-release", err.getvalue())

    def test_rc_version_with_rc_pin_goes_to_pypi(self):
        fx = Fixture(self.tmp / "rcrc", model_version="1.0.0rc1", gate_set="synthetic", version="1.0.0rc1")
        code, out = self.run_main(fx, [fx.core_wheel(), fx.model_wheel()], "model")
        self.assertEqual(code, 0)
        self.assertEqual([p.name for p in (out / "dist").iterdir()], ["agenscan_model-1.0.0rc1-py3-none-any.whl"])
        calls = []

        def fake_download(version, dest, index):
            calls.append(version)
            return fx.model_wheel()
        self.mod.download_model_wheel = fake_download
        code, out = self.run_main(fx, [fx.core_wheel()], "core")
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["1.0.0rc1"])                     # the published rc model is checked
        self.assertEqual([p.name for p in (out / "dist").iterdir()], ["agenscan-1.0.0rc1-py3-none-any.whl"])
        self.assertEqual((out / "VERSION").read_text(), "1.0.0rc1\n")
        code, _ = self.run_main(fx, [fx.core_wheel(), fx.model_wheel()], "image", ["--index", "ghcr"])
        self.assertEqual(code, 0)

    def test_core_needs_its_model_on_the_index_also_with_both_wheels_in_the_draft(self):
        fx = Fixture(self.tmp / "both", model_version="1.0.0rc1", gate_set="synthetic", version="1.0.0rc1")

        def not_published(version, dest, index):
            raise RuntimeError("not on the index")
        self.mod.download_model_wheel = not_published
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code, _ = self.run_main(fx, [fx.core_wheel(), fx.model_wheel()], "core")
        self.assertNotEqual(code, 0)
        self.assertIn("cannot fetch the published agenscan-model==1.0.0rc1", err.getvalue())

    def test_rc_version_with_final_pin_goes_to_pypi(self):
        fx = Fixture(self.tmp / "rcfin", version="1.0.0rc1")
        self.mod.download_model_wheel = lambda v, d, i: fx.model_wheel()
        code, out = self.run_main(fx, [fx.core_wheel()], "core")
        self.assertEqual(code, 0)
        self.assertEqual([p.name for p in (out / "dist").iterdir()], ["agenscan-1.0.0rc1-py3-none-any.whl"])

    def test_pypi_takes_only_final_and_rc_versions(self):
        cases = [("1.0.0.dev0", "1.0.0"), ("1.0.0a1", "1.0.0"), ("1.0.0b1", "1.0.0"), ("1.0.0.post1", "1.0.0"),
                 ("1.0.0rc1", "1.0.0b1"), ("1.0.0rc1", "1.0.0.dev0")]
        for version, pin in cases:
            fx = Fixture(self.tmp / f"pypi-{version}-{pin}", model_version=pin, gate_set="synthetic", version=version)
            self.mod.download_model_wheel = lambda v, d, i, fx=fx: fx.model_wheel()
            for stage, wheels in (("model", [fx.model_wheel()]), ("core", [fx.core_wheel()])):
                with self.subTest(version=version, pin=pin, stage=stage), \
                        contextlib.redirect_stderr(io.StringIO()):
                    self.assertNotEqual(self.run_main(fx, wheels, stage)[0], 0)
        core_only = Fixture(self.tmp / "pypi-dev-core", with_model=False, version="1.0.0.dev0")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertNotEqual(self.run_main(core_only, [core_only.core_wheel()], "core")[0], 0)
        self.assertIn("version 1.0.0.dev0 is not a release version", err.getvalue())

    def test_release_problem(self):
        ok = [("1.0.0", "1.0.0"), ("1.0.1", "1.0.0"), ("1.0.0rc1", "1.0.0rc1"), ("1.0.0rc1", "1.0.0"),
              ("1.0.0rc2", "1.0.0rc1")]
        bad = [("1.0.0", "1.0.0rc1"), ("1.0.0.dev0", "1.0.0"), ("1.0.0.dev0", "1.0.0rc1"), ("1.0.0a1", "1.0.0"),
               ("1.0.0b1", "1.0.0"), ("1.0.0.post1", "1.0.0"), ("1.0.0rc1", "1.0.0a1"), ("1.0.0rc1", "1.0.0.dev0"),
               ("1.0.0-rc1", "1.0.0"), ("1.0.0rc1.dev0", "1.0.0"), ("", "1.0.0")]
        for version, pin in ok:
            self.assertIsNone(self.mod.release_problem(version, pin), (version, pin))
        for version, pin in bad:
            self.assertIsNotNone(self.mod.release_problem(version, pin), (version, pin))

    def test_final_version_needs_a_final_pin(self):
        fx = Fixture(self.tmp / "rcfinal", model_version="1.0.0rc1")   # version 1.0.0, pin 1.0.0rc1
        rc = fx.model_wheel("agenscan_model-1.0.0rc1-py3-none-any.whl")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code, _ = self.run_main(fx, [fx.core_wheel(), rc], "image", ["--index", "ghcr"])
        self.assertNotEqual(code, 0)
        self.assertIn("is final, but the model pin 1.0.0rc1 is a pre-release", err.getvalue())

    def test_final_pin_still_needs_the_model_checks(self):
        fx = Fixture(self.tmp / "final")
        self.assertEqual(fx.consts["PINNED_MANIFEST"][0], "1.0.0")
        d = "agenscan-1.0.0.dist-info/METADATA"
        bare = b"Metadata-Version: 2.4\nName: agenscan\nVersion: 1.0.0\n\n" + fx.readme   # the README is valid
        got = self.mod.check_core_wheel(fx.core_wheel(**{d: bare}), fx.repo, fx.consts)
        self.assertTrue(any(p.startswith("model extra must be exactly") for p in got), got)
        code, _ = self.run_main(fx, [fx.core_wheel()], "model")
        self.assertNotEqual(code, 0)                               # stage model needs the model wheel

    def test_image_stage_writes_every_wheel_and_the_version(self):
        fx = Fixture(self.tmp / "img")
        self.mod.download_model_wheel = lambda *a: self.fail("the image stage never downloads")
        code, out = self.run_main(fx, [fx.core_wheel(), fx.model_wheel()], "image", ["--index", "ghcr"])
        self.assertEqual(code, 0)
        names = sorted(p.name for p in (out / "dist").iterdir())
        self.assertEqual(names, ["agenscan-1.0.0-py3-none-any.whl", "agenscan_model-1.0.0-py3-none-any.whl"])
        lines = (out / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(sorted(l.split("  ")[1] for l in lines), [f"dist/{n}" for n in names])
        for line in lines:
            digest, name = line.split("  ")
            self.assertEqual(digest, sha256((out / name).read_bytes()))
        self.assertEqual((out / "VERSION").read_text(), "1.0.0\n")
        # a model release needs the model wheel in the draft
        code, _ = self.run_main(fx, [fx.core_wheel()], "image", ["--index", "ghcr"])
        self.assertNotEqual(code, 0)

    def test_core_only_image_holds_the_core_wheel(self):
        fx = Fixture(self.tmp / "img-core", with_model=False)
        code, out = self.run_main(fx, [fx.core_wheel()], "image", ["--index", "ghcr"])
        self.assertEqual(code, 0)
        self.assertEqual([p.name for p in (out / "dist").iterdir()], ["agenscan-1.0.0-py3-none-any.whl"])

    def test_ghcr_and_image_go_together(self):
        fx = Fixture(self.tmp / "pair")
        both = [fx.core_wheel(), fx.model_wheel()]
        self.assertNotEqual(self.run_main(fx, both, "image", ["--index", "pypi"])[0], 0)
        self.assertNotEqual(self.run_main(fx, both, "core", ["--index", "ghcr"])[0], 0)
        self.assertNotEqual(self.run_main(fx, both, "model", ["--index", "ghcr"])[0], 0)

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
