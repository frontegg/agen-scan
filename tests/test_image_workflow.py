"""image.yml (container image on PR and push) and image_plan.py."""
import importlib.util
import io
import contextlib
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "image.yml"
PLAN = ROOT / ".github" / "scripts" / "image_plan.py"
SHA = "c" * 40


def load_plan():
    spec = importlib.util.spec_from_file_location("image_plan", PLAN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def jobs():
    text = WORKFLOW.read_text()
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z_-]+):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def steps(block):
    return re.split(r"^      - ", block.split("    steps:\n", 1)[1], flags=re.M)[1:]


def perms(block):
    m = re.search(r"(?m)^    permissions:(.*)\n((?:      .+\n)*)", block)
    return {m.group(1).strip()} if m.group(1).strip() else {l.strip() for l in m.group(2).splitlines()}


def one(stps, needle):
    found = [i for i, s in enumerate(stps) if needle in s]
    assert len(found) == 1, (needle, len(found))
    return found[0]


class WorkflowTests(unittest.TestCase):
    def test_triggers_and_jobs(self):
        text = WORKFLOW.read_text()
        head = text.split("\njobs:\n", 1)[0]
        self.assertRegex(head, r"(?m)^  pull_request:$")
        self.assertRegex(head, r"(?m)^  push:\n    branches: \[main\]$")
        self.assertNotIn("pull_request_target", text)
        self.assertNotIn("workflow_dispatch", head)
        self.assertRegex(head, r"(?m)^permissions: \{\}$")
        j = jobs()
        self.assertEqual(sorted(j), ["build", "publish"])
        self.assertEqual(perms(j["build"]), {"contents: read"})
        self.assertEqual(perms(j["publish"]),
                         {"contents: write", "packages: write", "id-token: write", "attestations: write"})
        self.assertRegex(j["publish"], r"(?m)^    needs: build$")
        self.assertRegex(j["publish"],
                         r"(?m)^    if: github\.event_name == 'push' && github\.ref == 'refs/heads/main'$")
        # a new version waits for approval in ghcr; a sha tag goes through ghcr-sha (main only, no reviewer)
        self.assertRegex(j["publish"], r"(?m)^    environment: \$\{\{ needs\.build\.outputs\.release == 'true' "
                                       r"&& 'ghcr' \|\| 'ghcr-sha' \}\}$")
        # one publish at a time, never cancelled half way
        self.assertRegex(j["publish"], r"(?m)^    concurrency:\n      group: image-publish\n"
                                       r"      cancel-in-progress: false$")

    def test_actions_pinned_by_sha(self):
        for name, block in jobs().items():
            for ref, comment in re.findall(r"(?m)^\s+(?:- )?uses: (\S+)(.*)$", block):
                self.assertRegex(ref, r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", name)
                self.assertRegex(comment, r"^ # v\d+\.\d+\.\d+$", name)

    def test_build_never_pushes_and_uses_no_secret(self):
        b = jobs()["build"]
        self.assertNotIn("secrets.", b)
        self.assertNotIn("login-action", b)
        self.assertNotIn("push: true", b)
        st = steps(b)
        self.assertIn("persist-credentials: false", st[one(st, "actions/checkout@")])
        dl = one(st, "gh release download")
        self.assertIn("if: steps.plan.outputs.model != ''", st[dl])
        self.assertIn('"model-v$MODEL"', st[dl])
        verify = one(st, "verify_release.py")
        self.assertIn("--stage image --index ghcr", st[verify])
        self.assertLess(dl, verify)
        self.assertLess(one(st, "python -m build --wheel"), verify)
        smoke = one(st, "--network none")
        self.assertIn("test -s", st[smoke])
        self.assertLess(verify, smoke)
        builds = [i for i, s in enumerate(st) if "docker/build-push-action@" in s]
        self.assertEqual(len(builds), 2)                          # amd64 loaded for the smoke test, both platforms
        self.assertTrue(any("platforms: linux/amd64,linux/arm64" in st[i] for i in builds))
        for i in builds:
            self.assertIn("PIP_NO_INDEX=1", st[i])

    def test_publish_steps(self):
        p = jobs()["publish"]
        st = steps(p)
        self.assertIn("persist-credentials: false", st[one(st, "actions/checkout@")])
        check = one(st, "sha256sum --check --strict SHA256SUMS")
        self.assertLess(one(st, "actions/download-artifact@"), check)
        logins = [i for i, s in enumerate(st) if "docker/login-action@" in s]
        self.assertEqual(len(logins), 2)
        hub = [st[i] for i in logins if "registry:" not in st[i]][0]
        self.assertIn("username: ${{ secrets.DOCKER_HUB_ACTION_USER }}", hub)
        self.assertIn("password: ${{ secrets.DOCKER_HUB_ACTION_PASSWORD }}", hub)
        self.assertEqual(WORKFLOW.read_text().count("secrets."), 2)
        guard = one(st, "never overwrite")
        build = one(st, "docker/build-push-action@")
        self.assertLess(max(logins), guard)
        self.assertLess(guard, build)
        self.assertLess(check, build)
        self.assertIn("push: true", st[build])
        self.assertIn("platforms: linux/amd64,linux/arm64", st[build])
        attests = [i for i, s in enumerate(st) if "actions/attest-build-provenance@" in s]
        self.assertEqual(len(attests), 2)
        self.assertGreater(min(attests), build)
        subjects = sorted(st[i].split("subject-name: ")[1].split("\n")[0] for i in attests)
        self.assertEqual(subjects, ["${{ steps.tags.outputs.ghcr }}", "index.${{ steps.tags.outputs.dockerhub }}"])
        # the git tag comes right after the push, before anything else can fail
        tag = one(st, "git/refs")
        self.assertIn("if: needs.build.outputs.release == 'true'", st[tag])
        self.assertEqual(tag, build + 1)
        g = st[guard]
        self.assertIn("not found|manifest unknown", g)                # only a clear miss counts as new
        self.assertIn("cannot check", g)

    def run_tags(self, release, version="1.0.0"):
        st = steps(jobs()["publish"])
        step = st[one(st, "id: tags")]
        script = "\n".join(l[10:] for l in step.split("run: |\n", 1)[1].splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            out.write_text("")
            env = {"PATH": "/usr/bin:/bin", "SHA": SHA, "VERSION": version, "RELEASE": release,
                   "GITHUB_OUTPUT": str(out), "GITHUB_REPOSITORY": "Frontegg/agen-scan"}
            subprocess.run(["bash", "-e", "-c", script], env=env, check=True, capture_output=True)
            return dict(l.split("=", 1) for l in out.read_text().splitlines())

    def run_guard(self, inspect_exit, inspect_out):
        st = steps(jobs()["publish"])
        step = st[one(st, "never overwrite")]
        script = "\n".join(l[10:] for l in step.split("run: |\n", 1)[1].splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            bin_ = Path(tmp)
            fake = bin_ / "docker"
            fake.write_text(f"#!/bin/sh\necho '{inspect_out}'\nexit {inspect_exit}\n")
            fake.chmod(0o755)
            env = {"PATH": f"{bin_}:/usr/bin:/bin", "VERSION": "1.0.0",
                   "DOCKERHUB": "docker.io/frontegg/agen-scan", "GHCR": "ghcr.io/frontegg/agen-scan"}
            return subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True).returncode

    def test_publish_once_guard(self):
        self.assertEqual(self.run_guard(1, "ERROR: docker.io/frontegg/agen-scan:1.0.0: not found"), 0)
        self.assertNotEqual(self.run_guard(0, "Name: docker.io/frontegg/agen-scan:1.0.0"), 0)   # exists
        self.assertNotEqual(self.run_guard(1, "ERROR: toomanyrequests: rate limit"), 0)         # unknown error

    def test_tags(self):
        sha = f"sha-{SHA[:12]}"
        self.assertEqual(self.run_tags("false")["tags"],
                         f"docker.io/frontegg/agen-scan:{sha},ghcr.io/frontegg/agen-scan:{sha}")
        got = self.run_tags("true")
        self.assertEqual(got["tags"].split(","), [
            f"docker.io/frontegg/agen-scan:{sha}", "docker.io/frontegg/agen-scan:1.0.0",
            "docker.io/frontegg/agen-scan:latest", f"ghcr.io/frontegg/agen-scan:{sha}",
            "ghcr.io/frontegg/agen-scan:1.0.0", "ghcr.io/frontegg/agen-scan:latest"])
        self.assertEqual(got["dockerhub"], "docker.io/frontegg/agen-scan")
        self.assertEqual(got["ghcr"], "ghcr.io/frontegg/agen-scan")
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_tags("true", version="1.0.0;x")


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo,
                   check=True, capture_output=True)


class PlanTests(unittest.TestCase):
    def make(self, version, pin, tag=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name)
        (repo / "agenscan").mkdir()
        (repo / "agenscan" / "__init__.py").write_text(f'__version__ = "{version}"\n')
        (repo / "agenscan" / "classifier.py").write_text(f"PINNED_MANIFEST = {pin!r}\n")
        model = repo / "packaging" / "agenscan-model" / "agenscan_model"
        model.mkdir(parents=True)
        (model / "__init__.py").write_text('__version__ = "1.0.0"\n')
        git(repo, "init", "-q")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "x")
        if tag:
            git(repo, "tag", tag)
        return repo

    def plan(self, repo):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(load_plan().main(["--repo", str(repo)]), 0)
        return dict(l.split("=", 1) for l in buf.getvalue().splitlines())

    def test_dev_version_with_rc_pin(self):
        got = self.plan(self.make("1.0.0.dev0", ("1.0.0rc1", "a" * 64)))
        self.assertEqual(got, {"version": "1.0.0.dev0", "model": "", "release": "false"})

    def test_new_final_version_with_final_pin(self):
        got = self.plan(self.make("1.0.0", ("1.0.0", "a" * 64)))
        self.assertEqual(got, {"version": "1.0.0", "model": "1.0.0", "release": "true"})

    def test_released_version_is_not_released_again(self):
        got = self.plan(self.make("1.0.0", ("1.0.0", "a" * 64), tag="v1.0.0"))
        self.assertEqual(got["release"], "false")

    def test_core_only_final_version(self):
        got = self.plan(self.make("1.0.0", None))
        self.assertEqual(got, {"version": "1.0.0", "model": "", "release": "true"})


if __name__ == "__main__":
    unittest.main()
