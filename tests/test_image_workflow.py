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


def run_script(step):
    """The `run: |` block of a step: its lines indented 10 spaces (a comment of the next step is not part of it)."""
    lines = []
    for line in step.split("run: |\n", 1)[1].splitlines():
        if line.strip() and not line.startswith(" " * 10):
            break
        lines.append(line[10:])
    return "\n".join(lines)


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
        # no queue: GitHub keeps one pending job per group and cancels the older one, so a sha image would be lost.
        # The git tag claim keeps two releases apart.
        self.assertNotIn("concurrency:", WORKFLOW.read_text())

    def test_plan_gets_the_commit_before_the_push(self):
        # Only the push that changed __version__ is a release: the plan compares with github.event.before.
        build = steps(jobs()["build"])
        plan = build[one(build, "name: Plan")]
        self.assertIn("BEFORE: ${{ github.event.before }}", plan)
        self.assertIn('image_plan.py --repo . --before "$BEFORE"', plan)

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
        self.assertNotIn("if:", st[dl])                                   # the model wheel always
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
        claim = one(st, "Claim the version")
        guard = one(st, "never overwrite")
        build = one(st, "docker/build-push-action@")
        self.assertIn("if: needs.build.outputs.release == 'true'", st[claim])
        self.assertIn("git/refs", st[claim])
        self.assertLess(claim, one(st, "id: tags"))                  # the claim decides the tags
        self.assertIn("RELEASE: ${{ steps.claim.outputs.release }}", st[one(st, "id: tags")])
        self.assertLess(max(logins), guard)
        self.assertLess(guard, build)
        self.assertLess(check, build)
        self.assertIn("if: steps.claim.outputs.release == 'true'", st[guard])
        self.assertIn("if: steps.published.outputs.done != 'true'", st[build])
        self.assertIn("push: true", st[build])
        self.assertIn("platforms: linux/amd64,linux/arm64", st[build])
        self.assertIn("annotations: index:org.opencontainers.image.revision=${{ github.sha }}", st[build])
        attests = [i for i, s in enumerate(st) if "actions/attest-build-provenance@" in s]
        self.assertEqual(len(attests), 2)
        self.assertGreater(min(attests), build)
        subjects = sorted(st[i].split("subject-name: ")[1].split("\n")[0] for i in attests)
        self.assertEqual(subjects, ["${{ steps.tags.outputs.ghcr }}", "index.${{ steps.tags.outputs.dockerhub }}"])
        for i in attests:  # a re-run that skipped the push attests the digest that is there
            self.assertIn("subject-digest: ${{ steps.build.outputs.digest || steps.published.outputs.digest }}", st[i])
        self.assertEqual(sum("git/refs" in x for x in st), 1)        # the claim is the only tag write
        alias = one(st, "Complete the tags")
        self.assertIn("if: steps.published.outputs.done == 'true'", st[alias])
        self.assertIn("imagetools create", st[alias])
        self.assertLess(guard, alias)
        self.assertLess(alias, build)

    def run_tags(self, release, version="1.0.0", latest="true", tag=None):
        st = steps(jobs()["publish"])
        step = st[one(st, "id: tags")]
        script = run_script(step)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            out.write_text("")
            env = {"PATH": "/usr/bin:/bin", "SHA": SHA, "VERSION": version, "RELEASE": release, "LATEST": latest,
                   "TAG": version if tag is None else tag,
                   "GITHUB_OUTPUT": str(out), "GITHUB_REPOSITORY": "Frontegg/agen-scan"}
            subprocess.run(["bash", "-e", "-c", script], env=env, check=True, capture_output=True)
            return dict(l.split("=", 1) for l in out.read_text().splitlines())

    def run_step(self, needle, fakes, env):
        st = steps(jobs()["publish"])
        step = st[one(st, needle)]
        script = run_script(step)
        with tempfile.TemporaryDirectory() as tmp:
            bin_ = Path(tmp)
            for name, body in fakes.items():
                (bin_ / name).write_text("#!/bin/sh\n" + body)
                (bin_ / name).chmod(0o755)
            out = bin_ / "out"
            out.write_text("")
            full = {"PATH": f"{bin_}:/usr/bin:/bin", "GITHUB_OUTPUT": str(out), **env}
            code = subprocess.run(["bash", "-e", "-c", script], env=full, capture_output=True).returncode
            return code, dict(l.split("=", 1) for l in out.read_text().splitlines())

    def run_guard(self, hub, ghcr, tag="1.0.0"):
        """hub/ghcr: None (not found), "error", or (revision, digest) of the <tag> image in that registry."""
        def branch(state):
            if state is None:
                return 'echo "ERROR: not found" >&2; exit 1'
            if state == "error":
                return 'echo "ERROR: toomanyrequests: rate limit" >&2; exit 1'
            if state == "digest-error":  # the revision read works, the digest read fails
                raw = '{"annotations":{"org.opencontainers.image.revision":"%s"}}' % SHA
                return (f"if [ \"$5\" = --raw ]; then echo '{raw}'; exit 0; fi; "
                        "echo 'ERROR: toomanyrequests' >&2; exit 1")  # real docker writes errors to stderr
            rev, digest = state
            raw = '{"annotations":{"org.opencontainers.image.revision":"%s"}}' % rev
            return f"if [ \"$5\" = --raw ]; then echo '{raw}'; else echo '\"{digest}\"'; fi; exit 0"
        # any other image reference than <image>:<tag> is an error that stops the run
        fake = (f'case "$4" in *:{tag}) ;; *) echo "ERROR: unexpected $4" >&2; exit 1;; esac\n'
                f'case "$4" in docker.io*) {branch(hub)};; *) {branch(ghcr)};; esac\n')
        return self.run_step("never overwrite", {"docker": fake},
                             {"TAG": tag, "SHA": SHA, "DOCKERHUB": "docker.io/frontegg/agen-scan",
                              "GHCR": "ghcr.io/frontegg/agen-scan"})

    def test_publish_once_guard(self):
        hub = "docker.io/frontegg/agen-scan"
        mine, other = (SHA, "sha256:aa"), ("d" * 40, "sha256:aa")
        self.assertEqual(self.run_guard(None, None), (0, {"done": "false"}))                    # new: push
        done = (0, {"done": "true", "digest": "sha256:aa", "source": hub})
        self.assertEqual(self.run_guard(mine, mine), done)                                      # re-run: attest again
        self.assertEqual(self.run_guard(mine, None), done)                                      # stopped after Docker Hub
        self.assertEqual(self.run_guard(None, mine)[1]["source"], "ghcr.io/frontegg/agen-scan")
        self.assertNotEqual(self.run_guard(mine, (SHA, "sha256:bb"))[0], 0)                     # two digests
        self.assertNotEqual(self.run_guard("error", None)[0], 0)                                # unknown error
        self.assertNotEqual(self.run_guard("digest-error", (SHA, "sha256:aa"))[0], 0)           # failed digest read
        self.assertNotEqual(self.run_guard((SHA, "sha256:aa"), "digest-error")[0], 0)
        # another commit's image (its tag was deleted): rejected, also on every retry, since the image says so
        for _ in range(2):
            self.assertNotEqual(self.run_guard(other, None)[0], 0)
            self.assertNotEqual(self.run_guard(None, other)[0], 0)
        self.assertNotEqual(self.run_guard(("", "sha256:aa"), None)[0], 0)                      # no revision

    def test_publish_once_guard_reads_the_rc_image_tag(self):
        # an rc version is checked under its image tag 1.0.0-rc1, never 1.0.0rc1 (always "not found")
        self.assertEqual(self.run_guard(None, None, tag="1.0.0-rc1"), (0, {"done": "false"}))
        mine = (SHA, "sha256:aa")
        self.assertEqual(self.run_guard(mine, mine, tag="1.0.0-rc1")[1]["done"], "true")
        self.assertNotEqual(self.run_guard(("d" * 40, "sha256:aa"), None, tag="1.0.0-rc1")[0], 0)
        for bad in ("1.0.0rc1", "", "1.0.0-rc1;x", "latest"):
            with self.subTest(bad):
                self.assertNotEqual(self.run_guard(None, None, tag=bad)[0], 0)

    def test_complete_the_tags(self):
        with tempfile.TemporaryDirectory() as log_dir:
            log = Path(log_dir) / "calls"
            tags = ("docker.io/frontegg/agen-scan:sha-c,docker.io/frontegg/agen-scan:1.0.0,"
                    "ghcr.io/frontegg/agen-scan:sha-c,ghcr.io/frontegg/agen-scan:latest")
            code, _ = self.run_step("Complete the tags", {"docker": f'echo "$@" >> {log}\n'},
                                    {"TAGS": tags, "DIGEST": "sha256:aa", "SOURCE": "docker.io/frontegg/agen-scan"})
            self.assertEqual(code, 0)
            self.assertEqual(log.read_text().splitlines(), [
                f"buildx imagetools create -t {tag} docker.io/frontegg/agen-scan@sha256:aa" for tag in tags.split(",")])

    def test_claim_stops_when_the_tag_list_fails(self):
        gh = ('if [ "$2" = "repos/Frontegg/agen-scan/git/refs" ]; then exit 0; fi\n'
              'case "$2" in *matching-refs*) exit 1;; esac\n')
        code, out = self.run_step("Claim the version", {"gh": gh},
                                  {"VERSION": "1.0.0", "GITHUB_SHA": SHA, "GITHUB_REPOSITORY": "Frontegg/agen-scan"})
        self.assertNotEqual(code, 0)
        self.assertNotIn("latest", out)

    def run_claim(self, create_exit, owner, tags=("v0.9.0", "v1.0.0"), version="1.0.0"):
        refs = "\\n".join(f"refs/tags/{t}" for t in tags)
        gh = (f'if [ "$2" = "repos/Frontegg/agen-scan/git/refs" ]; then exit {create_exit}; fi\n'
              f'case "$2" in *matching-refs*) printf "{refs}\\n"; exit 0;; esac\n'
              f'echo {owner}\n')
        return self.run_step("Claim the version", {"gh": gh},
                             {"VERSION": version, "GITHUB_SHA": SHA, "GITHUB_REPOSITORY": "Frontegg/agen-scan"})

    def test_claim(self):
        yes = {"release": "true", "latest": "true"}
        self.assertEqual(self.run_claim(0, "x"), (0, yes))                        # this run made the tag
        self.assertEqual(self.run_claim(1, SHA), (0, yes))                        # re-run of the claimant
        self.assertEqual(self.run_claim(1, "d" * 40), (0, {"release": "false"}))  # another commit has it
        newer = ("v1.0.0", "v1.0.10", "v1.0.9")
        self.assertEqual(self.run_claim(1, SHA, newer), (0, {"release": "true", "latest": "false"}))
        # rc tags are not versions for latest: a final version above an rc of a higher version is still latest
        self.assertEqual(self.run_claim(0, "x", ("v1.0.0", "v1.0.1rc1", "v1.1.0rc2")), (0, yes))

    def test_claim_rc(self):
        no_latest = (0, {"release": "true", "latest": "false"})
        rc = {"version": "1.0.0rc1"}
        self.assertEqual(self.run_claim(0, "x", ("v1.0.0rc1",), **rc), no_latest)          # no final tag yet
        self.assertEqual(self.run_claim(0, "x", ("v0.9.0", "v1.0.0rc1"), **rc), no_latest)  # above every final
        self.assertEqual(self.run_claim(1, SHA, ("v1.0.0rc1",), **rc), no_latest)          # re-run of the claimant
        self.assertEqual(self.run_claim(1, "d" * 40, ("v1.0.0rc1",), **rc), (0, {"release": "false"}))
        # an rc never reads the tag list: a failed read cannot stop it, and it never gets latest
        gh = ('if [ "$2" = "repos/Frontegg/agen-scan/git/refs" ]; then exit 0; fi\n'
              'case "$2" in *matching-refs*) exit 1;; esac\n')
        self.assertEqual(self.run_step("Claim the version", {"gh": gh}, {"VERSION": "1.0.0rc1", "GITHUB_SHA": SHA,
                                       "GITHUB_REPOSITORY": "Frontegg/agen-scan"}), no_latest)
        for bad in ("1.0.0.dev0", "1.0.0a1", "1.0.0b1", "1.0.0.post1", "1.0.0-rc1", "1.0.0rc", "1.0.0rc1;x"):
            with self.subTest(bad):
                self.assertNotEqual(self.run_claim(0, "x", version=bad)[0], 0)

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
        self.assertNotIn(":latest", self.run_tags("true", latest="false")["tags"])  # an older version

    def test_image_tag_wiring(self):
        # the plan's image tag reaches the tags step and the publish-once guard (the shell tests inject TAG)
        self.assertRegex(jobs()["build"], r"(?m)^      tag: \$\{\{ steps\.plan\.outputs\.tag \}\}$")
        st = steps(jobs()["publish"])
        for needle in ("id: tags", "never overwrite"):
            self.assertIn("TAG: ${{ needs.build.outputs.tag }}", st[one(st, needle)])
        self.assertNotIn("$VERSION", run_script(st[one(st, "never overwrite")]))

    def test_rc_tags(self):
        sha = f"sha-{SHA[:12]}"
        got = self.run_tags("true", version="1.0.0rc1", latest="false", tag="1.0.0-rc1")
        self.assertEqual(got["tags"].split(","), [
            f"docker.io/frontegg/agen-scan:{sha}", "docker.io/frontegg/agen-scan:1.0.0-rc1",
            f"ghcr.io/frontegg/agen-scan:{sha}", "ghcr.io/frontegg/agen-scan:1.0.0-rc1"])
        for kw in ({"latest": "true", "tag": "1.0.0-rc1"},     # an rc never gets latest, whatever the claim says
                   {"latest": "false", "tag": "1.0.0rc1"},     # the image tag is 1.0.0-rc1
                   {"latest": "false", "tag": "1.0.0"},        # never the final tag for an rc
                   {"latest": "false", "tag": ""}):
            with self.subTest(kw), self.assertRaises(subprocess.CalledProcessError):
                self.run_tags("true", version="1.0.0rc1", **kw)
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_tags("true", version="1.0.0", tag="1.0.0-rc1")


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

    def plan(self, repo, *extra):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(load_plan().main(["--repo", str(repo), *extra]), 0)
        return dict(l.split("=", 1) for l in buf.getvalue().splitlines())

    def commit(self, repo, version=None, name="later.txt"):
        if version:
            (repo / "agenscan" / "__init__.py").write_text(f'__version__ = "{version}"\n')
        else:
            (repo / name).write_text(name)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", name)
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                              text=True).stdout.strip()

    def history(self):
        """main on 1.0.0.dev0 (base), the release merge sets 1.0.0rc1 (bump), then another push (later)."""
        repo = self.make("1.0.0.dev0", ("1.0.0rc1", "a" * 64))
        base = self.commit(repo, name="base.txt")
        bump = self.commit(repo, "1.0.0rc1")
        later = self.commit(repo, name="later.txt")
        return repo, base, bump, later

    def test_only_the_push_that_sets_the_version_releases(self):
        # The finding: a later push that still reports 1.0.0rc1 must not take v1.0.0rc1, also before any tag.
        repo, base, bump, later = self.history()
        self.assertEqual(self.plan(repo, "--before", bump),
                         {"version": "1.0.0rc1", "model": "1.0.0rc1", "release": "false", "tag": ""})
        self.assertEqual(self.plan(repo)["release"], "false")                 # no --before: HEAD^ has 1.0.0rc1
        git(repo, "checkout", "-q", bump)
        self.assertEqual(self.plan(repo, "--before", base),
                         {"version": "1.0.0rc1", "model": "1.0.0rc1", "release": "true", "tag": "1.0.0-rc1"})
        self.assertEqual(self.plan(repo)["release"], "true")                  # HEAD^ has 1.0.0.dev0

    def test_a_push_of_many_commits_with_the_bump_inside_releases(self):
        # A rebase merge: the bump is not the head commit; the version at before is what counts.
        repo, base, bump, later = self.history()
        self.assertEqual(self.plan(repo, "--before", base)["release"], "true")

    def test_a_rerun_of_the_release_push_is_planned_again(self):
        repo, base, bump, later = self.history()
        git(repo, "checkout", "-q", bump)
        git(repo, "tag", "v1.0.0rc1")
        self.assertEqual(self.plan(repo, "--before", base)["release"], "true")

    def test_unknown_before_is_no_release(self):
        repo, base, bump, later = self.history()
        git(repo, "checkout", "-q", bump)
        for before in ("0" * 40, "d" * 40, "nope"):
            with self.subTest(before):
                self.assertEqual(self.plan(repo, "--before", before)["release"], "false")

    def test_before_is_read_like_the_head_version(self):
        # One parser for both sides: the unusual form is at before (the commit version_at reads), HEAD is a
        # plain later commit. A parser of plain `name = value` only misreads or cannot read these forms.
        plan = load_plan()
        cases = [('__version__: str = "1.0.0rc1"\n', "1.0.0rc1", "false"),
                 ('__version__ = "0.1"\n__version__ = "1.0.0rc1"\n', "1.0.0rc1", "false"),
                 ('__version__: str = "0.9.0rc1"\n', "0.9.0rc1", "true"),
                 ('__version__ = "1.0.0rc1"\n__version__ = "0.9.0rc1"\n', "0.9.0rc1", "true")]
        for text, at_before, release in cases:
            with self.subTest(text):
                repo, base, bump, later = self.history()
                (repo / "agenscan" / "__init__.py").write_text(text)
                git(repo, "commit", "-q", "-am", "other form")
                odd = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                                     text=True).stdout.strip()
                self.commit(repo, "1.0.0rc1")                         # HEAD: plain 1.0.0rc1
                self.assertEqual(plan.version_at(repo, odd, plan._verify()), (True, at_before))
                self.assertEqual(self.plan(repo, "--before", odd)["release"], release)

    def test_read_error_at_before_is_no_release(self):
        # The commit is there but its version file cannot be read (a missing object): fail closed, never
        # "no file at before", which would count as a change and let a later push take the tags.
        repo, base, bump, later = self.history()
        (repo / "agenscan" / "__init__.py").write_text('__version__ = "0.9.0rc1"\n')
        git(repo, "commit", "-q", "-am", "before")
        before = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                                text=True).stdout.strip()
        self.commit(repo, "1.0.0rc1")
        blob = subprocess.run(["git", "rev-parse", f"{before}:agenscan/__init__.py"], cwd=repo, check=True,
                              capture_output=True, text=True).stdout.strip()
        (repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        plan = load_plan()
        self.assertEqual(plan.version_at(repo, before, plan._verify()), (False, None))
        self.assertEqual(self.plan(repo, "--before", before)["release"], "false")

    def test_unreadable_version_at_before_is_no_release(self):
        repo, base, bump, later = self.history()
        (repo / "agenscan" / "__init__.py").write_text('__version__ = make()\n')
        git(repo, "commit", "-q", "-am", "not a literal")
        odd = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                             text=True).stdout.strip()
        git(repo, "checkout", "-q", bump)
        self.assertEqual(self.plan(repo, "--before", odd)["release"], "false")

    def test_no_version_file_at_before_counts_as_a_change(self):
        repo = self.make("1.0.0rc1", ("1.0.0rc1", "a" * 64))
        first = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                               text=True).stdout.strip()
        git(repo, "rm", "-q", "agenscan/__init__.py")
        git(repo, "commit", "-q", "-m", "rm")
        gone = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True,
                              text=True).stdout.strip()
        git(repo, "checkout", "-q", first)
        plan = load_plan()
        self.assertEqual(plan.version_at(repo, gone, plan._verify()), (True, None))
        self.assertEqual(self.plan(repo, "--before", gone)["release"], "true")

    def test_dev_version_with_rc_pin(self):
        got = self.plan(self.make("1.0.0.dev0", ("1.0.0rc1", "a" * 64)))
        self.assertEqual(got, {"version": "1.0.0.dev0", "model": "1.0.0rc1", "release": "false", "tag": ""})

    def test_final_version_with_rc_pin_is_not_released(self):
        got = self.plan(self.make("1.0.0", ("1.0.0rc1", "a" * 64)))
        self.assertEqual(got, {"version": "1.0.0", "model": "1.0.0rc1", "release": "false", "tag": ""})

    def test_new_final_version_with_final_pin(self):
        got = self.plan(self.make("1.0.0", ("1.0.0", "a" * 64)))
        self.assertEqual(got, {"version": "1.0.0", "model": "1.0.0", "release": "true", "tag": "1.0.0"})

    def test_rc_version_with_rc_or_final_pin(self):
        for pin in ("1.0.0rc1", "1.0.0"):
            with self.subTest(pin):
                got = self.plan(self.make("1.0.0rc1", (pin, "a" * 64)))
                self.assertEqual(got, {"version": "1.0.0rc1", "model": pin, "release": "true", "tag": "1.0.0-rc1"})

    def test_only_rc_and_final_are_released(self):
        cases = [("1.0.0rc1", "1.0.0.dev0"), ("1.0.0rc1", "1.0.0b1"), ("1.0.0.dev0", "1.0.0"),
                 ("1.0.0a1", "1.0.0"), ("1.0.0b1", "1.0.0rc1"), ("1.0.0.post1", "1.0.0"), ("1.0.0rc1.dev0", "1.0.0")]
        for version, pin in cases:
            with self.subTest(version=version, pin=pin):
                self.assertEqual(self.plan(self.make(version, (pin, "a" * 64)))["release"], "false")

    def test_rc_claim(self):
        repo = self.make("1.0.0rc1", ("1.0.0rc1", "a" * 64), tag="v1.0.0rc1")
        self.assertEqual(self.plan(repo)["release"], "true")      # its own claim: a re-run
        (repo / "later.txt").write_text("x")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "later")
        self.assertEqual(self.plan(repo), {"version": "1.0.0rc1", "model": "1.0.0rc1", "release": "false", "tag": ""})

    def test_docker_tag(self):
        verify = load_plan()._verify()
        for version, tag in (("1.0.0", "1.0.0"), ("1.0.0rc1", "1.0.0-rc1"), ("2.10.3rc12", "2.10.3-rc12"),
                             ("1.0", "1.0")):
            self.assertEqual(verify.docker_tag(version), tag)
        for bad in ("1.0.0.dev0", "1.0.0a1", "1.0.0-rc1", "1.0.0rc", "", "latest"):
            with self.subTest(bad), self.assertRaises(ValueError):
                verify.docker_tag(bad)

    def test_released_version_is_not_released_again(self):
        repo = self.make("1.0.0", ("1.0.0", "a" * 64), tag="v1.0.0")
        (repo / "later.txt").write_text("x")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "later")
        self.assertEqual(self.plan(repo)["release"], "false")      # the tag is on an earlier commit

    def test_own_claim_is_planned_again(self):
        # "Re-run all jobs" after a failed push: the tag this commit made must not end the release
        got = self.plan(self.make("1.0.0", ("1.0.0", "a" * 64), tag="v1.0.0"))
        self.assertEqual(got["release"], "true")

    def test_no_pin_fails(self):
        # Every image has the local model: no rules-only image.
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(load_plan().main(["--repo", str(self.make("1.0.0", None))]), 1)
        self.assertIn("always has the local model", err.getvalue())


if __name__ == "__main__":
    unittest.main()
