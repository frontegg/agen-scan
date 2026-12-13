"""Print the image plan for image.yml as GITHUB_OUTPUT lines: version, model, release, tag.

version: agenscan.__version__. model: the pinned model version, also a pre-release pin (the build needs
that wheel from the GitHub release model-v<model>); no pin fails: the image always has the model. release:
"true" when version and pin may be released (verify_release.release_problem: a final version needs a final pin,
an rc version X.Y.ZrcN takes an rc or a final pin) and there is no tag v<version> yet, or that tag is on this
commit (its own claim, on a re-run), and this push changed __version__: the version at --before (the commit
main was on before the push, github.event.before) is another one. A later push that still reports the version
is never a release, also when its publish job runs first: only the push that set the version can claim it. An
unknown --before (not in the clone, or all zeros) is no release. Without --before: compare with HEAD^ (a pull
request, which publishes nothing). The push publishes the image tag once. tag: the image tag of a release
version (1.0.0, or 1.0.0-rc1 for 1.0.0rc1); empty when release is false.
Reads the code as text (verify_release.read_constants), never imports it.
"""
import argparse
import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _verify():
    spec = importlib.util.spec_from_file_location("verify_release", HERE / "verify_release.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def version_at(repo: Path, ref: str, verify):
    """(True, __version__ of agenscan/__init__.py at ref, None when the commit has no such file), or
    (False, None) when ref is no commit of this clone or the file cannot be read (fail closed: a read error
    is never "no file", so it never looks like a version change). The same parser as the head version
    (verify_release._literal) reads the file from git as text, never runs it."""
    r = subprocess.run(["git", "rev-parse", "-q", "--verify", f"{ref}^{{commit}}"], cwd=repo,
                       capture_output=True, text=True)
    if r.returncode != 0:
        return False, None
    sha = r.stdout.strip()
    # The tree of the commit says if the file is there: an empty listing is "not in that commit".
    r = subprocess.run(["git", "ls-tree", sha, "--", "agenscan/__init__.py"], cwd=repo,
                       capture_output=True, text=True)
    if r.returncode != 0:
        return False, None
    if not r.stdout.strip():
        return True, None
    if r.stdout.split(None, 2)[1:2] != ["blob"]:
        return False, None
    r = subprocess.run(["git", "show", f"{sha}:agenscan/__init__.py"], cwd=repo, capture_output=True)
    if r.returncode != 0:
        return False, None
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "__init__.py"
        path.write_bytes(r.stdout)
        try:
            return True, verify._literal(path, "__version__")
        except (ValueError, SyntaxError):
            return False, None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=".", type=Path)
    ap.add_argument("--before", default="", help="the commit before the push (github.event.before)")
    args = ap.parse_args(argv)
    verify = _verify()
    consts = verify.read_constants(args.repo)
    version = consts["version"]
    pinned = consts["PINNED_MANIFEST"]
    def commit(ref):
        r = subprocess.run(["git", "rev-parse", "-q", "--verify", f"{ref}^{{commit}}"], cwd=args.repo,
                           capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None
    owner = commit(f"refs/tags/v{version}")
    # No tag: a new version. A tag on HEAD: this commit's own claim (a re-run, also "Re-run all jobs",
    # after a failed push): plan it as a release again; the publish job finds what is pushed already.
    if not pinned:
        print("no PINNED_MANIFEST: the image always has the local model", file=sys.stderr)
        return 1
    # A final version needs a final model: with an rc pin it goes into sha-<commit> images only. An rc version
    # takes an rc or a final pin. A dev version is never released.
    release = verify.release_problem(version, pinned[0]) is None and (owner is None or owner == commit("HEAD"))
    if release:
        # Only the push that changed __version__ claims it (a rebase merge: the bump may be any of its commits).
        if args.before:
            known, before = (False, None) if set(args.before) == {"0"} else version_at(args.repo, args.before, verify)
        else:
            known, before = (True, None) if commit("HEAD^") is None else version_at(args.repo, "HEAD^", verify)
        if not known:
            print(f"::notice::cannot read the version at {args.before}: this push publishes sha-<commit> only",
                  file=sys.stderr)
            release = False
        elif before == version:
            print(f"::notice::{version} was set before this push: it publishes sha-<commit> only. A release "
                  f"comes from the push that sets __version__ (re-run that run, or bump __version__).",
                  file=sys.stderr)
            release = False
    print(f"version={version}")
    print(f"model={pinned[0]}")
    print(f"release={'true' if release else 'false'}")
    print(f"tag={verify.docker_tag(version) if release else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
