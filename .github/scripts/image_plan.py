"""Print the image plan for image.yml as GITHUB_OUTPUT lines: version, model, release, tag.

version: agenscan.__version__. model: the pinned model version, also a pre-release pin (the build needs
that wheel from the GitHub release model-v<model>); no pin fails: the image always has the model. release:
"true" when version and pin may be released (verify_release.release_problem: a final version needs a final pin,
an rc version X.Y.ZrcN takes an rc or a final pin) and there is no tag v<version> yet, or that tag is on this
commit (its own claim, on a re-run): the push publishes the image tag once. tag: the image tag of a release
version (1.0.0, or 1.0.0-rc1 for 1.0.0rc1); empty when release is false.
Reads the code as text (verify_release.read_constants), never imports it.
"""
import argparse
import importlib.util
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _verify():
    spec = importlib.util.spec_from_file_location("verify_release", HERE / "verify_release.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=".", type=Path)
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
    print(f"version={version}")
    print(f"model={pinned[0]}")
    print(f"release={'true' if release else 'false'}")
    print(f"tag={verify.docker_tag(version) if release else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
