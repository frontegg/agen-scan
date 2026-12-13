"""Print the image plan for image.yml as GITHUB_OUTPUT lines: version, model, release.

version: agenscan.__version__. model: the pinned model version, also a pre-release pin (the build needs
that wheel from the GitHub release model-v<model>); no pin fails: the image always has the model. release:
"true" when version and pin are final and there is no tag v<version> yet, or that tag is on this commit (its
own claim, on a re-run): the push publishes <version> once. Reads the code as text (verify_release.read_constants), never imports it.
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
    final = bool(verify.FINAL_VERSION.fullmatch(version or ""))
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
    # A version release needs a final model too: an rc pin goes into sha-<commit> images only.
    release = final and bool(verify.FINAL_VERSION.fullmatch(pinned[0])) and (owner is None or owner == commit("HEAD"))
    print(f"version={version}")
    print(f"model={pinned[0]}")
    print(f"release={'true' if release else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
