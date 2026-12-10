"""Print the image plan for image.yml as GITHUB_OUTPUT lines: version, model, release.

version: agenscan.__version__. model: the pinned model version when the pin is final (the build needs
that wheel from the GitHub release model-v<model>), else empty (rules-only image). release: "true" when
version is final and the commit history has no tag v<version> yet: the push publishes <version> and
latest once. Reads the code as text (verify_release.read_constants), never imports it.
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
    tagged = subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/v{version}"],
                            cwd=args.repo, capture_output=True).returncode == 0
    print(f"version={version}")
    print(f"model={pinned[0] if pinned else ''}")
    print(f"release={'true' if final and not tagged else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
