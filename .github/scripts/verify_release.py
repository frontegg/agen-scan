#!/usr/bin/env python3
"""Check the release wheels before they are published (stdlib only).

Runs no code from a wheel or from PyPI: constants are read with ast.literal_eval on
the source text, wheels are opened with zipfile only, and `pip download` is always
`--no-deps --only-binary=:all:`. Nothing is installed or imported.
"""
import argparse
import ast
import base64
import csv
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from email.parser import Parser
from pathlib import Path, PurePosixPath

MAX_MODEL_WHEEL_BYTES = 100 * 1024 * 1024
MODEL_FILES = ("model.safetensors", "head.safetensors", "tokenizer.json",
               "config.json", "thresholds.json", "gate.json")
MODEL_PACKAGE_FILES = frozenset(MODEL_FILES) | {"MANIFEST.json", "MODEL_CARD.md", "__init__.py"}
DIST_INFO_FILES = frozenset({"METADATA", "WHEEL", "RECORD", "top_level.txt"})
ENTRY_POINTS = ["[console_scripts]", "agen-scan = agenscan.__main__:main"]
GATE_SET = "hand-labelled"
TESTPYPI_INDEX = "https://test.pypi.org/simple/"


# --- constants, read from source text -------------------------------------------------

def _literal(path: Path, name: str):
    """The literal value of top-level `name = ...` in `path`; the file is never run."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
        else:
            continue
        if any(isinstance(t, ast.Name) and t.id == name for t in targets):
            found = ast.literal_eval(node.value)
    if found is None and not _assigns(tree, name):
        raise ValueError(f"{path} has no top-level {name}")
    return found


def _assigns(tree, name):
    return any(isinstance(n, (ast.Assign, ast.AnnAssign)) and any(
        isinstance(t, ast.Name) and t.id == name
        for t in (n.targets if isinstance(n, ast.Assign) else [n.target])) for n in tree.body)


FINAL_VERSION = re.compile(r"\d+(\.\d+)*")  # a release segment only: no a/b/rc, .dev or .post part
RC_VERSION = re.compile(r"\d+(\.\d+)*rc\d+")  # a release candidate: the release segment and rcN only


def release_kind(version):
    """"final", "rc" or None (dev, a, b, post or any other form: never a version release)."""
    if FINAL_VERSION.fullmatch(version or ""):
        return "final"
    if RC_VERSION.fullmatch(version or ""):
        return "rc"
    return None


def release_problem(version, pin):
    """None when `version` may be released with the model pin `pin`, else why not.

    A final version needs a final pin (the hand-labelled gate). An rc version takes an rc or a final pin."""
    kind, pin_kind = release_kind(version), release_kind(pin)
    if kind is None:
        return f"version {version} is not a release version (X.Y.Z or X.Y.ZrcN)"
    if pin_kind is None:
        return f"the model pin {pin} is not a release version (X.Y.Z or X.Y.ZrcN)"
    if kind == "final" and pin_kind != "final":
        return f"version {version} is final, but the model pin {pin} is a pre-release"
    return None


def docker_tag(version):
    """The image tag of a release version: 1.0.0 stays 1.0.0, 1.0.0rc1 becomes 1.0.0-rc1."""
    if release_kind(version) is None:
        raise ValueError(f"version {version} is not a release version (X.Y.Z or X.Y.ZrcN)")
    return re.sub(r"rc(\d+)$", r"-rc\1", version)


def read_constants(repo: Path) -> dict:
    """{"version", "PINNED_MANIFEST" (None or (version, sha256)), "pin_in_code", "model_version" (or None)}.

    The pin is the model of every build, also a pre-release pin ("1.0.0rc1"): the model extra, the model wheel
    and the image follow it. A final __version__ needs a final pin; an rc __version__ takes an rc or a final pin
    (release_problem, checked by main()). "pin_in_code" is the same pin, kept for callers that read it."""
    repo = Path(repo)
    classifier = repo / "agenscan" / "classifier.py"
    model_init = repo / "packaging" / "agenscan-model" / "agenscan_model" / "__init__.py"
    pinned = None
    if classifier.is_file() and model_init.parent.is_dir():
        pinned = _literal(classifier, "PINNED_MANIFEST")
        if pinned is not None:
            if not (isinstance(pinned, (tuple, list)) and len(pinned) == 2
                    and all(isinstance(x, str) for x in pinned)):
                raise ValueError("PINNED_MANIFEST must be None or (version, sha256)")
            pinned = tuple(pinned)
    in_code = pinned
    return {
        "version": _literal(repo / "agenscan" / "__init__.py", "__version__"),
        "PINNED_MANIFEST": pinned,
        "pin_in_code": in_code,
        "model_version": _literal(model_init, "__version__") if model_init.is_file() else None,
    }


# --- wheel helpers --------------------------------------------------------------------

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def _read_wheel(whl: Path):
    """({name: bytes} of the files, [problems]). Reads bytes only; never extracts."""
    problems, files = [], {}
    with zipfile.ZipFile(whl) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            name = info.filename
            parts = PurePosixPath(name).parts
            if name.startswith("/") or ".." in parts:
                problems.append(f"unsafe path in the wheel: {name}")
                continue
            if name in files:
                problems.append(f"duplicate entry in the wheel: {name}")
            files[name] = z.read(info)
    return files, problems


def _dist_info(files):
    return sorted({n.split("/")[0] for n in files if n.split("/")[0].endswith(".dist-info")})


def _check_dist_info(files, core: bool):
    problems = []
    dirs = _dist_info(files)
    if len(dirs) != 1:
        return [f"expected one *.dist-info directory, found {dirs}"], None
    d = dirs[0]
    for name in files:
        parts = name.split("/")
        if parts[0] != d or len(parts) == 1:
            continue
        rel = "/".join(parts[1:])
        ok = (rel in DIST_INFO_FILES
              or (len(parts) == 2 and re.match(r"(LICENSE|NOTICE)", rel))
              or (parts[1] == "licenses" and len(parts) > 2)
              or (core and rel == "entry_points.txt"))
        if not ok:
            problems.append(f"not allowed in {d}: {rel}")
    if core and f"{d}/entry_points.txt" in files:
        lines = [x.strip() for x in files[f"{d}/entry_points.txt"].decode("utf-8", "replace").splitlines()
                 if x.strip()]
        if lines != ENTRY_POINTS:
            problems.append(f"entry_points.txt must be exactly the agen-scan console script, got {lines}")
    for required in DIST_INFO_FILES:
        if f"{d}/{required}" not in files:
            problems.append(f"{d}/{required} is missing")
    if core and f"{d}/entry_points.txt" not in files:
        problems.append(f"{d}/entry_points.txt is missing: the core wheel must install the agen-scan command")
    return problems, d


def _check_record(files, d):
    record = files.get(f"{d}/RECORD")
    if record is None:
        return []
    problems, listed = [], {}
    for row in csv.reader(io.StringIO(record.decode("utf-8", "replace"))):
        if len(row) >= 2 and row[0]:
            listed[row[0]] = row[1]
    for name, data in files.items():
        if name == f"{d}/RECORD":
            continue
        if name not in listed:
            problems.append(f"RECORD does not list {name}")
        elif listed[name] != _record_hash(data):
            problems.append(f"RECORD hash does not match the bytes of {name}")
    for name in listed:
        if name not in files:
            problems.append(f"RECORD lists {name}, which is not in the wheel")
    return problems


def _metadata(files, d):
    return Parser().parsestr(files.get(f"{d}/METADATA", b"").decode("utf-8", "replace"))


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name or "").lower()


_REQUIRES = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;]*?)\s*(?:;\s*(.*?))?\s*$")


def _requires(meta):
    """[(name, frozenset of specifiers, marker)] for each Requires-Dist line."""
    out = []
    for raw in meta.get_all("Requires-Dist") or []:
        m = _REQUIRES.match(raw)
        if not m:
            out.append((raw, frozenset(), None))
            continue
        specs = frozenset(x.strip(" ()") for x in m.group(2).split(",") if x.strip(" ()"))
        marker = re.sub(r"\s+", "", m.group(3) or "").replace("'", '"') or None
        out.append((_norm(m.group(1)), specs, marker))
    return out


def _check_metadata(whl, meta, expected_name):
    """Name and version in METADATA, and the same two in the wheel file name."""
    problems = []
    if _norm(meta.get("Name")) != expected_name:
        problems.append(f"METADATA Name must be {expected_name}, got {meta.get('Name')!r}")
    parts = Path(whl).name.split("-")
    if len(parts) < 5 or _norm(parts[0]) != _norm(meta.get("Name")) or parts[1] != meta.get("Version"):
        problems.append(f"wheel file name {Path(whl).name} does not match METADATA "
                        f"{meta.get('Name')} {meta.get('Version')}")
    return problems


def _long_description(meta):
    """The long description of METADATA: the body after the blank line that ends the headers (Metadata 2.1+),
    else the folded Description header (continuation lines start with 8 spaces or 7 spaces and "|")."""
    body = meta.get_payload()
    if isinstance(body, str) and body.strip():
        return body
    value = meta.get("Description")
    if value is None:
        return None
    lines = str(value).split("\n")
    out = [lines[0]]
    for line in lines[1:]:
        if line.startswith("       |"):
            line = line[8:]
        elif line.startswith(" " * 8):
            line = line[8:]
        out.append(line)
    return "\n".join(out)


def _check_readme(meta, repo: Path):
    """The PyPI page is the wheel's long description: it must be README.md at the release commit."""
    readme = repo / "README.md"
    if not readme.is_file():
        return ["README.md is missing at the release commit"]
    want = readme.read_bytes().decode("utf-8", "replace").replace("\r\n", "\n").rstrip("\n")
    got = _long_description(meta)
    if got is None or got.replace("\r\n", "\n").rstrip("\n") != want:
        return ["the wheel's README differs from README.md at the release commit"]
    return []


def _git_files(repo: Path, subdir: str):
    done = subprocess.run(["git", "ls-files", "-z", subdir], cwd=repo, capture_output=True, check=True)
    return {n for n in done.stdout.decode().split("\0") if n}


# --- the checks -----------------------------------------------------------------------

def check_core_wheel(whl, repo, consts) -> list:
    whl, repo = Path(whl), Path(repo)
    files, problems = _read_wheel(whl)
    more, d = _check_dist_info(files, core=True)
    problems += more
    if d is None:
        return problems
    problems += _check_record(files, d)
    meta = _metadata(files, d)
    if meta.get("Version") != consts["version"]:
        problems.append(f"core version {meta.get('Version')} != agenscan.__version__ {consts['version']}")
    problems += _check_metadata(whl, meta, "agenscan")
    problems += _check_readme(meta, repo)
    pinned = consts["PINNED_MANIFEST"]
    expected = set()
    if pinned is not None:
        expected = {("numpy", frozenset({">=1.26", "<3"}), 'extra=="model"'),
                    ("agenscan-model", frozenset({f"=={pinned[0]}"}), 'extra=="model"')}
    found = _requires(meta)
    for req in found:
        if req[2] != 'extra=="model"':
            problems.append(f"dependency outside the model extra: {req[0]} {sorted(req[1])} {req[2] or ''}".strip())
    if {r for r in found if r[2] == 'extra=="model"'} != expected or len(found) != len(set(found)):
        problems.append(f"model extra must be exactly numpy>=1.26,<3 and agenscan-model=="
                        f"{pinned[0] if pinned else '(none, core only)'}; got {meta.get_all('Requires-Dist')}")
    tracked = _git_files(repo, "agenscan")
    package = {n for n in files if not n.startswith(d + "/")}
    for name in sorted(package - tracked):
        problems.append(f"{name} is in the wheel but not tracked by git")
    for name in sorted(tracked - package):
        problems.append(f"{name} is tracked by git but missing from the wheel")
    for name in sorted(package & tracked):
        if files[name] != (repo / name).read_bytes():
            problems.append(f"{name} differs from the file at the release commit")
    return problems


def check_model_wheel(whl, repo, consts) -> list:
    whl, repo = Path(whl), Path(repo)
    pinned = consts["PINNED_MANIFEST"]
    if pinned is None:
        return ["PINNED_MANIFEST is None, so no model wheel is expected"]
    files, problems = _read_wheel(whl)
    more, d = _check_dist_info(files, core=False)
    problems += more
    if d is None:
        return problems
    problems += _check_record(files, d)
    if whl.stat().st_size >= MAX_MODEL_WHEEL_BYTES:
        problems.append(f"model wheel is {whl.stat().st_size} bytes, not under "
                        f"{MAX_MODEL_WHEEL_BYTES // (1024 * 1024)} MB")
    meta = _metadata(files, d)
    problems += _check_metadata(whl, meta, "agenscan-model")
    if meta.get_all("Requires-Dist"):
        problems.append(f"model wheel must have no dependencies, got {meta.get_all('Requires-Dist')}")
    version = meta.get("Version")
    if version != pinned[0]:
        problems.append(f"model version {version} != PINNED_MANIFEST version {pinned[0]}")
    if consts.get("model_version") not in (None, pinned[0]):
        problems.append(f"agenscan_model.__version__ {consts['model_version']} != "
                        f"PINNED_MANIFEST version {pinned[0]}")
    prefix = "agenscan_model/"
    package = {n for n in files if not n.startswith(d + "/")}
    outside = sorted(n for n in package if not n.startswith(prefix))
    for name in outside:
        problems.append(f"{name} is outside agenscan_model/")
    present = {n[len(prefix):] for n in package if n.startswith(prefix)}
    for name in sorted(present - MODEL_PACKAGE_FILES):
        problems.append(f"unexpected file in agenscan_model/: {name}")
    for name in sorted(MODEL_PACKAGE_FILES - present):
        problems.append(f"agenscan_model/{name} is missing")
    source = repo / "packaging" / "agenscan-model" / "agenscan_model" / "__init__.py"
    if prefix + "__init__.py" in files and files[prefix + "__init__.py"] != source.read_bytes():
        problems.append("agenscan_model/__init__.py differs from the file at the release commit")
    manifest_bytes = files.get(prefix + "MANIFEST.json")
    if manifest_bytes is None:
        return problems
    if _sha256(manifest_bytes) != pinned[1]:
        problems.append("MANIFEST.json SHA-256 != PINNED_MANIFEST")
    try:
        listed = json.loads(manifest_bytes)["files"]
    except (ValueError, KeyError, TypeError):
        return problems + ["MANIFEST.json has no readable files map"]
    if not isinstance(listed, dict) or set(listed) != set(MODEL_FILES):
        problems.append(f"MANIFEST.json files must be exactly {sorted(MODEL_FILES)}")
        listed = listed if isinstance(listed, dict) else {}
    for name in MODEL_FILES:
        data = files.get(prefix + name)
        if data is not None and listed.get(name) != _sha256(data):
            problems.append(f"{name} does not match its MANIFEST.json hash")
    gate = files.get(prefix + "gate.json")
    if gate is not None:
        try:
            gate_set = json.loads(gate).get("gate_set")
        except (ValueError, AttributeError):
            gate_set = None
        # A final model passed the hand-labelled gate; a pre-release pin (rc1, sha-<commit> images) may not have.
        if FINAL_VERSION.fullmatch(pinned[0]) and gate_set != GATE_SET:
            problems.append(f'gate.json gate_set must be "{GATE_SET}", got {gate_set!r}')
    return problems


# --- the job --------------------------------------------------------------------------

def download_model_wheel(version: str, dest: Path, index: str) -> Path:
    """Fetch the published model wheel for the core hotfix check. Never installs it."""
    cmd = [sys.executable, "-m", "pip", "download", "--no-deps", "--only-binary=:all:",
           "-d", str(dest), f"agenscan-model=={version}"]
    if index == "testpypi":
        cmd += ["--index-url", TESTPYPI_INDEX]
    subprocess.run(cmd, check=True)
    found = sorted(Path(dest).glob("agenscan_model-*.whl"))
    if len(found) != 1:
        raise RuntimeError(f"expected one agenscan_model wheel in {dest}, found {found}")
    return found[0]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default=".", type=Path, help="checkout of the release commit")
    ap.add_argument("--wheels", required=True, type=Path, help="directory with the draft release wheels")
    ap.add_argument("--stage", required=True, choices=("model", "core", "image"),
                    help="image: every wheel of the draft, for the container image")
    ap.add_argument("--index", default="pypi", choices=("pypi", "testpypi", "ghcr"))
    ap.add_argument("--out", required=True, type=Path,
                    help="gets dist/<wheel> (image: every wheel), SHA256SUMS and VERSION")
    args = ap.parse_args(argv)
    if (args.stage == "image") != (args.index == "ghcr"):
        print("verify failed:\n  - stage=image goes only with index=ghcr, and ghcr only with stage=image",
              file=sys.stderr)
        return 1

    consts = read_constants(args.repo)
    pinned = consts["PINNED_MANIFEST"]
    wheels = sorted(args.wheels.glob("*.whl"))
    core = [w for w in wheels if w.name.startswith("agenscan-")]
    model = [w for w in wheels if w.name.startswith("agenscan_model-")]
    problems = [f"unknown wheel in the draft: {w.name}" for w in wheels if w not in core + model]
    if len(core) > 1 or len(model) > 1:
        problems.append(f"more than one wheel of a kind in the draft: {[w.name for w in wheels]}")
    version = consts["version"] or ""
    if pinned is not None and not FINAL_VERSION.fullmatch(pinned[0]):
        # A pre-release pin (rc1, synthetic gate): sha-<commit> images, and an rc version release (its image and
        # PyPI). A final version never takes it.
        if FINAL_VERSION.fullmatch(version):
            problems.append(f"version {version} is final, but the model pin {pinned[0]} is a pre-release")
        # stop here for PyPI unless version and pin are both rc: nothing of the model is fetched or staged
        if args.stage != "image" and not (release_kind(version) == "rc" and release_kind(pinned[0]) == "rc"):
            print(f"verify failed:\n  - stage={args.stage}: the model pin {pinned[0]} is a pre-release; "
                  "only the image stage and an rc version (X.Y.ZrcN) take it", file=sys.stderr)
            return 1
    if args.stage != "image":  # PyPI takes a release version only, with the pin rule of release_problem
        if release_kind(version) is None:
            problems.append(f"version {version} is not a release version (X.Y.Z or X.Y.ZrcN)")
        elif pinned is not None and release_problem(version, pinned[0]):
            problems.append(release_problem(version, pinned[0]))
    if pinned is None:
        print("variant: core only")
        if args.stage == "model":
            problems.append("stage=model, but this release is core only")
        if model:
            problems.append("a model wheel is in the draft, but this release is core only")
    else:
        print(f"variant: model {pinned[0]}")
    for whl in core:
        problems += [f"{whl.name}: {p}" for p in check_core_wheel(whl, args.repo, consts)]
    checked_model = None
    if pinned is not None:
        # A core upload needs its model on that index first, also when the draft holds the model wheel: the
        # model stage publishes it, and the core stage never does.
        if model and args.stage != "core":
            checked_model = model[0]
        elif args.stage in ("model", "image"):
            problems.append(f"stage={args.stage}, but the draft has no model wheel")
        else:
            with tempfile.TemporaryDirectory() as tmp:
                try:
                    checked_model = download_model_wheel(pinned[0], Path(tmp), args.index)
                except (subprocess.CalledProcessError, RuntimeError) as exc:
                    problems.append(f"cannot fetch the published agenscan-model=={pinned[0]}: {exc}")
                if checked_model is not None:
                    problems += [f"published {checked_model.name}: {p}"
                                 for p in check_model_wheel(checked_model, args.repo, consts)]
                checked_model = None
    if checked_model is not None:
        problems += [f"{checked_model.name}: {p}" for p in check_model_wheel(checked_model, args.repo, consts)]
    if args.stage == "image":
        staged = core + model
        if len(core) != 1:
            problems.append(f"the draft must hold exactly one core wheel, found {[w.name for w in core]}")
    else:
        staged = model if args.stage == "model" else core
        if len(staged) != 1:
            problems.append(f"the draft must hold exactly one {args.stage} wheel, found {[w.name for w in staged]}")
    if problems:
        print("verify failed:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    dist = args.out / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    sums = []
    for whl in staged:
        shutil.copyfile(whl, dist / whl.name)
        sums.append(f"{_sha256((dist / whl.name).read_bytes())}  dist/{whl.name}\n")
    (args.out / "SHA256SUMS").write_text("".join(sums))
    (args.out / "VERSION").write_text(f"{consts['version']}\n")
    print(f"verify ok: {', '.join(w.name for w in staged)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
