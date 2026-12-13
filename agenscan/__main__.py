"""Command line: `python -m agenscan scan ...`."""
from __future__ import annotations

import argparse
import datetime
import itertools
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import traceback

import agenscan
from . import classifier, egress, forensic, report, shape
from .analyze import RULE_CATEGORIES, analyze
from .records import InputError, ReadStats
from .readers import chatgpt_export, claude_api_dump, claude_export, device_bundle
from .rules import CATEGORIES, CREDENTIALS

REMOVED_OPTIONS = ("--llm", "--ollama-url", "--llm-max")  # options of 0.1
FETCH_OPTIONS = ("--since-days", "--max-chats", "--no-sessions")
OLD_ENV = ("AGEN_SCAN_MODEL", "OLLAMA_URL")
ISOLATED_ENV = "AGEN_SCAN_ISOLATED"  # the parent's pid; the re-run trusts it only when it equals its own parent pid
# With --isolate --fetch-claude: the parent's fetch (folder and filters, JSON) for the child's report command.
FETCHED_ENV = "AGEN_SCAN_FETCHED"
# Never given to the isolated child: a scan does not fetch. The first one is claude_api.KEY_ENV, written out
# here because claude_api loads only to fetch (a test checks they are the same).
FETCH_ENV = ("ANTHROPIC_COMPLIANCE_ACCESS_KEY", "AGEN_SCAN_API_BASE")
UNAVAILABLE = "error: --isolate is not available on this system. Use airplane mode."
MAC_PROFILE = "(version 1)(allow default)(deny network*)"
PROGRESS_EVERY = 2_000  # user messages between two progress lines of the local model
# The notice counts: categories that only the local model checks, and the rule categories that it also checks.
MODEL_ONLY = len([c for c in CATEGORIES if c not in RULE_CATEGORIES])
RULES_ONLY = len(RULE_CATEGORIES - {CREDENTIALS})


def _version_text() -> str:
    """The core version and, when the model is pinned and installed, its verified version and manifest hash."""
    lines = [f"agen-scan {agenscan.__version__}"]
    if classifier.PINNED_MANIFEST is not None and classifier.installed(None):
        try:
            manifest = classifier.verified_manifest(None)  # hashed against the pin; no numpy import
            lines.append(f"agenscan-model {manifest['version']} (manifest {classifier.PINNED_MANIFEST[1][:12]})")
        except classifier.ClassifierError as exc:
            lines.append(f"agenscan-model: {exc}")
    return "\n".join(lines)


class _Version(argparse.Action):
    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings, dest, nargs=0, default=default, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        print(_version_text())
        parser.exit()


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agen-scan", description="Local risk assessment of AI assistant usage.")
    p.add_argument("--version", action=_Version, help="show the version of agen-scan and of the local model")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan one or more inputs and write the report")
    s.add_argument("--claude-export", action="append", default=[], metavar="PATH",
                   help="Claude organization data export: ZIP file or folder")
    s.add_argument("--chatgpt-export", action="append", default=[], metavar="PATH",
                   help="ChatGPT data export (personal or Edu account): ZIP file or folder")
    s.add_argument("--claude-api-dump", action="append", default=[], metavar="DIR",
                   help="folder written by `agen-scan fetch-claude` (Claude Enterprise Compliance API)")
    fetch = s.add_argument_group("Claude Compliance API fetch", "Options that only --fetch-claude uses.")
    s.fetch_group = fetch  # tests compare it with FETCH_ONLY_OPTIONS
    fetch.add_argument("--fetch-claude", metavar="DIR", default=None,
                       help="Claude Enterprise in one command: read the Compliance API into DIR (key from "
                            "ANTHROPIC_COMPLIANCE_ACCESS_KEY), then scan DIR with no network. DIR holds prompt "
                            "text and stays.")
    fetch.add_argument("--since-days", type=int, default=None, metavar="N",
                       help="with --fetch-claude: only chats and sessions created in the last N days")
    fetch.add_argument("--max-chats", type=int, default=None, metavar="N",
                       help="with --fetch-claude: stop after N chats")
    # `--no` was the unique prefix of --no-sessions before --no-open: kept as an exact name, so old commands work.
    fetch.add_argument("--no", dest="no_sessions", action="store_true", help=argparse.SUPPRESS)
    fetch.add_argument("--no-sessions", action="store_true",
                       help="with --fetch-claude: skip Claude Code and Cowork session transcripts")
    s.add_argument("--device-bundles", action="append", default=[], metavar="DIR",
                   help="folder with bundles from the collector script")
    s.add_argument("--out", default="agen-scan-report", help="report folder (default: agen-scan-report)")
    s.add_argument("--model", choices=("on", "off"), default=None,
                   help="the local model (default: on; the scan stops when it is not installed). "
                        "off: the rules only, some categories are not scanned")
    s.add_argument("--model-dir", metavar="DIR", default=None,
                   help="load the local model from this folder (turns the model on)")
    s.add_argument("--pseudonymize-users", action="store_true", help="replace user names with stable pseudonyms")
    s.add_argument("--isolate", action="store_true",
                   help="run the scan with no network at the OS level (Linux: unshare -rn; macOS: sandbox-exec)")
    s.add_argument("--no-open", action="store_true",
                   help="do not open report.html when the scan ends (it opens only in an interactive terminal)")
    s.add_argument("--forensic", action="store_true",
                   help="also write forensic pages (REPORT/forensic) that show each finding in its conversation. "
                        "They hold prompt text and secrets.")
    i = sub.add_parser("inspect", help="print the shape of an export: key names, types, counts. No values.")
    i.add_argument("path", help="Claude data export: ZIP file or folder")
    e = sub.add_parser("fetch-export", help="download the parts of a Claude data export from its manifest file")
    e.add_argument("manifest", help="the manifest JSON file from the Claude export")
    e.add_argument("--out", required=True, help="folder for the ZIP parts. It will hold prompt text.")
    e.add_argument("--no-browser", action="store_true", help="do not open the browser; try a direct download only")
    e.add_argument("--downloads-dir", help="where the browser saves files (default: ~/Downloads)")
    e.add_argument("--wait", type=int, default=120,
                   help="stop when no new browser download arrives for this many seconds (default: 120)")
    f = sub.add_parser("fetch-claude", help="Claude Enterprise: read the Compliance API into a local dump")
    f.add_argument("--out", required=True, help="dump folder. It will hold prompt text.")
    f.add_argument("--since-days", type=int, help="only chats and sessions created in the last N days")
    f.add_argument("--max-chats", type=int, help="stop after N chats")
    f.add_argument("--no-sessions", action="store_true", help="skip Claude Code and Cowork session transcripts")
    f.add_argument("--base-url", default=None, help=argparse.SUPPRESS)
    p.scan_parser = s  # _child_argv() resolves scan options (also abbreviated ones) with it
    return p


FETCH_STAGE = "fetching from the Compliance API"


def _fetch_usage_error(out: str, since_days, max_chats) -> str | None:
    """The error line when the fetch options or the dump folder cannot be used, else None. No request is made.

    The dump folder must be new or empty (design §12): an old dump in it would mix old chats into the report."""
    for flag, value in (("--since-days", since_days), ("--max-chats", max_chats)):
        if value is not None and value < 1:
            return f"error: {flag} must be 1 or more."
    most = (datetime.datetime.now(datetime.timezone.utc).date() - datetime.date(1970, 1, 1)).days
    if since_days is not None and since_days > most:  # an older start date is not a date the API can take
        return f"error: --since-days must be at most the days since 1970-01-01 ({most})."
    if not os.path.lexists(out):
        return None
    if not os.path.isdir(out):
        return f"error: {out} is not a folder. Give a new folder."
    try:
        if os.listdir(out):
            if os.path.isfile(os.path.join(out, "manifest.json")):  # an earlier dump: it can be scanned as is
                return f"error: {out} is not empty. Give a new folder, or scan it with --claude-api-dump."
            return f"error: {out} is not empty. Give a new folder."
    except OSError as exc:
        return f"error: cannot read {out}: {exc.strerror or exc}"
    return None


def _fetch_claude(out: str, since_days, max_chats, sessions: bool, error_code: int, base_url=None) -> dict | int:
    """Read the Compliance API into `out`: the manifest, or an exit code after the error line.

    Usage errors (no key, a non-empty folder, a limit under 1): 2, before any request (design §4.7).
    A fetch error: `error_code` (3 for `fetch-claude`, 2 for `scan --fetch-claude`, design §12)."""
    problem = _fetch_usage_error(out, since_days, max_chats)
    if problem:
        _err(problem)
        return 2
    from . import claude_api  # loaded only to fetch: a scan without it imports no network module

    key = os.environ.get(claude_api.KEY_ENV, "").strip()
    if not key:
        _err(f"error: set {claude_api.KEY_ENV}. The key is read from the environment only.")
        return 2
    base_url = base_url or os.environ.get("AGEN_SCAN_API_BASE") or claude_api.DEFAULT_BASE
    try:
        client = claude_api.Client(key, base_url)
        manifest = claude_api.fetch(client, out, since_days, max_chats, sessions, log=_err)
    except (claude_api.ApiError, ValueError) as exc:
        _err(f"error: {exc}")
        return error_code
    except OSError as exc:  # the client turns network errors into ApiError: this is a local write
        _err(f"error: cannot write {exc.filename or out}: {exc.strerror or exc}")
        return 2
    for note in manifest["notes"]:
        _err(f"note: {note}")
    return manifest


def _fetch(args) -> int:
    try:
        manifest = _fetch_claude(args.out, args.since_days, args.max_chats, not args.no_sessions, 3, args.base_url)
    except KeyboardInterrupt:
        _err(f"interrupted: {args.out} holds a partial fetch. Fetch again into a new folder.")
        return 130
    if isinstance(manifest, int):
        return manifest
    print(f"fetched {manifest['chats']} chats and {manifest['sessions']} sessions into {args.out} "
          f"({manifest['requests']} requests)")
    return 0


def _fetch_stage(args, run) -> int | None:
    """Stage 1 of `scan --fetch-claude`: fetch into DIR, outside the egress guard. None: go on to the scan.

    The cheap checks of the scan run first, so that a long fetch does not end in a usage error.
    A fetch error stops before the scan (exit 2). DIR stays: it can be scanned again with --claude-api-dump."""
    problem = (_model_usage_error(args, precheck=True) or _input_path_error(args) or _report_folder_error(args.out)
               or _dump_in_report_error(args.fetch_claude, args.out))
    if problem:
        _err(problem)
        return 2
    run.step(FETCH_STAGE)
    try:
        manifest = _fetch_claude(args.fetch_claude, args.since_days, args.max_chats, not args.no_sessions, 2)
    except OSError as exc:
        _err(f"error: cannot write {exc.filename or args.fetch_claude}: {exc.strerror or exc}")
        return 2
    if isinstance(manifest, int):
        return manifest
    _err(f"fetched {manifest['chats']} chats into {args.fetch_claude}")
    run.fetched = args.fetch_claude
    run.step("reading the export")
    args.claude_api_dump.append(args.fetch_claude)
    return None


def _existing_part(path: str) -> tuple[str, list[str]]:
    """The nearest folder of `path` that exists, and the names below it that do not exist yet.

    `realpath` first: it resolves each link before the `..` after it, as the system does (`abspath` would
    drop `link/..` as text and so name another folder)."""
    path, tail = os.path.realpath(path), []
    while not os.path.exists(path):
        parent, name = os.path.split(path)
        if parent == path:
            break
        tail.insert(0, name)
        path = parent
    return path, tail


def _dump_in_report_error(dump: str, out: str) -> str | None:
    """The error line when the fetch folder is the report folder or inside it, else None. The dump holds the
    prompts and secrets in clear text, and the report folder is the one that people share.

    Folders that exist are compared by identity (`samefile`), so a link or another letter case on a
    case-insensitive disk (macOS, Windows) is the same folder. Names that do not exist yet are compared
    without case: on a case-sensitive disk this refuses a little more, never less."""
    out_base, out_tail = _existing_part(out)
    out_tail = [name.casefold() for name in out_tail]
    here, rest = _existing_part(dump)
    while True:
        try:
            same = os.path.samefile(here, out_base)
        except OSError:
            same = False
        if same and [name.casefold() for name in rest[:len(out_tail)]] == out_tail:
            return (f"error: --fetch-claude {dump} is in the report folder {out}. The fetched chats hold the "
                    "prompts and secrets in clear text: give a folder outside the report folder.")
        parent, name = os.path.split(here)
        if parent == here:
            return None
        rest.insert(0, name)
        here = parent


def _input_path_error(args) -> str | None:
    """The error line for an input path that does not exist, else None. Checked before a fetch: a typo in
    another input must not cost a long fetch."""
    for flag, paths in (("--claude-export", args.claude_export), ("--chatgpt-export", args.chatgpt_export),
                        ("--device-bundles", args.device_bundles), ("--claude-api-dump", args.claude_api_dump)):
        for path in paths:
            if not os.path.exists(path):
                return f"error: {flag} {path} does not exist."
    return None


def _report_folder_error(out: str) -> str | None:
    """Can the report folder be made or written? Checked without making it (no folder after a fetch error)."""
    path = os.path.abspath(out)
    target = path
    while not os.path.lexists(target) and os.path.dirname(target) != target:
        target = os.path.dirname(target)
    if not os.path.isdir(target):
        return f"error: cannot write to the report folder {out}: {target} is not a folder"
    if not os.access(target, os.W_OK | os.X_OK):
        return f"error: cannot write to the report folder {out}: {target} is not writable"
    return None


def _clone_package_dir() -> str | None:
    """The absolute path of packaging/agenscan-model next to the code (a clone has it, a PyPI install does not)."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(agenscan.__file__)))
    package = os.path.join(root, "packaging", "agenscan-model")
    return package if os.path.isdir(package) else None


def _clone_holds_pinned_model(package: str) -> bool:
    """True when the clone's model package holds the pinned model: MANIFEST.json with the pinned hash and
    version, and every model file. git tracks the package but not the model files, so the folder alone says
    nothing, and an old or partial copy would only fail again."""
    folder = os.path.join(package, "agenscan_model")
    try:
        classifier.verified_manifest(folder)
    except classifier.ClassifierError:
        return False
    return all(os.path.isfile(os.path.join(folder, name)) for name in classifier.MODEL_FILES)


def _install_hint() -> str | None:
    """How to install the local model (design §4.7). One rule, first match wins."""
    if classifier.PINNED_MANIFEST is None:
        return None
    version = agenscan.__version__
    if os.environ.get("AGEN_SCAN_WRAPPER") == "1":
        # The clone's own model package: before 1.0.0 (the README's developer install), or when it holds the
        # pinned model (also before release.yml publishes the pin). Its absolute path: the wrapper keeps the
        # caller's folder. Else the published model.
        package = _clone_package_dir()
        if package and (".dev" in version or _clone_holds_pinned_model(package)):
            package = f"-e {shlex.quote(package)}"
        else:
            package = f"'agenscan-model=={classifier.PINNED_MANIFEST[0]}'"
        return ("a venv outside the clone: python3 -m venv ~/.venvs/agenscan && "
                f"~/.venvs/agenscan/bin/pip install numpy {package}, then run "
                'AGEN_SCAN_PYTHON=~/.venvs/agenscan/bin/python ./agen-scan (see "Local model" in README.md)')
    if ".dev" in version:
        return 'see "Local model" in README.md'
    spec = f"'agenscan[model]=={version}'"
    # pip takes exact pre-release pins, also a transitive one (a release candidate pins an rc model). uv takes a
    # transitive pre-release only with --prerelease allow, which opens every dependency to pre-releases: with an
    # rc model pin, give the pipx command alone.
    if not re.fullmatch(r"\d+(\.\d+)*", classifier.PINNED_MANIFEST[0]):
        return f"pipx install --force {spec}"
    return f"pipx install --force {spec} (or uvx --from {spec} agen-scan)"


def _install_it(hint: str) -> str:
    """`Install it with: <command>`, or `Install it: see ...` when the hint points to the README."""
    return f"Install it: {hint}" if hint.startswith("see ") else f"Install it with: {hint}"


def _reinstall_it(hint: str) -> str:
    return f"Reinstall it: {hint}" if hint.startswith("see ") else f"Reinstall with {hint}"


class _Run:
    """What main() needs to know when the scan stops with an error."""

    def __init__(self, args):
        self.args = args
        self.loaded = False             # the local model loaded: an unexpected error names --model off
        self.stage = "reading the export"
        self.model_step = False         # the local model works in this step: out of memory names --model off
        self.guarded = False            # this run entered egress.guard(): a set egress.tripped is its own
        self.fetched = None             # --fetch-claude: the dump folder, once the fetch ended

    def step(self, stage: str, model_step: bool = False) -> None:
        self.stage, self.model_step = stage, model_step


def _err(message: str) -> None:
    print(message, file=sys.stderr)


def _model_usage_error(args, precheck: bool = False) -> str | None:
    """The error line for model options that cannot work, else None. No numpy import and no load.

    `precheck` (before a fetch) also finds a model that is not installed: `--model on` with no `agenscan_model`,
    or a `--model-dir` that is not a folder; numpy that cannot be found when the model will load; and a
    `--model-dir` whose MANIFEST.json does not match the pin (no weights are read). The lines are the ones of
    load() in `_choose_model`. Without it, load() finds them, with the same exit code."""
    if args.model == "off":
        return "error: --model-dir needs the local model. Remove --model off." if args.model_dir is not None else None
    if classifier.PINNED_MANIFEST is None:  # a release without the model never looks for one
        if args.model == "on" or args.model_dir is not None:
            return "error: this release has no local model. Use --model off."
        return None
    if precheck and args.model_dir is not None and not os.path.isdir(args.model_dir):
        return f"error: the local model folder {args.model_dir} is not a folder. Check --model-dir, or use --model off."
    if precheck and args.model != "off" and not classifier.installed(args.model_dir):  # default: on
        return (f"error: the local model is not installed. {_install_it(_install_hint())}. Or use --model off "
                f"(the rules only: {MODEL_ONLY} categories not scanned).")
    if precheck and classifier.installed(args.model_dir):  # load() runs: the same order of checks as load()
        try:
            problem = classifier.numpy_error()
            if problem:
                raise problem
            if args.model_dir is not None:
                classifier.verified_manifest(args.model_dir)
        except classifier.ClassifierError as exc:
            return _load_error(exc, _install_hint())
    return None


def _load_error(exc: Exception, hint: str | None) -> str:
    """The error line for a local model that cannot load."""
    if isinstance(exc, classifier.NumpyError):
        return f"error: the local model cannot start: {exc}. Install numpy ({hint}), or use --model off."
    return (f"error: {exc}. {_reinstall_it(hint)} (expected agenscan-model {classifier.PINNED_MANIFEST[0]}), "
            "check --model-dir, or use --model off.")


def _choose_model(args, run: _Run):
    """(classifier, model_reason) or an exit code (design §4.7). With --model off nothing of the model runs."""
    problem = _model_usage_error(args)
    if problem:
        _err(problem)
        return 2
    if args.model == "off":
        return None, "off"
    if classifier.PINNED_MANIFEST is None:  # a release without the model never looks for one
        _err(f"this release has no local model: {MODEL_ONLY} categories not scanned, {RULES_ONLY} rules only.")
        return None, "no_model_in_release"
    hint = _install_hint()
    run.step("loading the local model", model_step=True)
    egress.model_started = True  # a block in load() (numpy, agenscan_model) also names --model off
    try:
        clf = classifier.load(args.model_dir)
    except classifier.ModelNotInstalled:
        egress.model_started = False
        # The model is the default: a scan never falls back to the rules only unless --model off says so.
        _err(f"error: the local model is not installed. {_install_it(hint)}. Or use --model off "
             f"(the rules only: {MODEL_ONLY} categories not scanned).")
        return 2
    except classifier.ClassifierError as exc:
        _err(_load_error(exc, hint))
        return 2
    run.loaded = True
    threads = os.environ.get(classifier.THREAD_VARS[0], "unset")
    trusted = "trusted" if clf.threads_trusted else "not trusted"
    blas = classifier.platform_info()["blas"] or "unknown"
    _err(f"local model: agenscan-model {clf.version} (manifest {clf.manifest_sha256[:12]}) from {clf.folder}; "
         f"threads {threads} ({trusted}); blas {blas}")
    return clf, None


def _progress_printer():
    """`progress(done, total)` for analyze(): a line every PROGRESS_EVERY user messages, with the time left."""
    every, start = PROGRESS_EVERY, time.monotonic()

    def progress(done: int, total: int) -> None:
        if done % every or done >= total:
            return
        left = (time.monotonic() - start) / done * (total - done)
        _err(f"local model: {done:,} of {total:,} user messages, about {max(1, math.ceil(left / 60))} min left")
    return progress


def _scan(args, run: _Run, fetch_only: bool = False) -> int:
    """The scan. `fetch_only` (the parent of `--isolate --fetch-claude`): the checks and the fetch stage only."""
    given = [flag for flag, on in zip(FETCH_OPTIONS, (args.since_days is not None, args.max_chats is not None,
                                                      args.no_sessions)) if on]
    if given and not args.fetch_claude:
        _err(f"error: {given[0]} needs --fetch-claude.")
        return 2
    if not (args.claude_export or args.chatgpt_export or args.device_bundles or args.claude_api_dump
            or args.fetch_claude):
        print("error: give at least one input (--claude-export, --chatgpt-export, --claude-api-dump, "
              "--fetch-claude, --device-bundles)", file=sys.stderr)
        return 2
    if args.forensic and args.pseudonymize_users:
        print("error: --forensic shows the conversations, so it cannot hide the users. "
              "Use one of --forensic and --pseudonymize-users.", file=sys.stderr)
        return 2
    for name in OLD_ENV if not fetch_only else ():  # the isolated child warns
        if os.environ.get(name):
            _err(f"warning: {name} is no longer used (Ollama was removed in 1.0).")
    if args.fetch_claude:  # before the report folder: a fetch error leaves no report folder
        stop = _fetch_stage(args, run)
        if stop is not None:
            return stop
    if fetch_only:
        return 0
    try:
        os.makedirs(args.out, exist_ok=True)
        probe = os.path.join(args.out, ".agen-scan-write-test")
        with open(probe, "w"):
            pass
        os.remove(probe)
    except OSError as exc:
        print(f"error: cannot write to the report folder {args.out}: {exc}", file=sys.stderr)
        return 2
    run.guarded = True
    with egress.guard():  # before the model loads: numpy is imported inside the guard (design §4.6)
        return _guarded_scan(args, run)


def _input_name(label: str, path: str, taken, pseudonymize: bool = False) -> str:
    """`label: folder`, unique among `taken`: a repeated name gets its parent folder (`lee/export`), then
    " (2)", " (3)", … The read stats of each input stay in the report.

    With --pseudonymize-users no part of the path is used (a folder or file can be named after a person):
    `label: input N`, numbered per label in the order the inputs were given."""
    if pseudonymize:
        return f"{label}: input {sum(name.startswith(label + ': ') for name in taken) + 1}"
    clean = path.rstrip("/" + os.sep) or path
    name = f"{label}: {os.path.basename(clean) or path}"
    if name in taken:
        parent = os.path.basename(os.path.dirname(os.path.abspath(clean)))
        if parent:
            name = f"{label}: {parent}/{os.path.basename(clean) or path}"
    base, n = name, 2
    while name in taken:
        name, n = f"{base} ({n})", n + 1
    return name


def _guarded_scan(args, run: _Run) -> int:
    """Model decision, load, read, analyze and write. Runs inside egress.guard()."""
    chosen = _choose_model(args, run)
    if isinstance(chosen, int):
        return chosen
    clf, model_reason = chosen
    if clf is not None:
        classifier.lower_priority(on_error=lambda exc: _err(
            f"note: could not lower the process priority ({type(exc).__name__})."))
        from .analyze import can_fire
        if not can_fire(clf):
            _err("local model: no category passed the quality check in this version; scoring skipped.")

    run.step("reading the export")
    read_start = time.monotonic()
    readers = [(claude_export.read, p, "claude_export") for p in args.claude_export]
    readers += [(chatgpt_export.read, p, "chatgpt_export") for p in args.chatgpt_export]
    readers += [(device_bundle.read, p, "device_bundles") for p in args.device_bundles]
    if args.claude_api_dump:
        readers += [(claude_api_dump.read, p, "claude_api") for p in args.claude_api_dump]
    streams, read_stats, inputs, user_records = [], {}, [], 0
    fetched_input = None  # the report name of the folder this run fetched (--fetch-claude), if any
    fetch = _parent_fetch()  # --isolate --fetch-claude: the parent fetched, this child only scans
    fetched_path = run.fetched or fetch.get("dump")
    for fn, path, label in readers:
        try:
            records, stats = fn(path)
        except InputError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        name = _input_name(label, path, read_stats, args.pseudonymize_users)
        read_stats[name] = stats.to_dict()
        if args.pseudonymize_users:  # a warning starts with the device owner, `user@host: `
            read_stats[name]["warnings"] = [re.sub(r"^\S+@\S+: ", "one device: ", w)
                                            for w in read_stats[name]["warnings"]]
        inputs.append(name)
        if label == "claude_api" and fetched_path and path == fetched_path:
            fetched_input = name
        streams.append(records)
        user_records += stats.user_records
        print(f"read {name}: {stats.records} records, {stats.conversations} conversations, "
              f"{sum(stats.unrecognized.values())} unrecognized items", file=sys.stderr)

    records = itertools.chain(*streams)
    if args.forensic:
        records = list(records)          # the forensic pages read the records a second time
    read_seconds = time.monotonic() - read_start
    # analyze() runs the rules and, with the model, scores each user message in the same pass.
    run.step("scoring" if clf is not None else "scanning with the rules", model_step=clf is not None)
    result = analyze(iter(records), clf, args.pseudonymize_users, _progress_printer() if clf else None,
                     total=user_records, model_reason=model_reason)
    model = result.model
    model["seconds"]["read"] = round(read_seconds, 3)
    model["model_dir_used"] = args.model_dir is not None
    if model["errors"] and not model["scored"]:
        first = next(iter(model["error_types"]))
        _err(f"error: the local model could not score any message ({first}). Use --model off.")
        return 2
    if model["errors"] > model["user_records"] / 100:
        _err(f"warning: the local model could not score {model['errors']:,} of {model['user_records']:,} user "
             f"messages (first error: {next(iter(model['error_types']))}).")
    run.step("writing the report")
    if fetch:
        since_days, max_chats, no_sessions = fetch.get("since_days"), fetch.get("max_chats"), fetch.get("no_sessions")
    else:
        since_days, max_chats, no_sessions = args.since_days, args.max_chats, args.no_sessions
    options = {"model_off": args.model == "off", "model_on": args.model == "on", "isolate": bool(args.isolate),
               "model_dir": args.model_dir is not None,
               "pseudonymize_users": bool(args.pseudonymize_users),
               "fetch_claude": bool(args.fetch_claude or fetch), "fetched_input": fetched_input,
               "since_days": since_days, "max_chats": max_chats, "no_sessions": bool(no_sessions)}
    doc = report.build(result, read_stats, inputs, forensic=args.forensic, options=options)
    counts: dict = {}
    lab = os.path.join(args.out, "forensic")
    report_pairs = report.files(doc, args.out)
    pairs = report_pairs
    try:
        if args.forensic:
            pairs = itertools.chain(pairs, forensic.build(records, result.findings, lab, counts, clf))
        # One barrier for every file: no rename until all temp files exist, and none after a blocked call.
        report.write_all(pairs, before_rename=egress.check)
    except OSError as exc:
        print(f"error: cannot write {exc.filename or args.out}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    except ValueError as exc:  # two outputs with one destination: nothing was renamed
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for path, _ in report_pairs:
        print(f"wrote {path}", file=sys.stderr)
    if args.forensic:
        print(f"wrote {lab}/index.html: {counts['pages']} conversation pages, {counts['findings']} matches, "
              f"{counts['calls']} tool calls. These pages hold prompt text and secrets.", file=sys.stderr)
    elif os.path.lexists(lab):
        print(f"warning: {args.out}/forensic is from an earlier run and holds prompt text. "
              "Delete it before you share this folder.", file=sys.stderr)
    sev = doc["summary"]["by_severity"]
    print(f"{doc['totals']['findings']} findings: {sev['critical']} critical, {sev['high']} high, "
          f"{sev['medium']} medium, {sev['low']} low")
    return 0


def _removed_option(argv: list) -> str | None:
    """The first 0.1 option in a scan command line (checked before argparse, so it gets a migration message)."""
    if not argv or argv[0] != "scan":
        return None
    for i, arg in enumerate(argv[1:], 1):
        if arg == "--":
            return None
        name, eq, value = arg.partition("=")
        if name in REMOVED_OPTIONS:
            return name
        if name == "--model":
            if not eq:
                value = argv[i + 1] if i + 1 < len(argv) else ""
            if value and value not in ("on", "off"):
                return f"--model {value}"
    return None


def _input_mb(args) -> str:
    """The size of the inputs, for the out-of-memory message: "<N> MB", or "at least <N> MB (…)" when a file
    or folder could not be read."""
    total, partial = 0, False

    def unreadable(_exc):
        nonlocal partial
        partial = True
    for path in [*args.claude_export, *args.chatgpt_export, *args.device_bundles, *args.claude_api_dump]:
        try:
            if os.path.isfile(path):
                total += os.path.getsize(path)
                continue
        except OSError:
            partial = True
            continue
        if not os.path.isdir(path):
            partial = True
            continue
        for folder, _, names in os.walk(path, onerror=unreadable):
            for name in names:
                try:
                    total += os.path.getsize(os.path.join(folder, name))
                except OSError:
                    partial = True
    size = f"{total / (1024 * 1024):,.0f} MB"
    return f"at least {size} (some files could not be read)" if partial else size


def _bug(exc: Exception, run: _Run) -> None:
    """The exit-1 lines: class, module and frames; the message only with AGEN_SCAN_DEBUG=1 (it can hold prompt text)."""
    frames = []
    tb = exc.__traceback__
    module = "<unknown>"
    while tb is not None:
        frames.append(tb)
        spec = tb.tb_frame.f_globals.get("__spec__")  # `python -m agenscan` runs this file as __main__
        name = getattr(spec, "name", None) or tb.tb_frame.f_globals.get("__name__", "")
        if name == "agenscan" or name.startswith("agenscan."):
            module = name
        tb = tb.tb_next
    off = " Use --model off to scan with the rules only." if run.loaded else ""
    _err(f"error: {type(exc).__name__} in {module}. This is a bug: report it with the output of "
         f"agen-scan --version.{off}")
    if os.environ.get("AGEN_SCAN_DEBUG") == "1":
        traceback.print_exception(exc, file=sys.stderr)
        return
    for tb in frames:
        path = tb.tb_frame.f_code.co_filename
        short = "/".join(path.replace(os.sep, "/").split("/")[-2:])
        _err(f"  {short}:{tb.tb_lineno}")


def _blocked(event: str, module: str, model_started: bool) -> int:
    """The exit-4 line (design §4.6). Event and module only: the call's arguments can hold host names."""
    off = " Use --model off to scan with the rules only." if model_started else ""
    _err(f"error: {event} from {module} was blocked during the scan. This is a bug: report it with this line.{off}")
    return 4


def _isolation_prefix() -> list | None:
    """The command that starts a process with no network on this system, or None (design §4.6)."""
    if sys.platform.startswith("linux") and shutil.which("unshare"):
        return ["unshare", "-rn"]
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return ["sandbox-exec", "-p", MAC_PROFILE]
    return None


def _isolation_ready() -> list | int:
    """The isolation prefix after a probe run, or an exit code after the error line (2, or 130 on Ctrl-C)."""
    prefix = _isolation_prefix()
    unavailable = UNAVAILABLE
    if prefix is None:
        _err(unavailable)
        return 2
    try:  # the tool can exist but fail (for example, user namespaces are off): never scan without isolation
        probe = subprocess.run([*prefix, sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except KeyboardInterrupt:
        return _interrupted()
    except OSError:
        probe = None
    if probe is None or probe.returncode != 0:
        _err(unavailable)
        return 2
    return prefix


def _run_isolated(argv: list, prefix: list | None = None, fetched: dict | None = None) -> int:
    """Run this scan again with no network and return its exit code. Runs before egress.guard(): the guard
    blocks new processes. The child gets ISOLATED_ENV, so it does not start another one, and it installs
    its own guard. `prefix`: the isolation was already probed."""
    if prefix is None:
        prefix = _isolation_ready()
        if isinstance(prefix, int):
            return prefix
    unavailable = UNAVAILABLE
    env = _child_env()
    env.pop(FETCHED_ENV, None)  # only this run's fetch reaches the child, never a value from the shell
    if fetched:
        env[FETCHED_ENV] = json.dumps(fetched)
    try:  # -P: the cwd is not put on sys.path, so a folder named agenscan there is never imported
        child = subprocess.Popen([*prefix, sys.executable, "-P", "-m", "agenscan", *argv], env=env)
    except KeyboardInterrupt:
        return _interrupted()
    except OSError:
        _err(unavailable)
        return 2
    try:
        code = child.wait()
    except KeyboardInterrupt:
        # The terminal sent SIGINT to the child too: wait until it removes its temp files. A second Ctrl-C stops the wait.
        try:
            child.wait()
        except KeyboardInterrupt:
            pass
        return _interrupted()
    return 128 - code if code < 0 else code  # killed by signal N: the shell code 128 + N


def _site_dirs() -> set:
    """The real paths of the site directories of this Python (global and user)."""
    import site
    dirs = []
    try:
        dirs += site.getsitepackages()
    except AttributeError:  # an old virtualenv's site module
        pass
    try:
        dirs.append(site.getusersitepackages())
    except AttributeError:
        pass
    return {os.path.realpath(d) for d in dirs if d}


def _child_env() -> dict:
    """The child's environment: no fetch variable (the key never reaches the scan), the marker, and the folder
    of this agenscan first on PYTHONPATH.

    An installed agenscan lives in a site directory, which the child has on sys.path already: that folder is
    not added, because on PYTHONPATH it would come before the standard library."""
    env = {k: v for k, v in os.environ.items() if k not in FETCH_ENV}
    env[ISOLATED_ENV] = str(os.getpid())
    root = os.path.dirname(os.path.dirname(os.path.abspath(agenscan.__file__)))
    if os.path.realpath(root) in _site_dirs():
        return env
    old = env.get("PYTHONPATH")
    env["PYTHONPATH"] = root + os.pathsep + old if old else root
    return env


# The options of the "Claude Compliance API fetch" group, and whether each takes a value (a test checks it).
FETCH_ONLY_OPTIONS = {"--fetch-claude": True, "--since-days": True, "--max-chats": True, "--no-sessions": False,
                      "--no": False}


def _child_argv(argv: list, scan_parser: argparse.ArgumentParser, dump: str) -> list:
    """The argv of the isolated child after the parent fetched: no fetch option, `--claude-api-dump=DUMP` added.

    Options are resolved as argparse does (an exact name, else a unique prefix: `--fetch` is `--fetch-claude`),
    so an abbreviated fetch option is removed too. `FETCH_ONLY_OPTIONS` says whether an option takes a value."""
    names = list(scan_parser._option_string_actions)
    out, i = [argv[0]], 1
    while i < len(argv):
        token = argv[i]
        name, eq, _ = token.partition("=")
        matches = [name] if name in names else [n for n in names if n.startswith(name)]
        if token.startswith("--") and len(matches) == 1 and matches[0] in FETCH_ONLY_OPTIONS:
            i += 2 if FETCH_ONLY_OPTIONS[matches[0]] and not eq else 1
            continue
        out.append(token)
        i += 1
    return [*out, f"--claude-api-dump={dump}"]  # one argument: a folder that starts with "-" stays a value


def _fetch_then_isolate(args, argv: list, scan_parser: argparse.ArgumentParser) -> int:
    """`scan --isolate --fetch-claude DIR`: the fetch needs the network, so the parent fetches (outside isolation
    and outside the guard, after the same checks), then scans DIR in the isolated child.

    Isolation is checked first: when it is not available, nothing is downloaded. A fetch error: no child."""
    prefix = _isolation_ready()
    if isinstance(prefix, int):
        return prefix
    run = _Run(args)
    code = _scan_command(args, run, fetch_only=True)
    if code or not run.fetched:
        return code
    fetched = {"dump": run.fetched, "since_days": args.since_days, "max_chats": args.max_chats,
               "no_sessions": bool(args.no_sessions)}
    code = _run_isolated(_child_argv(argv, scan_parser, run.fetched), prefix, fetched)
    if code:
        _err(f"note: {run.fetched} stays and holds the fetched chats. Scan it again with "
             f"--claude-api-dump {run.fetched}.")
    return code


def _interrupted() -> int:
    print("interrupted: the report is not complete. Run the scan again.", file=sys.stderr)
    return 130


def _parent_fetch() -> dict:
    """In the isolated child: the fetch the parent made (FETCHED_ENV), else {}. Only for the report command."""
    if not _is_isolated_child():
        return {}
    try:
        fetch = json.loads(os.environ.get(FETCHED_ENV) or "{}")
    except ValueError:
        return {}
    return fetch if isinstance(fetch, dict) and isinstance(fetch.get("dump"), str) else {}


def _is_isolated_child() -> bool:
    """The marker is the pid of our parent. A stale or hand-set value does not match and is ignored.
    The marker only says "do not start the tool again". It is not proof: _isolated_ok() then checks.
    This works only because `unshare` without `--fork` and `sandbox-exec` run the command in place: the
    child's parent pid is then the pid of the process that started the tool."""
    return os.environ.get(ISOLATED_ENV) == str(os.getppid())


def _isolated_ok() -> bool:
    """Proof, on every platform, that this process has no network. The marker is never enough.

    Linux: /proc/self/net/dev lists only `lo`. It follows the network namespace of this process.
    /sys/class/net is wrong: it shows the namespace of whoever mounted sysfs, and a plain `unshare -rn` does
    not remount it, so an isolated child would still list the host interfaces.
    macOS: a loopback connection to a listener in this process must fail with PermissionError (EPERM), as
    `sandbox-exec (deny network*)` makes it. A connection that works, or any other error, is not proof.
    Other systems: no proof, so False. Runs before the egress guard (which blocks bind and connect).
    Any error fails closed."""
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/self/net/dev", encoding="ascii") as f:
                lines = f.read().splitlines()[2:]  # two header lines
            names = {line.partition(":")[0].strip() for line in lines if line.strip()}
        except (OSError, ValueError):
            return False
        return names == {"lo"}
    if sys.platform == "darwin":
        return _loopback_denied()
    return False


def _loopback_denied() -> bool:
    """True only when the sandbox refuses a loopback bind or connect with PermissionError."""
    import socket
    listener = client = None
    try:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(5)
        client.connect(("127.0.0.1", port))
    except PermissionError:
        return True
    except OSError:  # refused, timed out, or another error: not proof
        return False
    finally:
        for sock in (client, listener):
            if sock is not None:
                sock.close()
    return False  # the connection worked: there is a network


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    removed = _removed_option(argv)
    if removed:
        _err(f"error: {removed} was removed in 1.0. Use --model on or --model off.")
        return 2
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "scan" and args.isolate:
        if not _is_isolated_child():
            if args.fetch_claude:
                code = _fetch_then_isolate(args, argv, parser.scan_parser)
            else:
                code = _run_isolated(argv)
            _open_report(args, code)  # here, in the parent: the isolated child cannot start a browser
            return code
        if not _isolated_ok():
            _err(UNAVAILABLE)
            return 2
    if args.command == "scan":
        run = _Run(args)
        code = _scan_command(args, run)
        if code and run.fetched:  # the fetch ended; a later step failed
            _err(f"note: {run.fetched} stays and holds the fetched chats. Scan it again with "
                 f"--claude-api-dump {run.fetched}.")
        if not args.isolate:  # with --isolate the parent opens it
            _open_report(args, code)
        return code
    return _other_command(args)


OPEN_WAIT = 5  # seconds to wait for the opener's exit status


def _opener(path: str):
    """The command that opens `path` in the default browser, or None when there is no desktop to open it on.
    Not the webbrowser module: on a Linux server it can start a text browser inside this terminal."""
    if sys.platform == "darwin":
        return ["open", path]
    if sys.platform.startswith("linux") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        tool = shutil.which("xdg-open")
        return [tool, path] if tool else None
    return None


def _open_report(args, code: int) -> None:
    """See _launch_report. A Ctrl-C at any point while the report opens never fails the finished scan."""
    try:
        _launch_report(args, code)
    except KeyboardInterrupt:
        path = os.path.abspath(os.path.join(getattr(args, "out", "."), "report.html"))
        _err(f"note: the report may still be opening. If not, open {path} in a browser.")


def _launch_report(args, code: int) -> None:
    """After a scan that ended with exit 0, open report.html. Only in an interactive terminal (not in CI, a
    pipe or `docker run` without -t), never with --no-open. Runs after the egress guard has ended: the guard
    blocks new processes. A failure to open is a note, never an error: the report is written."""
    if code != 0 or getattr(args, "no_open", False) or os.environ.get("CI"):
        return
    if not (sys.stdout.isatty() and sys.stderr.isatty()):
        return
    path = os.path.abspath(os.path.join(args.out, "report.html"))
    if not os.path.isfile(path):
        return
    note = f"note: cannot open the report. Open {path} in a browser."
    if sys.platform == "win32":
        try:
            getattr(os, "startfile")(path)  # Windows only: the default browser
        except OSError:
            _err(note)
            return
    else:
        cmd = _opener(path)
        if cmd is None:
            return
        try:
            # Its own session: a Ctrl-C here, or closing the terminal later, does not stop the browser.
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, start_new_session=True)
        except OSError:
            _err(note)
            return
        try:
            # open and xdg-open hand the file to the browser and exit; a non-zero exit is a failed open.
            if proc.wait(timeout=OPEN_WAIT) != 0:
                _err(note)
                return
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            # Still running (the browser in the foreground), or Ctrl-C: not checked. The scan stays exit 0.
            _err(f"note: the report may still be opening. If not, open {path} in a browser.")
            return
    print(f"opened {path}", file=sys.stderr)


def _scan_command(args, run: _Run, fetch_only: bool = False) -> int:
    """`scan` with its exit map (design §4.7)."""
    try:
        code = _scan(args, run, fetch_only)
    except egress.Blocked as exc:
        return _blocked(*(egress.tripped or (exc.event, exc.module, egress.model_started)))
    except egress.GuardError as exc:
        _err(f"error: the egress guard cannot start: {exc}. The scan did not read the input. Remove that "
             "audit hook (sitecustomize or a .pth file), or use another Python.")
        return 2
    except KeyboardInterrupt:
        if run.stage == FETCH_STAGE:
            _err(f"interrupted: no report was written. {args.fetch_claude} holds a partial fetch. "
                 "Fetch again into a new folder.")
        else:
            print("interrupted: the report is not complete. Run the scan again.", file=sys.stderr)
        code = 130
    except MemoryError:
        off = " Or use --model off." if run.model_step else ""
        _err(f"error: out of memory while {run.stage} ({_input_mb(args)}). Use a machine with more RAM.{off}")
        code = 2
    except Exception as exc:
        _bug(exc, run)
        code = 1
    except BaseException:  # SystemExit and the like: a trip that code swallowed before it still wins
        if run.guarded and egress.tripped is not None:
            return _blocked(*egress.tripped)
        raise
    if run.guarded and egress.tripped is not None:  # code caught the Blocked: the trip still wins
        return _blocked(*egress.tripped)
    return code


def _other_command(args) -> int:
    if args.command == "inspect":
        try:
            print(shape.describe(args.path))
        except InputError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0
    if args.command == "fetch-export":
        from . import export_fetch  # loaded only for this command
        try:
            result = export_fetch.fetch(args.manifest, args.out, log=lambda m: print(m, file=sys.stderr),
                                        browser=not args.no_browser, downloads_dir=args.downloads_dir,
                                        wait=args.wait)
        except export_fetch.ManifestError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 3 if result["failed"] else 0
    if args.command == "fetch-claude":
        return _fetch(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
