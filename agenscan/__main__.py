"""Command line: `python -m agenscan scan ...`."""
from __future__ import annotations

import argparse
import itertools
import os
import re
import sys

from . import __version__, forensic, report, shape
from .analyze import analyze
from .llm import OllamaClassifier, OllamaError
from .records import InputError, ReadStats
from .readers import claude_api_dump, claude_export, device_bundle

DEFAULT_MODEL = "qwen2.5:7b"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agen-scan", description="Local risk assessment of AI assistant usage.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan one or more inputs and write the report")
    s.add_argument("--claude-export", action="append", default=[], metavar="PATH",
                   help="Claude organization data export: ZIP file or folder")
    s.add_argument("--claude-api-dump", action="append", default=[], metavar="DIR",
                   help="folder written by `agen-scan fetch-claude` (Claude Enterprise Compliance API)")
    s.add_argument("--device-bundles", action="append", default=[], metavar="DIR",
                   help="folder with bundles from the collector script")
    s.add_argument("--out", default="agen-scan-report", help="report folder (default: agen-scan-report)")
    s.add_argument("--llm", choices=("ollama", "off"), default="ollama",
                   help="local model classification (default: ollama)")
    s.add_argument("--ollama-url", default=os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434"))
    s.add_argument("--model", default=os.environ.get("AGEN_SCAN_MODEL", DEFAULT_MODEL))
    s.add_argument("--llm-max", type=int, default=300, help="most conversations the model reads (default: 300)")
    s.add_argument("--pseudonymize-users", action="store_true", help="replace user names with stable pseudonyms")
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
    return p


def _fetch(args) -> int:
    from . import claude_api  # loaded only for this command

    key = os.environ.get(claude_api.KEY_ENV, "").strip()
    if not key:
        print(f"error: set {claude_api.KEY_ENV}. The key is read from the environment only.", file=sys.stderr)
        return 2
    try:
        base_url = args.base_url or os.environ.get("AGEN_SCAN_API_BASE") or claude_api.DEFAULT_BASE
        client = claude_api.Client(key, base_url)
        manifest = claude_api.fetch(client, args.out, args.since_days, args.max_chats, not args.no_sessions,
                                    log=lambda m: print(m, file=sys.stderr))
    except (claude_api.ApiError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    for note in manifest["notes"]:
        print(f"note: {note}", file=sys.stderr)
    print(f"fetched {manifest['chats']} chats and {manifest['sessions']} sessions into {args.out} "
          f"({manifest['requests']} requests)")
    return 0


def _scan(args) -> int:
    if not (args.claude_export or args.device_bundles or args.claude_api_dump):
        print("error: give at least one input (--claude-export, --claude-api-dump, --device-bundles)",
              file=sys.stderr)
        return 2
    if args.forensic and args.pseudonymize_users:
        print("error: --forensic shows the conversations, so it cannot hide the users. "
              "Use one of --forensic and --pseudonymize-users.", file=sys.stderr)
        return 2
    try:
        os.makedirs(args.out, exist_ok=True)
        probe = os.path.join(args.out, ".agen-scan-write-test")
        with open(probe, "w"):
            pass
        os.remove(probe)
    except OSError as exc:
        print(f"error: cannot write to the report folder {args.out}: {exc}", file=sys.stderr)
        return 2
    readers = [(claude_export.read, p, "claude_export") for p in args.claude_export]
    readers += [(device_bundle.read, p, "device_bundles") for p in args.device_bundles]
    if args.claude_api_dump:
        readers += [(claude_api_dump.read, p, "claude_api") for p in args.claude_api_dump]
    streams, read_stats, inputs = [], {}, []
    for fn, path, label in readers:
        try:
            records, stats = fn(path)
        except InputError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        name = f"{label}: {os.path.basename(path.rstrip('/')) or path}"
        read_stats[name] = stats.to_dict()
        if args.pseudonymize_users:  # a warning starts with the device owner, `user@host: `
            read_stats[name]["warnings"] = [re.sub(r"^\S+@\S+: ", "one device: ", w)
                                            for w in read_stats[name]["warnings"]]
        inputs.append(name)
        streams.append(records)
        print(f"read {name}: {stats.records} records, {stats.conversations} conversations, "
              f"{sum(stats.unrecognized.values())} unrecognized items", file=sys.stderr)
    classifier = None
    if args.llm == "ollama":
        classifier = OllamaClassifier(args.ollama_url, args.model)
        try:
            classifier.check()
        except OllamaError as exc:
            print(f"error: {exc}\nUse --llm off to run the rules only.", file=sys.stderr)
            return 3

    def progress(i, n):
        if i == 1 or i % 10 == 0 or i == n:
            print(f"local model: {i}/{n} conversations", file=sys.stderr)

    records = itertools.chain(*streams)
    if args.forensic:
        records = list(records)          # the forensic pages read the records a second time
    result = analyze(iter(records), classifier, args.llm_max, args.pseudonymize_users, progress)
    doc = report.build(result, read_stats, inputs, forensic=args.forensic)
    counts: dict = {}
    lab = os.path.join(args.out, "forensic")
    report_pairs = report.files(doc, args.out)
    pairs = report_pairs
    try:
        if args.forensic:
            pairs = itertools.chain(pairs, forensic.build(records, result.findings, lab, counts))
        # One barrier for every file: no rename until all temp files exist. PR 8 passes the egress check here.
        report.write_all(pairs, before_rename=None)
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
    sev = doc["summary"]["by_severity"]
    print(f"{doc['totals']['findings']} findings: {sev['critical']} critical, {sev['high']} high, "
          f"{sev['medium']} medium, {sev['low']} low")
    return 0


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "scan":
        try:
            return _scan(args)
        except KeyboardInterrupt:
            print("interrupted: the report is not complete. Run the scan again.", file=sys.stderr)
            return 130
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
