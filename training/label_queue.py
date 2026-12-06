"""Build the queue of conversations to label.

    python3 -m training.label_queue --claude-export PATH [--claude-api-dump DIR] --out FILE

The queue holds real message text. Write it under ~/agen-demo, never in the sync root.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from typing import Iterable

from agenscan.records import USER, Record
from agenscan.rules import Scanner
from training.guard import refuse_synced_path
from training.labels import LABELLING_ORDER, text_sha256

# 6 to 10 words per category. A match is a hint for the person, never a label.
KEYWORDS = {
    "credentials": ("password", "api key", "token", "secret", "private key", "credential", "connection string"),
    "source_code": ("function", "def", "class", "repository", "pull request", "dockerfile", "stack trace", "refactor"),
    "customer_data": ("customer", "client account", "crm", "support ticket", "renewal", "churn", "deal", "contract value"),
    "personal_data": ("date of birth", "home address", "phone number", "passport", "national id", "social security",
                      "email address", "full name"),
    "financial_data": ("revenue", "margin", "forecast", "budget", "payroll", "invoice", "iban", "bank account"),
    "legal_contracts": ("nda", "contract", "clause", "lawsuit", "litigation", "settlement", "indemnity", "legal advice"),
    "hr_data": ("performance review", "salary", "candidate", "hiring", "termination", "disciplinary", "promotion",
                "resignation"),
    "health_data": ("diagnosis", "medication", "sick leave", "prescription", "test result", "disability", "therapy",
                    "surgery"),
    "strategy_mna": ("acquisition", "merger", "board", "fundraising", "layoff", "roadmap", "divestiture", "term sheet"),
    "security_internals": ("vulnerability", "incident", "pentest", "firewall", "internal network", "access control",
                           "breach", "exploit"),
}

# Whole words and whole phrases only, case-insensitive. A plural "s" is allowed.
_KEYWORD_RE = {c: re.compile(r"\b(?:" + "|".join(re.escape(w) for w in words) + r")s?\b", re.IGNORECASE)
               for c, words in KEYWORDS.items()}


def conversations(records: Iterable[Record]) -> dict[tuple[str, str], list[str]]:
    """The user message texts of each conversation, in reader order."""
    out: dict[tuple[str, str], list[str]] = {}
    for rec in records:
        if rec.role == USER and rec.text.strip():
            out.setdefault((rec.source, rec.conversation_id), []).append(rec.text)
    return out


def _reasons(texts: list[str]) -> list[str]:
    scanner = Scanner(b"label-queue")  # the hash key is not used
    found: list[str] = []
    joined = "\n".join(texts)
    for text in texts:
        for match in scanner.scan(text):
            found.append(f"rule:{match.category}")
    if scanner.looks_like_code(joined):
        found.append("rule:source_code")
    for category, pattern in _KEYWORD_RE.items():
        if pattern.search(joined):
            found.append(f"keyword:{category}")
    return sorted(set(found))


def build_queue(convs: dict[tuple[str, str], list[str]], per_category: int = 80,
                random_n: int = 300, seed: int = 7) -> list[dict]:
    keys = sorted(convs)
    reasons = {k: _reasons(convs[k]) for k in keys}
    rows: dict[tuple[str, str], dict] = {}

    def add(key, kind, extra=()):
        if key not in rows:
            source, conversation_id = key
            rows[key] = {"source": source, "conversation_id": conversation_id,
                         "text_sha256": text_sha256(convs[key]), "kinds": [],
                         "found_by": list(reasons[key]), "messages": list(convs[key])}
        row = rows[key]
        if kind not in row["kinds"]:
            row["kinds"].append(kind)
        for item in extra:
            if item not in row["found_by"]:
                row["found_by"].append(item)

    for category in LABELLING_ORDER:
        by_rule = [k for k in keys if f"rule:{category}" in reasons[k]]
        by_word = [k for k in keys if f"rule:{category}" not in reasons[k] and f"keyword:{category}" in reasons[k]]
        random.Random(f"{seed}/{category}/rule").shuffle(by_rule)
        random.Random(f"{seed}/{category}/keyword").shuffle(by_word)
        for key in sorted((by_rule + by_word)[:per_category]):  # rule hits first, then keyword hits
            add(key, "recall")
    for key in random.Random(f"{seed}/random").sample(keys, min(random_n, len(keys))):
        add(key, "random", ("random",))
    return list(rows.values())


def _read(args) -> list[Record]:
    from agenscan.readers import claude_api_dump, claude_export
    records: list[Record] = []
    if args.claude_export:
        records.extend(claude_export.read(args.claude_export)[0])
    if args.claude_api_dump:
        records.extend(claude_api_dump.read(args.claude_api_dump)[0])
    return records


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m training.label_queue", description=__doc__.splitlines()[0])
    ap.add_argument("--claude-export", help="the Claude export (ZIP or folder)")
    ap.add_argument("--claude-api-dump", help="a folder from the Claude API dump")
    ap.add_argument("--out", required=True, help="the queue file; under ~/agen-demo")
    ap.add_argument("--per-category", type=int, default=80)
    ap.add_argument("--random-n", type=int, default=300)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args(argv)
    if not (args.claude_export or args.claude_api_dump):
        ap.error("give --claude-export or --claude-api-dump")
    refuse_synced_path(args.out)
    queue = build_queue(conversations(_read(args)), args.per_category, args.random_n, args.seed)
    with open(args.out, "w", encoding="utf-8") as fh:
        for row in queue:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"{len(queue)} conversations in {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
