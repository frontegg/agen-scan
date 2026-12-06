"""The labels file (JSONL): one row per reviewed conversation. No free text."""
from __future__ import annotations

import hashlib
import json
import os
from collections import Counter

from agenscan.rules import CATEGORIES

# The 9 categories that a person labels. `credentials` comes from the rules.
HAND_LABELLED = tuple(c for c in CATEGORIES if c != "credentials")
# The order of the work: the owner's time is the critical path.
LABELLING_ORDER = ("strategy_mna", "hr_data", "health_data", "legal_contracts", "security_internals",
                   "customer_data", "personal_data", "financial_data", "source_code")
READY_TUNE, READY_TEST = 10, 20


def text_sha256(user_texts: list[str]) -> str:
    """The hash of the user texts of one conversation, in reader order. The only hash for rows."""
    return hashlib.sha256("\n\x1e\n".join(user_texts).encode("utf-8", "surrogatepass")).hexdigest()


def split_of(source: str, conversation_id: str) -> str:
    return "tune" if hashlib.sha256(f"{source}/{conversation_id}".encode()).digest()[0] % 2 == 0 else "test"


def load(path: str) -> dict[tuple[str, str], dict]:
    rows: dict[tuple[str, str], dict] = {}
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                row = json.loads(line)
                rows[(row["source"], row["conversation_id"])] = row
    return rows


def save(path: str, rows: dict[tuple[str, str], dict]) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for row in rows.values():
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    os.replace(tmp, path)


def positives(rows: dict) -> dict[str, Counter]:
    """Per label: positives per split. Only recall and random rows count (flagged rows are for precision)."""
    out = {label: Counter() for label in HAND_LABELLED}
    for row in rows.values():
        if not {"recall", "random"} & set(row.get("kinds", [])):
            continue
        for label in row["labels"]:
            if label in out:
                out[label][row["split"]] += 1
    return out


def is_ready(counts: Counter) -> bool:
    return counts["tune"] >= READY_TUNE and counts["test"] >= READY_TEST
