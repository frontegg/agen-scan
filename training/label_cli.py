"""Label the conversations of a queue, one by one.

    python3 -m training.label_cli QUEUE LABELS

Keys: 1-9 toggle a category, Enter saves, n/p change page, s skips, q quits.
A saved row is a "no" for every category that is not ticked.
"""
from __future__ import annotations

import json
import re
import sys

from training import labels as lb
from training.guard import refuse_synced_path

PAGE_CHARS = 4000
KEYS = {str(i + 1): label for i, label in enumerate(lb.HAND_LABELLED)}

_ESC_SEQ = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]?|\x1b[@-Z\\-_]?")
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(text: str) -> str:
    """Drop terminal escape sequences and control characters. Keep newline and tab."""
    return _CONTROLS.sub("", _ESC_SEQ.sub("", text))


def _legend() -> str:
    keys = "  ".join(f"{k} {label}" for k, label in KEYS.items())
    return f"{keys}\nEnter save  n/p page  s skip  q quit"


def _header(rows: dict) -> str:
    counts = lb.positives(rows)
    cells = []
    for label in lb.LABELLING_ORDER:
        c = counts[label]
        cells.append(f"{label} {c['tune']}/{c['test']}" + (" ready" if lb.is_ready(c) else ""))
    return "positives tune/test: " + " | ".join(cells)


def _pages(messages: list[str]) -> list[str]:
    text = "\n--- next message ---\n".join(clean(m) for m in messages)
    return [text[i:i + PAGE_CHARS] for i in range(0, len(text), PAGE_CHARS)] or [""]


def _ask(row: dict, rows: dict, input, output) -> list[str] | None:
    """Show one conversation. Return the ticked labels, or None for skip. Raise EOFError on quit."""
    pages, page, ticked = _pages(row["messages"]), 0, set()
    while True:
        print(_header(rows), file=output)
        ident = f"{row['source']}/{row['conversation_id']}"
        print(clean(f"{ident}  found by: {', '.join(row['found_by'])}"), file=output)
        print(pages[page], file=output)
        print(f"[page {page + 1}/{len(pages)}]", file=output)
        print(_legend(), file=output)
        print("ticked: " + (", ".join(l for l in lb.HAND_LABELLED if l in ticked) or "none"), file=output)
        line = input.readline()
        if line == "":
            raise EOFError
        key = line.strip().lower()
        if key == "":
            return [l for l in lb.HAND_LABELLED if l in ticked]
        if key == "q":
            raise EOFError
        if key == "s":
            return None
        if key == "n":
            page = min(page + 1, len(pages) - 1)
        elif key == "p":
            page = max(page - 1, 0)
        elif key in KEYS:
            ticked ^= {KEYS[key]}


def _merge_provenance(old: dict, new: dict) -> dict:
    """Add the models of `new` to each flagged kind. Never remove one: the gate of each model that drew the
    row uses it."""
    out = {kind: list(models) for kind, models in old.items()}
    for kind, models in new.items():
        out.setdefault(kind, [])
        out[kind] += [m for m in models if m not in out[kind]]
    return out


def run(queue: list[dict], labels_path: str, input=sys.stdin, output=sys.stdout) -> int:
    """Label the queue. Return the count of rows labelled in this run."""
    rows = lb.load(labels_path)
    done = 0
    for item in queue:
        key = (item["source"], item["conversation_id"])
        old = rows.get(key)
        if old and old["text_sha256"] == item["text_sha256"]:
            kinds = old["kinds"] + [k for k in item["kinds"] if k not in old["kinds"]]
            provenance = _merge_provenance(old.get("provenance", {}), item.get("provenance", {}))
            if kinds != old["kinds"] or provenance != old.get("provenance", {}):
                old["kinds"], old["provenance"] = kinds, provenance
                lb.save(labels_path, rows)
            continue
        try:
            ticked = _ask(item, rows, input, output)
        except EOFError:
            break
        if ticked is None:
            continue
        rows[key] = {"source": item["source"], "conversation_id": item["conversation_id"],
                     "text_sha256": item["text_sha256"], "labels": ticked, "reviewed": True,
                     "kinds": list(item["kinds"]), "found_by": list(item["found_by"]),
                     "provenance": _merge_provenance({}, item.get("provenance", {})),
                     "split": lb.split_of(*key)}
        lb.save(labels_path, rows)
        done += 1
    return done


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    queue_path, labels_path = args
    refuse_synced_path(labels_path)
    with open(queue_path, encoding="utf-8") as fh:
        queue = [json.loads(line) for line in fh if line.strip()]
    print(f"labelled {run(queue, labels_path)} conversations", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
