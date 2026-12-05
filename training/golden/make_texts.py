"""Draw training/golden/texts.json from the synthetic data set. Run once; the result is final.

    python3 training/golden/make_texts.py DATA [--out training/golden/texts.json]

DATA is the unpacked synthetic data set (see training/README.md); only `DATA/gen/test/*.json` is read
(generated prompts; `DATA/data/cuad_*` is real contract text and is never read).

The rule:
1. Pool: the rows of `gen/test/*.json`, files in sorted name order, rows in file order.
2. Drop a row (never rewrite it) when:
   - its file is `pos_credentials_*`, or its labels hold `credentials`, or the agenscan rules find a
     credential in it (push protection keeps the data set out of git);
   - it holds an email address whose domain is not an RFC 2606 name (the `.example` top-level domain, or
     example.com / example.org / example.net);
   - it holds an SSN-shaped value (ddd-dd-dddd) or a card-shaped value (13 to 19 digits, spaces or
     dashes allowed between them);
   - its text is already in the pool.
3. Shuffle the pool with random.Random(20261207).
4. Texts 0-179: the first 180 of the shuffled pool. Texts 180-199: the next 80 in groups of 4, joined with a
   blank line, so some texts have more than one chunk.
5. Write one JSON string per line (ASCII only, `\\n` line ends, final newline). `.gitattributes` keeps
   git from changing the bytes: `golden.json` records their SHA-256.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # the repo root, for agenscan

from agenscan.rules import CREDENTIALS, Scanner  # noqa: E402

SEED, SINGLE, JOINED, PER_JOIN = 20261207, 180, 20, 4
EMAIL = re.compile(r"[\w.%+-]+@([\w-]+(?:\.[\w-]+)+)")
SAFE_DOMAIN = re.compile(r"(?:^|.*\.)(?:example|example\.(?:com|org|net))$", re.IGNORECASE)
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def dropped(text: str, row_labels, scanner: Scanner) -> bool:
    if "credentials" in row_labels or any(m.category == CREDENTIALS for m in scanner.scan(text)):
        return True
    if any(not SAFE_DOMAIN.match(m.group(1)) for m in EMAIL.finditer(text)):
        return True
    return bool(SSN.search(text) or CARD.search(text))


def pool(data: str) -> list[str]:
    scanner = Scanner(b"golden")  # the hash key is not used
    texts, seen = [], set()
    for path in sorted(glob.glob(os.path.join(data, "gen", "test", "*.json"))):
        if os.path.basename(path).startswith("pos_credentials_"):
            continue
        with open(path, encoding="utf-8") as fh:
            rows = json.load(fh)
        for row in rows:
            text = row["text"]
            if text in seen or dropped(text, row.get("labels", []), scanner):
                continue
            seen.add(text)
            texts.append(text)
    return texts


def draw(texts: list[str]) -> list[str]:
    order = list(texts)
    random.Random(SEED).shuffle(order)
    rest = order[SINGLE:SINGLE + JOINED * PER_JOIN]
    if len(rest) < JOINED * PER_JOIN:
        raise ValueError(f"the pool has {len(texts)} texts, {SINGLE + JOINED * PER_JOIN} are needed")
    return order[:SINGLE] + ["\n\n".join(rest[i:i + PER_JOIN]) for i in range(0, len(rest), PER_JOIN)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("data", help="the unpacked synthetic data set")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "texts.json"))
    args = ap.parse_args(argv)
    found = pool(args.data)
    texts = draw(found)
    data = "[\n" + ",\n".join(json.dumps(t, ensure_ascii=True) for t in texts) + "\n]\n"
    Path(args.out).write_bytes(data.encode("ascii"))
    print(f"pool {len(found)} texts; wrote {len(texts)} texts ({len(data)} bytes) to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
