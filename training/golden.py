"""The golden contract (design §11): the scores of the committed synthetic texts, rounded to 4 decimals.

    python -m training.golden --write --model-dir DIR --expect-sha256 HEX --out FILE [--texts FILE]
    python -m training.golden --check FILE --model-dir DIR --expect-sha256 HEX [--texts FILE]

`golden.json` = {"manifest_sha256", "texts_sha256", "scores"}: scores only, no fired labels.
`manifest_sha256` is a record only and is never compared (rc and 1.0.0 have the same weights but other
manifests). Two records are the same when `texts_sha256` is equal, the shape is equal and every score is
within 1e-4 (Accelerate on the Mac and OpenBLAS on the box are not bit-equal).

`training/golden/texts.json` holds 200 texts from the synthetic data set (`gen/test`, the generated test
prompts; no credentials-labelled text and no text where the rules find a credential): 180 single prompts,
then 20 texts of 4 prompts joined with a blank line, so some texts have more than one chunk.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from agenscan import classifier
from agenscan.rules import CATEGORIES

TEXTS = Path(__file__).resolve().parent / "golden" / "texts.json"
TOLERANCE = 1e-4
# Scores are stored with 4 decimals; a difference of exactly 1e-4 must not fail on float error.
_SLACK = 1e-9


def _texts(raw: bytes) -> list[str]:
    texts = json.loads(raw)
    if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
        raise ValueError("the golden texts file must be a JSON list of strings")
    return texts


def scores(clf, texts_path=TEXTS) -> list[list[float]]:
    """Per text, in file order: the 10 label scores in CATEGORIES order, the max over the text's chunks."""
    texts = _texts(Path(texts_path).read_bytes())
    scorer = classifier.Scorer(clf)
    for i, text in enumerate(texts):
        scorer.add(i, 0, text)
    scorer.finish()
    if scorer.errors:
        raise ValueError(f"{scorer.errors} golden texts could not be scored: {scorer.error_types}")
    best = scorer.max_scores()
    missing = [i for i in range(len(texts)) if i not in best]
    if missing:
        raise ValueError(f"golden text {missing[0]} has no token ({len(missing)} texts without a chunk)")
    return [[float(v) for v in best[i]] for i in range(len(texts))]


def record(clf, texts_path=TEXTS) -> dict:
    """The golden.json dict of the loaded model."""
    raw = Path(texts_path).read_bytes()
    return {"manifest_sha256": clf.manifest_sha256, "texts_sha256": hashlib.sha256(raw).hexdigest(),
            "scores": scores(clf, texts_path)}


def read(path) -> dict:
    return json.loads(Path(path).read_bytes())


def dumps(doc: dict) -> bytes:
    """Sorted keys, 2-space indent, final newline."""
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def compare(a: dict, b: dict, tol: float = TOLERANCE) -> list[str]:
    """The differences between two golden records; empty when they are the same."""
    if a.get("texts_sha256") != b.get("texts_sha256"):
        return [f"texts_sha256: {a.get('texts_sha256')} != {b.get('texts_sha256')}"]
    rows_a, rows_b = a.get("scores"), b.get("scores")
    if not isinstance(rows_a, list) or not isinstance(rows_b, list):
        return ["scores: not a list"]
    if len(rows_a) != len(rows_b):
        return [f"scores: {len(rows_a)} texts != {len(rows_b)} texts"]
    problems = []
    for i, (row_a, row_b) in enumerate(zip(rows_a, rows_b)):
        if not isinstance(row_a, list) or not isinstance(row_b, list) \
                or len(row_a) != len(CATEGORIES) or len(row_b) != len(CATEGORIES):
            problems.append(f"text {i}: not {len(CATEGORIES)} scores")
            continue
        for label, x, y in zip(CATEGORIES, row_a, row_b):
            if not abs(x - y) <= tol + _SLACK:
                problems.append(f"text {i}, {label}: {x} != {y}")
    return problems


def _gitdir(repo: Path) -> Path:
    dot = repo / ".git"
    if dot.is_dir():
        return dot
    if dot.is_file():
        text = dot.read_text(encoding="utf-8").strip()
        if not text.startswith("gitdir:"):
            raise ValueError(f"{dot}: not a gitdir file")
        gitdir = Path(text[len("gitdir:"):].strip())
        return gitdir if gitdir.is_absolute() else repo / gitdir
    raise ValueError(f"{repo}: no .git")


def _packed_ref(common: Path, ref: str) -> str | None:
    packed = common / "packed-refs"
    if not packed.is_file():
        return None
    for line in packed.read_text(encoding="utf-8").splitlines():
        if not line or line[0] in "#^":
            continue
        sha, _, name = line.partition(" ")
        if name.strip() == ref:
            return sha.strip()
    return None


def head_commit(repo: Path) -> str:
    """The commit that `git rev-parse HEAD` gives, read from the .git files (no git process)."""
    repo = Path(repo)
    gitdir = _gitdir(repo)
    common = gitdir
    if (gitdir / "commondir").is_file():
        path = Path((gitdir / "commondir").read_text(encoding="utf-8").strip())
        common = path if path.is_absolute() else gitdir / path
    value = (gitdir / "HEAD").read_text(encoding="utf-8").strip()
    for _ in range(10):  # a symbolic ref can name another ref
        if not value.startswith("ref:"):
            break
        ref = value[len("ref:"):].strip()
        found = None
        for base in (gitdir, common):
            if (base / ref).is_file():
                found = (base / ref).read_text(encoding="utf-8").strip()
                break
        if found is None:
            found = _packed_ref(common, ref)
        if found is None:
            raise ValueError(f"{repo}: {ref} is not in the git files")
        value = found
    if len(value) not in (40, 64) or any(c not in "0123456789abcdef" for c in value):
        raise ValueError(f"{repo}: HEAD does not give a commit ({value!r})")
    return value


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m training.golden", description=__doc__.splitlines()[0])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="write golden.json to --out")
    mode.add_argument("--check", metavar="FILE", help="compare FILE with the scores of this model")
    ap.add_argument("--model-dir", required=True)
    ap.add_argument("--expect-sha256", required=True, help="the SHA-256 of the model's MANIFEST.json")
    ap.add_argument("--out", help="the golden.json to write (synthetic texts only, so not guarded)")
    ap.add_argument("--texts", default=None, help=f"the texts file (default: {TEXTS})")
    args = ap.parse_args(argv)
    if args.write and not args.out:
        ap.error("--write needs --out")
    texts = args.texts or TEXTS
    try:
        clf = classifier.load_unpinned(args.model_dir, expect_sha256=args.expect_sha256)
        now = record(clf, texts)
        stored = None if args.write else read(args.check)
    except (classifier.ClassifierError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.write:
        Path(args.out).write_bytes(dumps(now))
        print(f"golden: {len(now['scores'])} texts written to {args.out}")
        return 0
    problems = compare(stored, now)
    if problems:
        print(f"golden: different ({len(problems)} problems); first: {problems[0]}")
        return 1
    print(f"golden: same ({len(now['scores'])} texts, every score within {TOLERANCE})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
