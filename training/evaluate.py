"""Evaluate the local model on hand-labelled conversations (design §7, §8). Mac only: real data stays in ~/agen-demo.

    python3 -m training.evaluate measure --claude-export PATH --model-dir DIR
    python3 -m training.evaluate tune  --claude-export PATH --labels FILE --model-dir DIR --thresholds FILE --label L [--label L ...]
    python3 -m training.evaluate queue --claude-export PATH --model-dir DIR --thresholds FILE --labels FILE --label L --per-label 50 --seed 11 --out FILE
    python3 -m training.evaluate gate  --claude-export PATH --model-dir DIR --thresholds FILE --labels FILE --out DIR

Every command takes `--expect-sha256 HEX` (default: the code pin `classifier.PINNED_MANIFEST[1]`) and
`--claude-api-dump DIR` (read together with the export, as `training.label_queue`).

- The unit is one conversation: its user messages in reader order, scored with the max rule (`Scorer`).
- Every label row's `text_sha256` is computed again from the export. A row whose conversation is gone or
  whose text changed is dropped and counted (`stale_rows`).
- `tune` and `gate` re-score the golden texts and refuse when the scores changed since the first tune.
  `tune`, `queue` and `gate` refuse a `thresholds.json` for other weights or another `chunk`.
- `queue` refuses a label that `tune` did not freeze on hand labels (`frozen_at` null, or `gate_set` is not
  `hand-labelled`). `gate` refuses an `--out` folder that holds MANIFEST.json (a model package).
- `tune_n` is the number of tune rows (positives and negatives) the threshold was tuned on.
- The 2-chunk vote score of a conversation is its second-highest chunk score for the label, or its only
  chunk score when it has one chunk.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import training
from agenscan import classifier
from agenscan.records import InputError
from agenscan.rules import CATEGORIES
from training import gate as gt
from training import golden, label_queue
from training import labels as lb
from training.build_model_package import WEIGHT_FILES
from training.guard import refuse_synced_path

# The repo that holds training/. Its HEAD commit goes into `scored_with`.
REPO = Path(training.__file__).resolve().parents[1]
GOLDEN_NAME = "golden.json"
NEVER_TUNED = ("credentials",)
EMPTY_ROW = {"threshold": None, "frozen_at": None, "tune_n": None}


class Refused(Exception):
    """The command cannot run; main() prints `error: <message>` and exits 2."""


def _json_bytes(doc) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _write(path: Path, data: bytes) -> None:
    tmp = Path(str(path) + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# --- the model -------------------------------------------------------------------------------------------

def _load(args):
    pin = args.expect_sha256
    if pin is None:
        if classifier.PINNED_MANIFEST is None:
            raise Refused("this code has no pinned model; pass --expect-sha256 HEX")
        pin = classifier.PINNED_MANIFEST[1]
    try:
        return classifier.load_unpinned(args.model_dir, expect_sha256=pin)
    except classifier.ClassifierError as exc:
        raise Refused(str(exc)) from None


def _model_info(clf) -> dict:
    """weights_sha256, chunk and seeds of the loaded model, read from its verified files."""
    folder = Path(clf.folder)
    raw = (folder / "MANIFEST.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != clf.manifest_sha256:
        raise Refused(f"{folder / 'MANIFEST.json'}: changed after the model was loaded")
    manifest = json.loads(raw)
    data = {}
    for name in WEIGHT_FILES + ("gate.json",):
        data[name] = (folder / name).read_bytes()
        if hashlib.sha256(data[name]).hexdigest() != manifest["files"][name]:
            raise Refused(f"{folder / name}: changed after the model was loaded")
    weights = hashlib.sha256(b"".join(data[name] for name in WEIGHT_FILES)).hexdigest()
    return {"weights_sha256": weights, "chunk": manifest["chunk"],
            "seeds": json.loads(data["gate.json"]).get("seeds")}


def _read_thresholds(path: str, info: dict, model_dir: str) -> dict:
    """thresholds.json, refused when it was made for other weights or another chunk."""
    try:
        doc = json.loads(Path(path).read_bytes())
    except FileNotFoundError:
        raise Refused(f"{path}: not found; run `tune` first") from None
    except ValueError as exc:
        raise Refused(f"{path}: not valid JSON ({exc})") from None
    rows = doc.get("thresholds")
    if not isinstance(rows, dict) or list(rows) != list(CATEGORIES):
        raise Refused(f"{path}: thresholds.json must name the categories in this order: {list(CATEGORIES)}")
    for key in ("weights_sha256", "chunk"):
        if doc.get(key) != info[key]:
            raise Refused(f"{path}: thresholds.json {key} {doc.get(key)!r} is not the {key} of the model in "
                          f"{model_dir} ({info[key]!r})")
    return doc


def _check_golden(clf, thresholds_path: str) -> None:
    path = Path(thresholds_path).parent / GOLDEN_NAME
    if not path.is_file():
        raise Refused(f"{path}: not found; the first tune writes it next to thresholds.json")
    try:
        problems = golden.compare(golden.read(path), golden.record(clf, golden.TEXTS))
    except ValueError as exc:
        raise Refused(f"golden texts: {exc}") from None
    if problems:
        raise Refused(f"the scores changed since the first tune ({problems[0]}). Do not tune or gate with this code.")


# --- the data --------------------------------------------------------------------------------------------

def _conversations(args) -> dict[tuple[str, str], list[str]]:
    try:
        return label_queue.conversations(label_queue._read(args))
    except (InputError, OSError) as exc:
        raise Refused(str(exc)) from None


def _labelled(path: str, convs: dict, split: str) -> tuple[list[tuple[tuple[str, str], dict]], int]:
    """(fresh reviewed rows of `split`, stale count). A row is stale when its text changed or is gone."""
    if not os.path.isfile(path):
        raise Refused(f"{path}: labels file not found")
    fresh, stale = [], 0
    for key, row in lb.load(path).items():
        if not row.get("reviewed") or row.get("split") != split:
            continue
        texts = convs.get(key)
        if texts is None or lb.text_sha256(texts) != row.get("text_sha256"):
            stale += 1
            continue
        fresh.append((key, row))
    return fresh, stale


def _max_scores(clf, items) -> dict:
    """{key: 10 scores}: the max rule over (key, record_index, text) items. A key with no chunk scores 0."""
    scorer = classifier.Scorer(clf)
    keys = []
    for key, index, text in items:
        if not keys or keys[-1] != key:
            keys.append(key)
        scorer.add(key, index, text)
    scorer.finish()
    if scorer.errors:
        print(f"warning: {scorer.errors} records could not be scored ({', '.join(sorted(scorer.error_types))})",
              file=sys.stderr)
    best = scorer.max_scores()
    return {key: best.get(key, [0.0] * len(CATEGORIES)) for key in keys}


def _conversation_items(convs: dict, keys):
    for key in keys:
        for index, text in enumerate(convs[key]):
            yield key, index, text


def _vote_scores(clf, texts: list[str]) -> tuple[list[float], int]:
    """(per label: the second-highest chunk score, or the only chunk score, 0.0 with no chunk;
    the number of texts that could not be tokenized)."""
    chunks, failed = [], 0
    for text in texts:
        try:
            chunks.extend(clf.chunks(text)[0])
        except MemoryError:  # never caught (design §4.3)
            raise
        except Exception:  # as Scorer: a text that cannot be tokenized gives no chunk, and is counted
            failed += 1
            continue
    rows = clf.score(chunks) if chunks else []
    out = []
    for j in range(len(CATEGORIES)):
        column = sorted((row[j] for row in rows), reverse=True)
        out.append(column[1] if len(column) > 1 else (column[0] if column else 0.0))
    return out, failed


def _percentile(values: list[int], p: float):
    """Nearest-rank percentile; None for no value."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(1, math.ceil(p / 100 * len(ordered))) - 1]


def _show(value) -> str:
    return "n/a" if value is None else f"{value:.2f}"


def _r3(value):
    return None if value is None else round(value, 3)


# --- the commands ----------------------------------------------------------------------------------------

def cmd_measure(args) -> None:
    start = time.monotonic()
    clf = _load(args)
    convs = _conversations(args)
    read_done = time.monotonic()
    scorer = classifier.Scorer(clf)
    for key, index, text in _conversation_items(convs, convs):
        scorer.add(key, index, text)
    scorer.finish()
    end = time.monotonic()
    rss = classifier.peak_rss_mb()
    tokens, chunks = scorer.tokens_per_record, scorer.chunks_per_conversation
    print(f"conversations: {len(convs)}")
    print(f"user records: {scorer.records} (scored {scorer.scored}, empty {scorer.empty}, errors {scorer.errors})")
    print(f"wall time: {end - start:.1f} s (load and read {read_done - start:.1f} s, score {end - read_done:.1f} s)")
    print("peak RSS: " + ("n/a" if rss is None else f"{rss} MB"))
    print(f"tokens per record: p50 {_percentile(tokens, 50)}, p95 {_percentile(tokens, 95)}")
    print(f"chunks per conversation: p50 {_percentile(chunks, 50)}, p95 {_percentile(chunks, 95)}")
    print(f"cut records: {scorer.cut}")
    print(f"chunk: {classifier.CHUNK_TOKENS} tokens, at most {classifier.MAX_CHUNKS} chunks, "
          f"at most {classifier.MAX_CHARS} characters")


def cmd_tune(args) -> None:
    path = Path(args.thresholds)
    golden_path = path.parent / GOLDEN_NAME
    refuse_synced_path(str(path))
    refuse_synced_path(str(golden_path))
    args.label = list(dict.fromkeys(args.label))
    for name in args.label:
        if name not in CATEGORIES:
            raise Refused(f"unknown label {name!r}; the labels are {', '.join(CATEGORIES)}")
    first = not path.exists()
    if first and golden_path.exists():
        # golden.json is the frozen baseline of an earlier first tune: never overwrite it.
        raise Refused(f"{golden_path} already exists, but {path} does not. golden.json is the baseline of an "
                      "earlier first tune and is never overwritten: pass the thresholds.json of that folder, "
                      "or use a new folder")
    clf = _load(args)
    info = _model_info(clf)
    if first:
        try:
            commit = golden.head_commit(REPO)
        except (ValueError, OSError) as exc:
            raise Refused(f"cannot read the commit of {REPO}: {exc}") from None
        doc = {"thresholds": {name: dict(EMPTY_ROW) for name in CATEGORIES}, "weights_sha256": info["weights_sha256"],
               "gate_set": "hand-labelled", "chunk": info["chunk"],
               "scored_with": {"commit": commit, "golden": GOLDEN_NAME}}
        try:
            golden_doc = golden.record(clf, golden.TEXTS)
        except ValueError as exc:
            raise Refused(f"golden texts: {exc}") from None
    else:
        doc = _read_thresholds(args.thresholds, info, args.model_dir)
        _check_golden(clf, args.thresholds)
    for name in args.label:
        row = doc["thresholds"][name]
        if row.get("frozen_at"):
            raise Refused(f"{name} is frozen at {row['threshold']} since {row['frozen_at']}; "
                          "a frozen label is not tuned again")

    convs = _conversations(args)
    fresh, stale = _labelled(args.labels, convs, "tune")
    fresh = [(key, row) for key, row in fresh if gt.RECALL_KINDS & set(row.get("kinds", []))]
    if stale:
        print(f"stale label rows dropped: {stale}")
    keys = [key for key, _ in fresh]
    maxes = _max_scores(clf, _conversation_items(convs, keys))
    votes, vote_failed = None, 0
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for name in args.label:
        if name in NEVER_TUNED:
            print(f"{name}: never tuned (the rules find credentials)")
            continue
        j = CATEGORIES.index(name)
        rows = [{"score": maxes[key][j], "gold": name in row["labels"]} for key, row in fresh]
        threshold = gt.tune(rows)
        if threshold is None:
            print(f"{name}: not ready: {sum(r['gold'] for r in rows)} tune positives")
            continue
        if votes is None:
            votes = {}
            for key in keys:
                votes[key], failed = _vote_scores(clf, convs[key])
                vote_failed += failed
            if vote_failed:
                print(f"{vote_failed} message{'s' if vote_failed != 1 else ''} could not be tokenized")
        if vote_failed:  # the vote would be compared on other data than the max: no comparison
            print(f"{name}: F1 max {gt.f1(rows, threshold):.2f} (threshold {threshold:.2f}), vote F1: not computed")
        else:
            vote_rows = [{"score": votes[key][j], "gold": name in row["labels"]} for key, row in fresh]
            vote_threshold = gt.tune(vote_rows)
            print(f"{name}: F1 max {gt.f1(rows, threshold):.2f} (threshold {threshold:.2f}), "
                  f"2-chunk vote {gt.f1(vote_rows, vote_threshold):.2f} (threshold {vote_threshold:.2f})")
        doc["thresholds"][name] = {"threshold": threshold, "frozen_at": now, "tune_n": len(rows)}
    if first:
        path.parent.mkdir(parents=True, exist_ok=True)
        _write(golden_path, golden.dumps(golden_doc))
    _write(path, _json_bytes(doc))


def cmd_queue(args) -> None:
    refuse_synced_path(args.out)
    name = args.label
    if name not in CATEGORIES:
        raise Refused(f"unknown label {name!r}")
    clf = _load(args)
    doc = _read_thresholds(args.thresholds, _model_info(clf), args.model_dir)
    row = doc["thresholds"][name]
    threshold = row["threshold"]
    if threshold is None:
        raise Refused(f"{name} has no threshold; tune it first")
    if not row.get("frozen_at") or doc.get("gate_set") != "hand-labelled":
        raise Refused(f"{args.thresholds}: {name} is not frozen by `tune` on hand labels "
                      f"(frozen_at {row.get('frozen_at')!r}, gate_set {doc.get('gate_set')!r}); "
                      "queue only a label that `tune` froze")
    if not os.path.isfile(args.labels):
        raise Refused(f"{args.labels}: labels file not found")
    convs = _conversations(args)
    j = CATEGORIES.index(name)
    test_keys = [key for key in sorted(convs) if lb.split_of(*key) == "test"]
    maxes = _max_scores(clf, _conversation_items(convs, test_keys))
    fired = [key for key in test_keys if maxes[key][j] >= threshold]
    sample = sorted(random.Random(f"{args.seed}/{name}").sample(fired, min(args.per_label, len(fired))))
    per_message = _max_scores(clf, (((key, i), i, text) for key in sample for i, text in enumerate(convs[key])))
    kind = gt.flagged_kind(name, threshold)
    provenance = {kind: [gt.model_id(doc)]}   # thresholds.json matches the loaded model (_read_thresholds)
    existing = lb.load(args.labels)
    lines = []
    for key in sample:
        texts = convs[key]
        order = sorted(range(len(texts)), key=lambda i: (-per_message[(key, i)][j], i))
        lines.append(json.dumps({"source": key[0], "conversation_id": key[1], "text_sha256": lb.text_sha256(texts),
                                 "kinds": [kind], "found_by": [kind], "provenance": provenance,
                                 "messages": [texts[i] for i in order]},
                                ensure_ascii=False))
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    _write(Path(args.out), "".join(line + "\n" for line in lines).encode("utf-8"))
    already = sum(key in existing for key in sample)
    print(f"{len(sample)} of {len(fired)} test conversations that fire {name} at {threshold:.2f} in {args.out} "
          f"({already} already labelled: they only get the kind {kind})")


def cmd_gate(args) -> None:
    out_dir = Path(args.out)
    target = out_dir / "gate.json"
    refuse_synced_path(str(out_dir))
    refuse_synced_path(str(target))
    if (out_dir / "MANIFEST.json").exists():
        raise Refused(f"{out_dir} holds MANIFEST.json (a model package): write gate.json to the tune folder, "
                      "then build the package from it")
    clf = _load(args)
    info = _model_info(clf)
    doc = _read_thresholds(args.thresholds, info, args.model_dir)
    t_bytes = Path(args.thresholds).read_bytes()
    if json.loads(t_bytes) != doc:
        raise Refused(f"{args.thresholds} changed while it was read; run gate again")
    _check_golden(clf, args.thresholds)
    convs = _conversations(args)
    fresh, stale = _labelled(args.labels, convs, "test")
    maxes = _max_scores(clf, _conversation_items(convs, [key for key, _ in fresh]))
    categories = {}
    for name in CATEGORIES:
        j = CATEGORIES.index(name)
        threshold = doc["thresholds"][name]["threshold"]
        rows = [{"label": name, "score": maxes[key][j], "gold": name in row["labels"], "kinds": row.get("kinds", []),
                 "provenance": row.get("provenance", {})} for key, row in fresh]
        if threshold is None:
            n_pos = len(gt.recall_positives(rows))
            categories[name] = {"precision": None, "precision_low": None, "precision_high": None, "recall": None,
                                "recall_low": None, "recall_high": None, "n_pos": n_pos, "n_flagged": 0,
                                "false_alarm": None, "gate": "not_covered"}
            print(f"{name}: not_covered (no threshold), {n_pos} test positives")
            continue
        recall, n_pos = gt.recall(rows, threshold)
        precision, n_flagged = gt.precision(rows, threshold, info)
        false_alarm, n_random = gt.false_alarm(rows, threshold)
        r_low, r_high = gt.wilson(round(recall * n_pos), n_pos) if n_pos else (None, None)
        p_low, p_high = gt.wilson(round(precision * n_flagged), n_flagged) if n_flagged else (None, None)
        state = gt.state(precision, recall, n_pos, n_flagged)
        categories[name] = {"precision": _r3(precision), "precision_low": _r3(p_low), "precision_high": _r3(p_high),
                            "recall": _r3(recall), "recall_low": _r3(r_low), "recall_high": _r3(r_high),
                            "n_pos": n_pos, "n_flagged": n_flagged, "false_alarm": _r3(false_alarm), "gate": state}
        random_recall, n_random_pos = gt.recall([r for r in rows if "random" in r["kinds"]], threshold)
        print(f"{name}: {state} at {threshold:.2f}: precision {_show(precision)} [{_show(p_low)}, {_show(p_high)}] "
              f"n={n_flagged}, recall {_show(recall)} [{_show(r_low)}, {_show(r_high)}] n={n_pos}, "
              f"random-sample recall {_show(random_recall)} n={n_random_pos}, "
              f"false alarm {_show(false_alarm)} n={n_random}")
        other = gt.other_flagged(rows, threshold)
        if other:
            print(f"{name}: {other} flagged rows at another threshold are not used")
        foreign = gt.other_model_flagged(rows, threshold, info)
        if foreign:
            print(f"{name}: {foreign} flagged rows from another model are not used")
    if stale:
        print(f"stale label rows dropped: {stale}")
    out = {"categories": categories, "weights_sha256": doc["weights_sha256"], "gate_set": doc["gate_set"],
           "chunk": doc["chunk"], "seeds": info["seeds"], "stale_rows": stale, "scored_with": doc.get("scored_with"),
           # the build checks that it packages these exact thresholds
           "thresholds_sha256": hashlib.sha256(t_bytes).hexdigest()}
    out_dir.mkdir(parents=True, exist_ok=True)
    _write(target, _json_bytes(out))
    print(f"wrote {target}")


# --- the CLI ---------------------------------------------------------------------------------------------

def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python3 -m training.evaluate", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)

    def command(name, help_text):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--claude-export", help="the Claude export (ZIP or folder)")
        p.add_argument("--claude-api-dump", help="a folder from the Claude API dump")
        p.add_argument("--model-dir", required=True, help="the model folder, e.g. ~/agen-demo/model-rc1")
        p.add_argument("--expect-sha256", help="the SHA-256 of MANIFEST.json (default: the code pin)")
        return p

    command("measure", "score the whole export and print time, memory and chunk numbers (writes nothing)")
    p = command("tune", "tune and freeze the named labels on the tune split")
    p.add_argument("--labels", required=True)
    p.add_argument("--thresholds", required=True, help="thresholds.json; golden.json is written next to it")
    p.add_argument("--label", action="append", required=True)
    p = command("queue", "draw the flagged test conversations of one frozen label")
    p.add_argument("--thresholds", required=True)
    p.add_argument("--labels", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--per-label", type=int, default=50)
    p.add_argument("--seed", type=int, default=11)
    p.add_argument("--out", required=True, help="the queue file (real message text): under ~/agen-demo")
    p = command("gate", "measure every label on the test split and write gate.json")
    p.add_argument("--thresholds", required=True)
    p.add_argument("--labels", required=True)
    p.add_argument("--out", required=True, help="the folder for gate.json")
    return ap


COMMANDS = {"measure": cmd_measure, "tune": cmd_tune, "queue": cmd_queue, "gate": cmd_gate}


def main(argv=None) -> int:
    ap = _parser()
    args = ap.parse_args(argv)
    if not (args.claude_export or args.claude_api_dump):
        ap.error("give --claude-export or --claude-api-dump")
    try:
        COMMANDS[args.command](args)
    except Refused as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
