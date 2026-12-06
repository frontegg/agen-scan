"""Train the potion-base-8M classifier (model A of the spike) and build the agenscan-model package.

A = model2vec classifier training (embeddings fine-tuned + MLP head, multi-label).
Thresholds are tuned per label on the dev split only. Test = Opus-written, disjoint industries, + CUAD.
Runs on the training box only (needs model2vec and torch).

Usage: python3 -m training.train --data DIR --out DIR --version 1.0.0rc1 [--replace]
  DIR (data) holds gen/train/*.json, gen/test/*.json and data/cuad_train.json, data/cuad_test.json.
  <out>/raw/ keeps the model2vec folder, <out>/package/ is the agenscan-model package.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import platform
import random
import re
import time
from pathlib import Path

import numpy as np

from agenscan import classifier
from agenscan.rules import CATEGORIES
from training.build_model_package import build_model_package

LABELS = CATEGORIES
GATE_P, GATE_R = 0.80, 0.60
BASE = "minishlab/potion-base-8M"
REVISION = "bf8b056651a2c21b8d2565580b8569da283cab23"
BASE_SHA256 = {
    "model.safetensors": "f65d0f325faadc1e121c319e2faa41170d3fa07d8c89abd48ca5358d9a223de2",
    "tokenizer.json": "e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50",
    "config.json": "2a6ac0e9aaa356a68a5688070db78fc3a464fefe85d2f06a1905ce3718687553",
}
SEEDS = {"numpy": 0, "random": 42, "torch": 42}
GATE_SET = "synthetic"
MIN_AGENSCAN = "1.0.0.dev0"


def norm(t: str) -> str:
    return re.sub(r"\W+", " ", t.lower()).strip()


def shingles(t: str, k: int = 5) -> set:
    w = norm(t).split()
    return {" ".join(w[i:i + k]) for i in range(max(1, len(w) - k + 1))}


def load(data: Path, split: str) -> list[dict]:
    rows = []
    for f in sorted((data / "gen" / split).glob("*.json")):
        for it in json.loads(f.read_text()):
            it["src"] = f.stem.rsplit("_", 1)[0]
            rows.append(it)
    rows += json.loads((data / "data" / f"cuad_{split}.json").read_text())
    seen, out = set(), []
    for r in rows:
        k = norm(r["text"])
        if k and k not in seen:
            seen.add(k)
            out.append(r)
    return out


def drop_near_dups(test: list[dict], train: list[dict], thr: float = 0.5) -> list[dict]:
    index: dict[str, list[int]] = {}
    tr_sh = [shingles(r["text"]) for r in train]
    for i, s in enumerate(tr_sh):
        for g in s:
            index.setdefault(g, []).append(i)
    keep = []
    for r in test:
        s = shingles(r["text"])
        cand: dict[int, int] = {}
        for g in s:
            for i in index.get(g, ()):
                cand[i] = cand.get(i, 0) + 1
        best = max((c / len(s | tr_sh[i]) for i, c in cand.items()), default=0.0)
        if best < thr:
            keep.append(r)
    return keep


def multihot(rows) -> np.ndarray:
    return np.array([[lab in r["labels"] for lab in LABELS] for r in rows], dtype=int)


def tune(probs: np.ndarray, y: np.ndarray) -> np.ndarray:
    """Per label: highest-recall threshold with dev precision >= 0.85; else best F1."""
    th = np.full(len(LABELS), 0.5)
    for j in range(len(LABELS)):
        best, best_f1 = None, -1.0
        for t in np.arange(0.05, 0.96, 0.01):
            p = probs[:, j] >= t
            tp = (p & (y[:, j] == 1)).sum()
            prec = tp / max(p.sum(), 1)
            rec = tp / max(y[:, j].sum(), 1)
            f1 = 2 * prec * rec / max(prec + rec, 1e-9)
            if prec >= 0.85 and (best is None or rec > best[1]):
                best = (t, rec)
            if f1 > best_f1:
                best_f1, f1_t = f1, t
        th[j] = best[0] if best else f1_t
    return th


def score(probs: np.ndarray, y: np.ndarray, th: np.ndarray, rows) -> dict:
    pred = probs >= th
    out = {}
    for j, lab in enumerate(LABELS):
        tp = int((pred[:, j] & (y[:, j] == 1)).sum())
        fp = int((pred[:, j] & (y[:, j] == 0)).sum())
        fn = int((~pred[:, j] & (y[:, j] == 1)).sum())
        p = tp / max(tp + fp, 1)
        r = tp / max(tp + fn, 1)
        f = 2 * p * r / max(p + r, 1e-9)
        out[lab] = {"P": round(p, 3), "R": round(r, 3), "F1": round(f, 3), "support": int(y[:, j].sum()),
                    "fp": fp, "gate": p >= GATE_P and r >= GATE_R, "th": round(float(th[j]), 2)}
    out["_macro_F1"] = round(float(np.mean([out[l]["F1"] for l in LABELS])), 3)
    neg = np.array([not r["labels"] for r in rows])
    out["_neg_any_label_rate"] = round(float(pred[neg].any(axis=1).mean()), 3) if neg.any() else None
    out["_n_neg"] = int(neg.sum())
    cuad = np.array([r.get("src") == "cuad" for r in rows])
    if cuad.any():
        out["_cuad_legal_recall"] = round(float(pred[cuad, LABELS.index("legal_contracts")].mean()), 3)
    return out


def seed_all(seeds: dict) -> None:
    import torch
    random.seed(seeds["random"])
    np.random.seed(seeds["numpy"])
    torch.manual_seed(seeds["torch"])


def library_versions() -> dict:
    return {"model2vec": importlib.metadata.version("model2vec"), "torch": importlib.metadata.version("torch"),
            "numpy": importlib.metadata.version("numpy"), "python": platform.python_version()}


def fetch_base() -> Path:
    """The base model folder at the pinned revision; the three base files must match their SHA-256."""
    from huggingface_hub import snapshot_download
    folder = Path(snapshot_download(BASE, revision=REVISION, allow_patterns=list(BASE_SHA256)))
    for name, want in BASE_SHA256.items():
        got = hashlib.sha256((folder / name).read_bytes()).hexdigest()
        if got != want:
            raise RuntimeError(f"{BASE}@{REVISION[:8]} {name}: SHA-256 {got} != expected {want}")
    return folder


def fit_raw(tr: list[dict], dev: list[dict], raw_dir: Path, seeds: dict = SEEDS, max_epochs: int = -1):
    """Train model A on tr (dev for early stopping), save the model2vec folder to raw_dir.

    Returns (pipeline, train seconds)."""
    from model2vec.train import StaticModelForClassification
    base = fetch_base()
    seed_all(seeds)
    t = time.time()
    clf = StaticModelForClassification.from_pretrained(base)
    clf.fit([r["text"] for r in tr], [r["labels"] for r in tr],
            X_val=[r["text"] for r in dev], y_val=[r["labels"] for r in dev],
            class_weight="balanced", device="cpu", random_seed=seeds["torch"], max_epochs=max_epochs)
    train_s = time.time() - t
    pipe = clf.to_pipeline()
    pipe.save_pretrained(str(raw_dir))
    return pipe, train_s


def probs_in_label_order(pipe, texts: list[str]) -> np.ndarray:
    cls = list(pipe.classes_)
    return pipe.predict_proba(texts)[:, [cls.index(l) for l in LABELS]]


def label_maps(th: np.ndarray, s: dict) -> tuple[dict, dict]:
    """Label maps: tuned thresholds, test P and R. A label is covered only when score() says it passed the gate
    (P >= GATE_P and R >= GATE_R); credentials is never covered (the rules find credentials)."""
    thresholds, gate = {}, {}
    for j, lab in enumerate(LABELS):
        covered = lab != "credentials" and bool(s[lab]["gate"])
        thresholds[lab] = {"threshold": round(float(th[j]), 2) if covered else None,
                           "frozen_at": None, "tune_n": None}
        gate[lab] = {"precision": s[lab]["P"], "precision_low": None, "precision_high": None,
                     "recall": s[lab]["R"], "recall_low": None, "recall_high": None,
                     "n_pos": s[lab]["support"], "n_flagged": None, "false_alarm": None,
                     "gate": "covered" if covered else "not_covered"}
    return thresholds, gate


def print_scores(s: dict, train_s: float) -> None:
    print(f"\nA_m2v  macroF1={s['_macro_F1']}  neg_any_label_rate={s['_neg_any_label_rate']} "
          f"cuad_recall={s.get('_cuad_legal_recall')} train_s={round(train_s, 1)}")
    for l in LABELS:
        print(f"  {l:20s} P={s[l]['P']:.2f} R={s[l]['R']:.2f} F1={s[l]['F1']:.2f} n={s[l]['support']:4d} "
              f"th={s[l]['th']:.2f} {'PASS' if s[l]['gate'] else 'fail'}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m training.train")
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--version", required=True)
    ap.add_argument("--replace", action="store_true",
                    help="replace an earlier package of another version in <out>/package")
    args = ap.parse_args(argv)

    rng = np.random.default_rng(SEEDS["numpy"])
    train_all, test = load(args.data, "train"), load(args.data, "test")
    n0 = len(test)
    test = drop_near_dups(test, train_all)
    idx = rng.permutation(len(train_all))
    cut = int(0.85 * len(train_all))
    tr = [train_all[i] for i in idx[:cut]]
    dev = [train_all[i] for i in idx[cut:]]
    meta = {"train": len(tr), "dev": len(dev), "test": len(test), "test_dropped_near_dup": n0 - len(test),
            "train_label_counts": {l: int(multihot(train_all)[:, j].sum()) for j, l in enumerate(LABELS)},
            "train_neg": sum(not r["labels"] for r in train_all),
            "test_label_counts": {l: int(multihot(test)[:, j].sum()) for j, l in enumerate(LABELS)},
            "test_neg": sum(not r["labels"] for r in test)}
    print(json.dumps(meta, indent=1), flush=True)
    Xdev, Xte = [r["text"] for r in dev], [r["text"] for r in test]
    ydev, yte = multihot(dev), multihot(test)

    args.out.mkdir(parents=True, exist_ok=True)
    pipe, train_s = fit_raw(tr, dev, args.out / "raw")
    pa_dev = probs_in_label_order(pipe, Xdev)
    pa_te = probs_in_label_order(pipe, Xte)
    th_a = np.round(tune(pa_dev, ydev), 2)
    tuned = score(pa_te, yte, th_a, test)
    results = {"meta": meta, "seeds": SEEDS, "train_seconds": round(train_s, 1), "test_tuned": tuned,
               "test_at_0.5": score(pa_te, yte, np.full(len(LABELS), 0.5), test)}
    (args.out / "results.json").write_text(json.dumps(results, indent=1) + "\n")
    print_scores(tuned, train_s)

    thresholds, gate = label_maps(th_a, tuned)
    digest = build_model_package(
        args.out / "raw", args.out / "package", args.version, GATE_SET, min_agenscan=MIN_AGENSCAN,
        seeds=SEEDS, thresholds=thresholds, gate=gate, stale_rows=0, versions=library_versions(),
        chunk={"tokens": classifier.CHUNK_TOKENS, "max_chunks": classifier.MAX_CHUNKS,
               "max_chars": classifier.MAX_CHARS},
        replace_other_version=args.replace)
    print(f"\nmanifest sha256 {digest}")


if __name__ == "__main__":
    main()
