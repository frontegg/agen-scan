"""The release gate maths (stdlib only): threshold tuning, recall, precision, false alarm and the gate state.

Tune rows are `{"score", "gold"}`. Gate rows are `{"label", "score", "gold", "kinds", "provenance"}`, one per
reviewed conversation, for one label: `score` is the conversation max (max rule), `gold` is True when the label is
in the row's `labels`, `kinds` are the row kinds (`recall`, `random`, `flagged:<label>@<threshold>`), and
`provenance` maps each flagged kind to the list of models whose queue drew the row (each `{"weights_sha256",
"chunk"}`, as in thresholds.json).
A label fires when `score >= threshold`.
"""
from __future__ import annotations

import math

# The threshold grid: 0.05 to 0.95, step 0.01.
GRID = tuple(round(0.05 + i / 100, 2) for i in range(91))
RECALL_KINDS = frozenset({"recall", "random"})


def _counts(rows, threshold: float) -> tuple[int, int, int]:
    """(true positives, false positives, positives)."""
    tp = fp = pos = 0
    for row in rows:
        fired = row["score"] >= threshold
        pos += bool(row["gold"])
        tp += fired and bool(row["gold"])
        fp += fired and not row["gold"]
    return tp, fp, pos


def precision_at(rows, threshold: float) -> float:
    """Precision of tune rows at `threshold`; 0.0 when nothing fires."""
    tp, fp, _ = _counts(rows, threshold)
    return tp / (tp + fp) if tp + fp else 0.0


def f1(rows, threshold: float) -> float:
    tp, fp, pos = _counts(rows, threshold)
    if not tp:  # also covers no positive at all
        return 0.0
    p, r = tp / (tp + fp), tp / pos
    return 2 * p * r / (p + r)


def tune(rows, min_precision: float = 0.85, min_pos: int = 10) -> float | None:
    """The highest-recall threshold with precision >= `min_precision`, else the best-F1 threshold.

    Fewer than `min_pos` gold positives → None. When thresholds tie on recall above the precision floor,
    the highest one wins: it gives the same recall with fewer flags. (`training/train.py` keeps the lowest
    for the rc1 thresholds; the frozen thresholds come from here.) On an F1 tie the lowest stays.
    """
    rows = list(rows)
    if sum(bool(r["gold"]) for r in rows) < min_pos:
        return None
    best = best_f1 = None
    for t in GRID:
        tp, fp, pos = _counts(rows, t)
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / pos if pos else 0.0
        if p >= min_precision and (best is None or r >= best[1]):  # GRID ascends: a tie takes the higher t
            best = (t, r)
        score = f1(rows, t)
        if best_f1 is None or score > best_f1[1]:
            best_f1 = (t, score)
    return round(best[0] if best is not None else best_f1[0], 2)


def flagged_kind(label: str, threshold: float) -> str:
    """The row kind of a conversation that `evaluate queue` drew for `label` at `threshold`."""
    return f"flagged:{label}@{threshold:.2f}"


def recall_positives(rows) -> list:
    """Gold positives from recall and random rows. A row that is only flagged counts for precision only."""
    return [r for r in rows if r["gold"] and RECALL_KINDS & set(r["kinds"])]


def recall(rows, threshold: float) -> tuple[float | None, int]:
    """(recall, gold positives) over recall and random rows; recall is None when there is no positive."""
    pos = recall_positives(rows)
    if not pos:
        return None, 0
    return sum(r["score"] >= threshold for r in pos) / len(pos), len(pos)


def model_id(model) -> dict:
    """The provenance of a flagged row: the weights_sha256 and chunk of the model that drew it."""
    return {"weights_sha256": model["weights_sha256"], "chunk": model["chunk"]}


def _drawn_by(row, kind: str, model) -> bool:
    """Did the queue of `model` draw this row for `kind`?"""
    return model_id(model) in ((row.get("provenance") or {}).get(kind) or [])


def precision(rows, threshold: float, model) -> tuple[float | None, int]:
    """(precision, flagged rows) over the rows that `model` flagged for their label at exactly `threshold`.

    Flagged rows at another threshold (`other_flagged`) or from another model, or with no provenance
    (`other_model_flagged`), are not used. Precision is None when there is no matching row.
    """
    flagged = [r for r in rows if flagged_kind(r["label"], threshold) in r["kinds"]
               and _drawn_by(r, flagged_kind(r["label"], threshold), model)]
    if not flagged:
        return None, 0
    return sum(bool(r["gold"]) for r in flagged) / len(flagged), len(flagged)


def other_flagged(rows, threshold: float) -> int:
    """Rows flagged for their label at a threshold other than `threshold` (refused by the gate)."""
    count = 0
    for r in rows:
        prefix, want = f"flagged:{r['label']}@", flagged_kind(r["label"], threshold)
        count += any(k.startswith(prefix) and k != want for k in r["kinds"])
    return count


def other_model_flagged(rows, threshold: float, model) -> int:
    """Rows flagged for their label at `threshold` by another model, or with no provenance (refused by the gate)."""
    return sum(flagged_kind(r["label"], threshold) in r["kinds"]
               and not _drawn_by(r, flagged_kind(r["label"], threshold), model) for r in rows)


def false_alarm(rows, threshold: float) -> tuple[float | None, int]:
    """(share that fires, n) over the random rows that are not gold positives for the label."""
    negatives = [r for r in rows if "random" in r["kinds"] and not r["gold"]]
    if not negatives:
        return None, 0
    return sum(r["score"] >= threshold for r in negatives) / len(negatives), len(negatives)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float | None, float | None]:
    """The Wilson score interval of k successes in n trials; (None, None) when n is 0."""
    if n == 0:
        return None, None
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, center - margin), min(1.0, center + margin)


def state(precision: float | None, recall: float | None, n_pos: int, n_flagged: int,
          p_min: float = 0.80, r_min: float = 0.60, n_min: int = 20) -> str:
    """`covered` when precision >= p_min, recall >= r_min, and both counts are >= n_min."""
    if precision is None or recall is None or n_pos < n_min or n_flagged < n_min:
        return "not_covered"
    return "covered" if precision >= p_min and recall >= r_min else "not_covered"
