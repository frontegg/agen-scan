"""The gate maths (stdlib only): tune, recall, precision, false alarm, Wilson interval and state."""
import unittest

from training import gate


def _rows(pairs):
    return [{"score": s, "gold": g} for s, g in pairs]


MODEL = {"weights_sha256": "a" * 64, "chunk": {"tokens": 512, "max_chunks": 8, "max_chars": 32768}}


def _gate_rows(items, label="hr_data", model=MODEL):
    """(score, gold, kinds) -> the per-label rows of `evaluate gate`; flagged kinds were drawn by `model`."""
    return [{"label": label, "score": s, "gold": g, "kinds": list(k),
             "provenance": {kind: [model] for kind in k if kind.startswith("flagged:")}} for s, g, k in items]


class TuneTest(unittest.TestCase):
    def test_tune_prefers_recall_at_precision_floor(self):
        # 10 positives. Up to 0.35: recall 10/10, precision at most 10/12 (< 0.85).
        # From 0.36 to 0.60: recall 9/10, precision 9/10. From 0.61 to 0.90: the same recall, precision 1.0.
        rows = _rows([(0.9, True)] * 9 + [(0.35, True), (0.35, False), (0.6, False)] + [(0.32, False)] * 3
                     + [(0.1, False)] * 20)
        self.assertEqual(gate.tune(rows), 0.9)  # the highest threshold that keeps 9/10 recall and P >= 0.85

    def test_tune_tie_keeps_highest_threshold(self):
        # Recall 10/10 and precision 1.0 from 0.31 to 0.80: the highest of the tied thresholds wins.
        rows = _rows([(0.8, True)] * 10 + [(0.3, False)] * 10)
        self.assertEqual(gate.tune(rows), 0.8)
        # A higher threshold with lower recall does not win.
        rows += _rows([(0.5, True)])
        self.assertEqual(gate.tune(rows), 0.5)

    def test_tune_falls_back_to_best_f1(self):
        # Precision never reaches 0.85: each positive comes with a negative at the same score.
        rows = _rows([(0.7, True), (0.7, False)] * 6 + [(0.4, True), (0.4, False)] * 4 + [(0.2, False)] * 10)
        best = max((gate.f1(rows, t), -t) for t in gate.GRID)
        self.assertEqual(gate.tune(rows), -best[1])
        self.assertEqual(gate.tune(rows), 0.21)
        self.assertLess(gate.precision_at(rows, gate.tune(rows)), 0.85)

    def test_tune_needs_min_positives(self):
        rows = _rows([(0.9, True)] * 9 + [(0.1, False)] * 30)
        self.assertIsNone(gate.tune(rows))
        self.assertEqual(gate.tune(rows + _rows([(0.9, True)])), 0.9)

    def test_tune_result_has_two_decimals(self):
        rows = _rows([(0.8123, True)] * 12 + [(0.2, False)] * 12)
        t = gate.tune(rows)
        self.assertEqual(t, round(t, 2))
        self.assertEqual(gate.GRID[0], 0.05)
        self.assertEqual(gate.GRID[-1], 0.95)
        self.assertEqual(len(gate.GRID), 91)


class MeasureTest(unittest.TestCase):
    def test_recall_uses_recall_and_random_rows_only(self):
        rows = _gate_rows([(0.9, True, ["recall"]), (0.2, True, ["random"]), (0.1, False, ["recall"]),
                           (0.9, True, ["flagged:hr_data@0.41"]), (0.1, True, ["flagged:hr_data@0.41"])])
        self.assertEqual(gate.recall(rows, 0.41), (0.5, 2))
        both = _gate_rows([(0.1, True, ["recall", "flagged:hr_data@0.41"])])
        self.assertEqual(gate.recall(both, 0.41), (0.0, 1))

    def test_precision_uses_matching_flagged_rows_only(self):
        rows = _gate_rows([(0.9, True, ["flagged:hr_data@0.41"]), (0.5, False, ["flagged:hr_data@0.41"]),
                           (0.9, True, ["flagged:hr_data@0.30"]), (0.9, True, ["flagged:hr_data@0.30"]),
                           (0.9, True, ["recall"]), (0.9, True, ["flagged:health_data@0.41"])])
        self.assertEqual(gate.precision(rows, 0.41, MODEL), (0.5, 2))
        self.assertEqual(gate.precision(rows, 0.3, MODEL), (1.0, 2))
        self.assertEqual(gate.other_flagged(rows, 0.41), 2)
        self.assertEqual(gate.precision(_gate_rows([(0.9, True, ["recall"])]), 0.41, MODEL), (None, 0))

    def test_precision_uses_rows_drawn_by_this_model_only(self):
        kind = ["flagged:hr_data@0.41"]
        other_weights = dict(MODEL, weights_sha256="b" * 64)
        other_chunk = dict(MODEL, chunk=dict(MODEL["chunk"], max_chunks=4))
        rows = (_gate_rows([(0.9, True, kind)])                                  # this model: used
                + _gate_rows([(0.9, False, kind)], model=other_weights)          # other weights: not used
                + _gate_rows([(0.9, False, kind)], model=other_chunk)            # other chunk: not used
                + [{"label": "hr_data", "score": 0.9, "gold": False, "kinds": kind}])  # no provenance: not used
        self.assertEqual(gate.precision(rows, 0.41, MODEL), (1.0, 1))
        self.assertEqual(gate.other_model_flagged(rows, 0.41, MODEL), 3)
        self.assertEqual(gate.precision(rows, 0.41, other_weights), (0.0, 1))
        both = _gate_rows([(0.9, True, kind)])
        both[0]["provenance"][kind[0]].append(other_weights)          # drawn by both models: used by each
        self.assertEqual(gate.precision(both, 0.41, MODEL), (1.0, 1))
        self.assertEqual(gate.precision(both, 0.41, other_weights), (1.0, 1))
        self.assertEqual(gate.flagged_kind("hr_data", 0.4), "flagged:hr_data@0.40")

    def test_false_alarm_uses_random_rows(self):
        rows = _gate_rows([(0.9, False, ["random"]), (0.1, False, ["random"]), (0.2, False, ["random"]),
                           (0.3, False, ["random"]),
                           (0.9, True, ["random"]),          # a gold positive is not a false alarm
                           (0.9, False, ["recall"]),         # not a random row
                           (0.9, False, ["flagged:hr_data@0.41"])])
        self.assertEqual(gate.false_alarm(rows, 0.41), (0.25, 4))
        self.assertEqual(gate.false_alarm([], 0.41), (None, 0))

    def test_wilson_interval(self):
        low, high = gate.wilson(8, 10)
        self.assertAlmostEqual(low, 0.4902, places=4)
        self.assertAlmostEqual(high, 0.9433, places=4)
        low, high = gate.wilson(0, 20)
        self.assertEqual(low, 0.0)
        self.assertAlmostEqual(high, 0.1611, places=4)
        low, high = gate.wilson(20, 20)
        self.assertAlmostEqual(low, 0.8389, places=4)
        self.assertAlmostEqual(high, 1.0, places=12)
        self.assertEqual(gate.wilson(0, 0), (None, None))

    def test_state_floors_and_minimum_counts(self):
        self.assertEqual(gate.state(0.81, 0.59, 25, 25), "not_covered")
        self.assertEqual(gate.state(0.79, 0.61, 25, 25), "not_covered")
        self.assertEqual(gate.state(0.80, 0.60, 25, 25), "covered")
        self.assertEqual(gate.state(16 / 20, 12 / 20, 20, 20), "covered")
        self.assertEqual(gate.state(0.9, 0.9, 10, 25), "not_covered")
        self.assertEqual(gate.state(0.9, 0.9, 25, 10), "not_covered")
        self.assertEqual(gate.state(None, 0.9, 25, 0), "not_covered")


if __name__ == "__main__":
    unittest.main()
