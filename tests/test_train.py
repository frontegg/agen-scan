"""train.label_maps: the gate state comes from score()'s gate result. Needs numpy (train.py imports it)."""
import importlib
import unittest

from agenscan.rules import CATEGORIES
from tests.needs import requires_numpy


@requires_numpy
class LabelMapsTest(unittest.TestCase):
    def test_a_label_that_fails_the_gate_is_written_not_covered(self):
        train = importlib.import_module("training.train")
        np = train.np
        n = len(CATEGORIES)
        ok, bad = CATEGORIES.index("source_code"), CATEGORIES.index("hr_data")
        cred = CATEGORIES.index("credentials")
        rows = [{"labels": ["source_code", "credentials"]}, {"labels": ["hr_data"]}, {"labels": []}, {"labels": []}]
        y = np.zeros((4, n), dtype=int)
        y[0, ok] = y[0, cred] = y[1, bad] = 1
        probs = np.zeros((4, n))
        probs[0, ok] = probs[0, cred] = 0.9  # P 1.0, R 1.0 → passes
        probs[2, bad] = probs[3, bad] = 0.9  # two false alarms, the positive missed → fails
        th = np.full(n, 0.5)
        s = train.score(probs, y, th, rows)
        self.assertTrue(s["source_code"]["gate"])
        self.assertTrue(s["credentials"]["gate"])
        self.assertFalse(s["hr_data"]["gate"])
        thresholds, gate = train.label_maps(th, s)
        self.assertEqual(gate["source_code"]["gate"], "covered")
        self.assertEqual(thresholds["source_code"]["threshold"], 0.5)
        self.assertEqual(gate["hr_data"]["gate"], "not_covered")
        self.assertIsNone(thresholds["hr_data"]["threshold"])
        self.assertEqual(gate["credentials"]["gate"], "not_covered")  # never covered, even when it passes
        self.assertIsNone(thresholds["credentials"]["threshold"])

if __name__ == "__main__":
    unittest.main()
