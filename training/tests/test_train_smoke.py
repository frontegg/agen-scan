"""Box-only: train one epoch on 40 synthetic rows; the folder must pass build_model_package.

Run with the training venv: python3 -m unittest training.tests.test_train_smoke
Skips when model2vec is not importable.
"""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HAVE_MODEL2VEC = importlib.util.find_spec("model2vec") is not None and importlib.util.find_spec("torch") is not None


@unittest.skipUnless(HAVE_MODEL2VEC, "model2vec or torch is not installed (training box only)")
class TrainSmoke(unittest.TestCase):
    def test_one_epoch_on_40_rows_builds_a_package(self):
        from agenscan.rules import CATEGORIES
        from training import train
        from training.build_model_package import build_model_package

        rows = []
        for i in range(40):
            label = CATEGORIES[i % len(CATEGORIES)]
            rows.append({"text": f"invented message {i} about {label.replace('_', ' ')} item {i * 7}",
                         "labels": [label] if i % 7 else []})
        with tempfile.TemporaryDirectory() as tmp:
            raw, package = Path(tmp) / "raw", Path(tmp) / "package"
            pipe, _ = train.fit_raw(rows[:32], rows[32:], raw, max_epochs=1)
            probs = train.probs_in_label_order(pipe, [r["text"] for r in rows[32:]])
            self.assertEqual(probs.shape, (8, len(CATEGORIES)))
            y = train.multihot(rows[32:])
            th = train.np.full(len(CATEGORIES), 0.5)
            thresholds, gate = train.label_maps(th, train.score(probs, y, th, rows[32:]))
            digest = build_model_package(
                raw, package, "0.0.0smoke", "synthetic", min_agenscan=train.MIN_AGENSCAN, seeds=train.SEEDS,
                thresholds=thresholds, gate=gate, versions=train.library_versions())
            self.assertEqual(len(digest), 64)
            manifest = json.loads((package / "MANIFEST.json").read_text())
            self.assertEqual(manifest["categories"], list(CATEGORIES))
            self.assertEqual(len(list(package.iterdir())), 8)


if __name__ == "__main__":
    unittest.main()
