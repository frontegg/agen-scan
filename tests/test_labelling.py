import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agenscan.readers import claude_export
from agenscan.remediation import CATEGORY_TITLES
from agenscan.rules import CATEGORIES
from tests import fixtures as fx
from training import gate, guard, label_cli, label_queue, labels

TRAINING = Path(__file__).resolve().parent.parent / "training"


def _convs():
    with tempfile.TemporaryDirectory() as tmp:
        records, _ = claude_export.read(fx.claude_export(tmp))
        return label_queue.conversations(records)


def _row(cid, text, kinds=("recall",)):
    return {"source": "claude_export", "conversation_id": cid, "text_sha256": labels.text_sha256([text]),
            "kinds": list(kinds), "found_by": ["keyword:strategy_mna"], "messages": [text]}


def _stored(cid, label_list, split):
    return {"source": "claude_export", "conversation_id": cid, "text_sha256": "x", "labels": label_list,
            "reviewed": True, "kinds": ["recall"], "found_by": [], "split": split}


def _run_cli(queue, path, keys):
    out = io.StringIO()
    count = label_cli.run(queue, path, input=io.StringIO(keys), output=out)
    return count, out.getvalue()


def _ids_with_split(split, n, prefix="id"):
    found, i = [], 0
    while len(found) < n:
        cid = f"{prefix}{i}"
        if labels.split_of("claude_export", cid) == split:
            found.append(cid)
        i += 1
    return found


class CategoriesTest(unittest.TestCase):
    def test_category_titles_match_categories(self):
        self.assertEqual(set(CATEGORY_TITLES), set(CATEGORIES))

    def test_categories_json_matches_categories(self):
        doc = json.loads((TRAINING / "categories.json").read_text())
        self.assertEqual(set(doc["categories"]), set(CATEGORIES))
        for entry in doc["categories"].values():
            self.assertTrue(entry["includes"] and entry["excludes"])
        for row in doc["overlap"]:
            self.assertLessEqual(set(row["labels"]), set(CATEGORIES))


class QueueTest(unittest.TestCase):
    def test_queue_is_deterministic(self):
        convs = _convs()
        self.assertEqual(label_queue.build_queue(convs), label_queue.build_queue(convs))

    def test_queue_reasons(self):
        rows = {r["conversation_id"]: r for r in label_queue.build_queue(_convs())}
        self.assertIn("keyword:strategy_mna", rows["c2"]["found_by"])
        self.assertIn("rule:credentials", rows["c1"]["found_by"])
        self.assertIn("recall", rows["c2"]["kinds"])

    def test_keywords_match_whole_words(self):
        def found(text):
            rows = label_queue.build_queue({("claude_export", "k"): [text]}, random_n=0)
            return rows[0]["found_by"] if rows else []
        for text in ("the agenda and the dashboard", "a standard ideal"):
            self.assertEqual(found(text), [])
        self.assertIn("keyword:legal_contracts", found("Please sign the NDA today"))
        self.assertIn("keyword:strategy_mna", found("Prepare the board meeting"))
        self.assertIn("keyword:strategy_mna", found("two Boards met"))

    def test_rule_hits_are_drawn_before_keyword_hits(self):
        convs = {("claude_export", f"w{i}"): ["please add the email address"] for i in range(8)}
        convs[("claude_export", "r1")] = ["id 123-45-6789"]
        convs[("claude_export", "r2")] = ["id 234-56-7890"]
        rows = label_queue.build_queue(convs, per_category=2, random_n=0)
        self.assertEqual(sorted(r["conversation_id"] for r in rows), ["r1", "r2"])

    def test_queue_follows_labelling_order(self):
        convs = {("claude_export", "a"): ["our salary review"], ("claude_export", "b"): ["the acquisition plan"]}
        order = [r["conversation_id"] for r in label_queue.build_queue(convs, random_n=0)]
        self.assertEqual(order, ["b", "a"])  # strategy_mna comes before hr_data

    def test_split_is_exact_and_balanced(self):
        digest = hashlib.sha256(b"claude_export/c1").digest()[0]
        self.assertEqual(labels.split_of("claude_export", "c1"), "tune" if digest % 2 == 0 else "test")
        tune = sum(labels.split_of("claude_export", f"id{i}") == "tune" for i in range(1000))
        self.assertTrue(0.45 <= tune / 1000 <= 0.55)

    def test_text_hash_is_reader_order(self):
        self.assertNotEqual(labels.text_sha256(["a", "b"]), labels.text_sha256(["b", "a"]))
        convs = _convs()
        for row in label_queue.build_queue(convs):
            self.assertEqual(row["text_sha256"],
                             labels.text_sha256(convs[(row["source"], row["conversation_id"])]))


class GuardTest(unittest.TestCase):
    def test_refuses_paths_under_guard_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sanbox = base / "Users/a/sanbox"
            frontegg = sanbox / "frontegg"
            for sub in ("agen-ai-risk-scan", "PRDs", "agen-scan-wt"):
                (frontegg / sub).mkdir(parents=True)
            demo = base / "Users/a/agen-demo"
            demo.mkdir()
            (demo / "link").symlink_to(frontegg / "PRDs")
            root = guard.guard_root(frontegg / "agen-ai-risk-scan", base=base)
            self.assertEqual(root, Path(os.path.realpath(sanbox)))
            for bad in (frontegg / "PRDs/x.jsonl", frontegg / "agen-scan-wt/labels.jsonl", demo / "link/x.jsonl"):
                err = io.StringIO()
                with self.assertRaises(SystemExit) as ctx, contextlib.redirect_stderr(err):
                    guard.refuse_synced_path(str(bad), root=root)
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn(f"error: {bad} is inside {root}, which syncs to other machines.", err.getvalue())
            upper = base / "Users/a/SANBOX/frontegg/PRDs/x.jsonl"
            if upper.parent.exists():  # the temp volume ignores case
                with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                    guard.refuse_synced_path(str(upper), root=root)
            guard.refuse_synced_path(str(demo / "labels.jsonl"), root=root)
            # A worktree gives the same root.
            worktree = frontegg / "agen-scan-wt/FR-1-x"
            worktree.mkdir()
            self.assertEqual(guard.guard_root(worktree, base=base), root)


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "labels.jsonl")

    def test_cli_labels_pages_and_resumes(self):
        text = "x" * 9000
        queue = [_row("big", text)]
        count, out = _run_cli(queue, self.path, "n\n8\n\nq\n")
        self.assertEqual(count, 1)
        self.assertIn("[page 2/3]", out)
        rows = labels.load(self.path)
        self.assertEqual(len(rows), 1)
        row = rows[("claude_export", "big")]
        self.assertEqual(row["labels"], ["strategy_mna"])
        self.assertEqual(row["split"], labels.split_of("claude_export", "big"))
        self.assertEqual(row["text_sha256"], labels.text_sha256([text]))
        self.assertTrue(row["reviewed"])
        count, out = _run_cli(queue, self.path, "q\n")
        self.assertEqual(count, 0)
        self.assertNotIn("[page", out)

    def test_cli_merges_flagged_kind(self):
        queue = [_row("a", "hello")]
        _run_cli(queue, self.path, "\n")
        flagged = _row("a", "hello", kinds=["flagged:hr_data@0.41"])
        count, out = _run_cli([flagged], self.path, "q\n")
        self.assertEqual(count, 0)
        self.assertNotIn("[page", out)
        self.assertEqual(labels.load(self.path)[("claude_export", "a")]["kinds"],
                         ["recall", "flagged:hr_data@0.41"])
        changed = _row("a", "hello again", kinds=["flagged:hr_data@0.41"])
        count, out = _run_cli([changed], self.path, "6\n\n")
        self.assertEqual(count, 1)
        row = labels.load(self.path)[("claude_export", "a")]
        self.assertEqual(row["labels"], ["hr_data"])
        self.assertEqual(row["text_sha256"], labels.text_sha256(["hello again"]))
        self.assertEqual(row["kinds"], ["flagged:hr_data@0.41"])

    def test_cli_keeps_the_provenance_of_flagged_kinds(self):
        model_a = {"weights_sha256": "a" * 64, "chunk": {"tokens": 512, "max_chunks": 8, "max_chars": 32768}}
        model_b = dict(model_a, weights_sha256="b" * 64)
        new = dict(_row("a", "hello", kinds=["flagged:hr_data@0.41"]),
                   provenance={"flagged:hr_data@0.41": [model_a]})
        self.assertEqual(_run_cli([new], self.path, "\n")[0], 1)
        self.assertEqual(labels.load(self.path)[("claude_export", "a")]["provenance"],
                         {"flagged:hr_data@0.41": [model_a]})
        # Already labelled: another queue adds its model to each kind; it never removes one.
        again = dict(_row("a", "hello", kinds=["flagged:hr_data@0.41", "flagged:hr_data@0.50"]),
                     provenance={"flagged:hr_data@0.41": [model_b], "flagged:hr_data@0.50": [model_b]})
        want = {"flagged:hr_data@0.41": [model_a, model_b], "flagged:hr_data@0.50": [model_b]}
        for _ in range(2):  # the same queue again adds nothing
            self.assertEqual(_run_cli([again], self.path, "q\n")[0], 0)
            self.assertEqual(labels.load(self.path)[("claude_export", "a")]["provenance"], want)
        # A queue row without provenance (a recall row) keeps what is stored.
        self.assertEqual(_run_cli([_row("a", "hello")], self.path, "q\n")[0], 0)
        self.assertEqual(labels.load(self.path)[("claude_export", "a")]["provenance"], want)

    def test_overlapping_queues_of_two_models_keep_each_gate(self):
        kind = "flagged:hr_data@0.41"
        model_a = {"weights_sha256": "a" * 64, "chunk": {"tokens": 512, "max_chunks": 8, "max_chars": 32768}}
        model_b = dict(model_a, weights_sha256="b" * 64)

        def queue(model, *ids):
            return [dict(_row(cid, f"text {cid}", kinds=[kind]), provenance={kind: [model]}) for cid in ids]

        def precision(model):
            rows = [{"label": "hr_data", "score": 0.9, "gold": "hr_data" in r["labels"], "kinds": r["kinds"],
                     "provenance": r.get("provenance", {})} for r in labels.load(self.path).values()]
            return gate.precision(rows, 0.41, model)
        _run_cli(queue(model_a, "a", "b"), self.path, "6\n\n" + "\n")   # a: hr_data, b: no label
        before = precision(model_a)
        self.assertEqual(before, (0.5, 2))
        _run_cli(queue(model_b, "b", "c", "d"), self.path, "6\n\n" * 2)  # b is not asked again
        self.assertEqual(precision(model_a), before)
        self.assertEqual(precision(model_b), (2 / 3, 3))

    def test_cli_shows_positives_per_split(self):
        rows = {}
        for cid in _ids_with_split("tune", 3, "t"):
            rows[("claude_export", cid)] = _stored(cid, ["hr_data"], "tune")
        for cid in _ids_with_split("test", 21, "s"):
            rows[("claude_export", cid)] = _stored(cid, ["hr_data"], "test")
        labels.save(self.path, rows)
        _, out = _run_cli([_row("new", "hello")], self.path, "q\n")
        self.assertIn("hr_data 3/21", out)
        self.assertNotIn("hr_data 3/21 ready", out)

    def test_cli_marks_label_ready(self):
        rows = {}
        for split, n in (("tune", 10), ("test", 20)):
            for cid in _ids_with_split(split, n, split):
                rows[("claude_export", cid)] = _stored(cid, ["hr_data"], split)
        labels.save(self.path, rows)
        _, out = _run_cli([_row("new", "hello")], self.path, "q\n")
        self.assertIn("hr_data 10/20 ready", out)

    def test_cli_strips_terminal_escapes(self):
        queue = [_row("e", "a\x1b]52;c;ZXZpbA==\x07b\x1b[31mc\x85d")]
        queue[0]["conversation_id"] = "id\x1b]52;c;ZXZpbA==\x07\x1b[2Jz"
        queue[0]["found_by"] = ["rule:\x1b[31mred"]
        _, out = _run_cli(queue, self.path, "q\n")
        self.assertIn("claude_export/idz  found by: rule:red", out)
        self.assertIn("abcd", out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x85", out)
        self.assertNotIn("ZXZpbA", out)

    def test_cli_has_no_credentials_key(self):
        _, out = _run_cli([_row("a", "hello")], self.path, "q\n")
        legend = out.split("\n[page 1/1]\n")[1]
        self.assertNotIn("credentials", legend)
        self.assertIn("9 security_internals", legend)


class MainGuardTest(unittest.TestCase):
    """main() of each tool refuses an output path inside the guard root and writes nothing."""

    def _refused(self, call):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sanbox"
            root.mkdir()
            target = root / "out.jsonl"
            with mock.patch.object(guard, "_default_root", return_value=root), \
                    self.assertRaises(SystemExit) as ctx, contextlib.redirect_stderr(io.StringIO()):
                call(str(target), tmp)
            self.assertEqual(ctx.exception.code, 2)
            self.assertFalse(target.exists())
            self.assertFalse(Path(str(target) + ".tmp").exists())

    def test_queue_main_refuses_guarded_output(self):
        self._refused(lambda out, tmp: label_queue.main(["--claude-export", tmp, "--out", out]))

    def test_cli_main_refuses_guarded_output(self):
        def call(out, tmp):
            queue = os.path.join(tmp, "queue.jsonl")
            Path(queue).write_text(json.dumps(_row("a", "hello")) + "\n")
            label_cli.main([queue, out])
        self._refused(call)


if __name__ == "__main__":
    unittest.main()
