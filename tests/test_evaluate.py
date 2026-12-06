"""`python -m training.evaluate` and `python -m training.golden` on the fixture model and synthetic exports.

Fixture scores for hr_data (see tests/model_fixture.py): "salary" 0.9991, "salary client client" 0.5906,
"salary client client client" 0.2306, "hello" 0.0067. No real data is used.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from agenscan import classifier
from agenscan.rules import CATEGORIES
from tests import model_fixture as mf
from tests.needs import requires_numpy
from training import evaluate, golden, guard, label_cli, labels
from training.build_model_package import build_model_package

REPO = Path(__file__).resolve().parent.parent
POS, MID, LOW, NEG = "salary", "salary client client", "salary client client client", "hello"
GOLDEN_TEXTS = ["acquisition board hello", "salary client codes", "password", "hello client client salary",
                "board " * 700]
FAKE_HEAD = "c0ffee" + "0" * 34
HR = CATEGORIES.index("hr_data")


def _write_json(path, doc) -> None:
    Path(path).write_bytes((json.dumps(doc, indent=2) + "\n").encode("utf-8"))


def fake_repo(folder) -> Path:
    """A folder with a .git whose HEAD is FAKE_HEAD (a loose ref)."""
    repo = Path(folder)
    (repo / ".git/refs/heads").mkdir(parents=True)
    (repo / ".git/HEAD").write_bytes(b"ref: refs/heads/main\n")
    (repo / ".git/refs/heads/main").write_bytes(FAKE_HEAD.encode() + b"\n")
    return repo


def model_id(model_dir) -> dict:
    """The provenance of a flagged row drawn by the model in `model_dir`: weights_sha256 and chunk."""
    folder = Path(model_dir)
    weights = hashlib.sha256(b"".join((folder / n).read_bytes() for n in evaluate.WEIGHT_FILES)).hexdigest()
    return {"weights_sha256": weights, "chunk": json.loads((folder / "MANIFEST.json").read_bytes())["chunk"]}


class World:
    """A synthetic Claude export, its labels file and the paths of one evaluation run."""

    def __init__(self, tmp, model_dir, sha):
        self.tmp = Path(tmp)
        self.model_dir, self.sha = str(model_dir), sha
        self.convs: dict[str, list[str]] = {}
        self.rows: dict[tuple[str, str], dict] = {}
        self._next = 0
        self.export = str(self.tmp / "export.zip")
        self.labels = str(self.tmp / "labels.jsonl")
        self.out = self.tmp / "out"   # not made here: the first tune and gate make it
        self.thresholds = str(self.out / "thresholds.json")
        self.texts = self.tmp / "golden-texts.json"
        self.texts.write_bytes(json.dumps(GOLDEN_TEXTS).encode())
        self.repo = fake_repo(self.tmp / "repo")

    def add(self, split, n, texts, label_list=("hr_data",), kinds=("recall",), labelled=True,
            provenance=None) -> list[str]:
        """`provenance`: the model that drew the flagged kinds (default: the model of this world)."""
        drawn_by = model_id(self.model_dir) if provenance is None else provenance
        ids = []
        while len(ids) < n:
            cid = f"conv-{self._next:04d}"
            self._next += 1
            if labels.split_of("claude_export", cid) != split:
                continue
            ids.append(cid)
            self.convs[cid] = [texts] if isinstance(texts, str) else list(texts)
            if labelled:
                self.rows[("claude_export", cid)] = {
                    "source": "claude_export", "conversation_id": cid,
                    "text_sha256": labels.text_sha256(self.convs[cid]), "labels": list(label_list),
                    "reviewed": True, "kinds": list(kinds), "found_by": [], "split": split,
                    "provenance": {k: [drawn_by] for k in kinds if k.startswith("flagged:")}}
        return ids

    def write(self) -> "World":
        conversations = [{"uuid": cid, "name": "synthetic", "account": {"uuid": "u1"}, "chat_messages": [
            {"uuid": f"{cid}-m{i}", "sender": "human", "created_at": "2026-12-01T10:00:00Z", "text": text}
            for i, text in enumerate(texts)]} for cid, texts in self.convs.items()]
        with zipfile.ZipFile(self.export, "w") as zf:
            zf.writestr("data/users.json", json.dumps([{"uuid": "u1", "email_address": "u1@example.com"}]))
            zf.writestr("data/conversations.json", json.dumps(conversations))
        labels.save(self.labels, self.rows)
        return self

    def base(self, sub, *extra, pin=True):
        argv = [sub, "--claude-export", self.export, "--model-dir", self.model_dir]
        if pin:
            argv += ["--expect-sha256", self.sha]
        return argv + list(extra)

    def run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(golden, "TEXTS", self.texts), mock.patch.object(evaluate, "REPO", self.repo):
            try:
                code = evaluate.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def tune(self, *label_names, **kw):
        extra = ["--labels", self.labels, "--thresholds", self.thresholds]
        for name in label_names:
            extra += ["--label", name]
        return self.run(self.base("tune", *extra, **kw))

    def queue(self, label="hr_data", seed=11, per_label=50, out=None):
        out = out or str(self.tmp / "queue.jsonl")
        return self.run(self.base("queue", "--thresholds", self.thresholds, "--labels", self.labels, "--label", label,
                                  "--per-label", str(per_label), "--seed", str(seed), "--out", out))

    def gate(self, out=None):
        return self.run(self.base("gate", "--thresholds", self.thresholds, "--labels", self.labels,
                                  "--out", str(out or self.out)))

    def threshold_doc(self):
        return json.loads(Path(self.thresholds).read_bytes())

    def gate_doc(self, out=None):
        return json.loads(((Path(out) if out else self.out) / "gate.json").read_bytes())


def ready_world(w: World) -> World:
    """10 tune positives (5 at 0.9991, 5 at 0.5906) and 10 tune negatives at 0.2306 → threshold 0.59 (the highest of the tied thresholds)."""
    w.add("tune", 5, POS)
    w.add("tune", 5, MID)
    w.add("tune", 10, LOW, label_list=())
    return w


class _ModelCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._model_tmp = tempfile.TemporaryDirectory()
        cls.model_dir = Path(cls._model_tmp.name) / "model"
        cls.sha = mf.make_model(cls.model_dir)

    @classmethod
    def tearDownClass(cls):
        cls._model_tmp.cleanup()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.w = World(self._tmp.name, self.model_dir, self.sha)

    def ok(self, result):
        code, out, err = result
        self.assertEqual(code, 0, msg=f"stdout:\n{out}\nstderr:\n{err}")
        return out


@requires_numpy
class TuneTest(_ModelCase):
    def test_tune_with_few_positives_leaves_label_open(self):
        w = self.w
        w.add("tune", 9, POS)
        w.add("tune", 10, LOW, label_list=())
        w.add("test", 5, POS)
        out = self.ok(w.write().tune("hr_data"))
        self.assertIn("hr_data: not ready: 9 tune positives", out.splitlines())
        self.assertEqual(w.threshold_doc()["thresholds"]["hr_data"],
                         {"threshold": None, "frozen_at": None, "tune_n": None})
        code, _, err = w.queue()
        self.assertEqual(code, 2)
        self.assertIn("hr_data has no threshold", err)
        w.add("tune", 1, POS)
        out = self.ok(w.write().tune("hr_data"))
        row = w.threshold_doc()["thresholds"]["hr_data"]
        self.assertEqual(row["threshold"], 0.95)   # every positive is at 0.9991: the top of the grid
        self.assertEqual(row["tune_n"], 20)
        self.assertRegex(row["frozen_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_thresholds_file_starts_with_ten_null_labels(self):
        self.ok(ready_world(self.w).write().tune("hr_data"))
        doc = self.w.threshold_doc()
        self.assertEqual(list(doc["thresholds"]), list(CATEGORIES))
        for name, row in doc["thresholds"].items():
            if name != "hr_data":
                self.assertEqual(row, {"threshold": None, "frozen_at": None, "tune_n": None}, name)
        self.assertEqual(doc["thresholds"]["hr_data"]["threshold"], 0.59)
        self.assertEqual(doc["gate_set"], "hand-labelled")
        self.assertEqual(doc["weights_sha256"], mf.read_json(self.model_dir, "thresholds.json")["weights_sha256"])
        self.assertEqual(doc["chunk"], mf.read_json(self.model_dir, "MANIFEST.json")["chunk"])
        stored = golden.read(self.w.out / "golden.json")
        self.assertEqual(len(stored["scores"]), len(GOLDEN_TEXTS))

    def test_first_tune_refuses_existing_golden(self):
        w = ready_world(self.w).write()
        self.ok(w.tune("hr_data"))
        baseline = (w.out / "golden.json").read_bytes()
        typo = str(w.out / "threshold.json")
        Path(w.thresholds).unlink()
        for path in (w.thresholds, typo):
            w.thresholds = path
            code, out, err = w.tune("hr_data")
            self.assertEqual(code, 2)
            self.assertIn(f"error: {w.out / 'golden.json'} already exists, but {path} does not.", err)
            self.assertIn("is never overwritten", err)
            self.assertFalse(Path(path).exists())
            self.assertEqual((w.out / "golden.json").read_bytes(), baseline)

    def test_frozen_label_is_not_tuned_again(self):
        w = ready_world(self.w).write()
        self.ok(w.tune("hr_data"))
        before = Path(w.thresholds).read_bytes()
        w.add("tune", 10, NEG)  # more positives would move the threshold if it were tuned again
        code, _, err = w.write().tune("hr_data")
        self.assertEqual(code, 2)
        self.assertIn("error: hr_data is frozen at 0.59", err)
        self.assertEqual(Path(w.thresholds).read_bytes(), before)

    def test_tune_reads_only_tune_split(self):
        first = self.ok(ready_world(self.w).write().tune("hr_data"))
        t1 = self.w.threshold_doc()["thresholds"]["hr_data"]["threshold"]
        self.w.thresholds = str(self.w.tmp / "fresh" / "thresholds.json")   # a new folder: a new first tune
        self.w.add("test", 10, LOW)                    # positives at 0.2306 would pull the threshold down
        self.w.add("test", 10, MID, label_list=())     # negatives at 0.5906 would push it up
        second = self.ok(self.w.write().tune("hr_data"))
        self.assertEqual(self.w.threshold_doc()["thresholds"]["hr_data"]["threshold"], t1)
        self.assertEqual(self.w.threshold_doc()["thresholds"]["hr_data"]["tune_n"], 20)
        self.assertEqual(first, second)

    def test_tune_reports_vote_comparison(self):
        w = ready_world(self.w)
        w.add("tune", 2, [POS, NEG], label_list=())   # one strong chunk: the max fires, the vote does not
        out = self.ok(w.write().tune("hr_data", "strategy_mna"))
        line = [l for l in out.splitlines() if l.startswith("hr_data: ")]
        self.assertEqual(len(line), 1)
        self.assertRegex(line[0], r"^hr_data: F1 max \d\.\d\d \(threshold 0\.\d\d\), "
                                  r"2-chunk vote \d\.\d\d \(threshold 0\.\d\d\)$")
        self.assertIn("strategy_mna: not ready: 0 tune positives", out.splitlines())

    def test_tune_refuses_the_vote_when_a_message_cannot_be_tokenized(self):
        w = ready_world(self.w)
        real = evaluate._vote_scores

        def one_fails(clf, texts):
            scores, failed = real(clf, texts)
            return scores, failed + 1
        with mock.patch.object(evaluate, "_vote_scores", one_fails):
            out = self.ok(w.write().tune("hr_data"))
        lines = out.splitlines()
        self.assertIn("20 messages could not be tokenized", lines)
        line = [l for l in lines if l.startswith("hr_data: ")]
        self.assertEqual(len(line), 1)
        self.assertRegex(line[0], r"^hr_data: F1 max \d\.\d\d \(threshold 0\.\d\d\), vote F1: not computed$")
        self.assertIsNotNone(w.threshold_doc()["thresholds"]["hr_data"]["frozen_at"])  # the max path still tunes

    def test_credentials_is_never_tuned(self):
        w = self.w
        w.add("tune", 12, "password", label_list=("credentials",))
        w.add("tune", 12, NEG, label_list=())
        out = self.ok(w.write().tune("credentials"))
        self.assertIn("credentials: never tuned (the rules find credentials)", out.splitlines())
        self.assertEqual(w.threshold_doc()["thresholds"]["credentials"],
                         {"threshold": None, "frozen_at": None, "tune_n": None})


@requires_numpy
class GateTest(_ModelCase):
    def gate_world(self):
        """hr_data frozen at 0.59; 25 test positives that fire, each also flagged; 5 random negatives."""
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        self.pos = w.add("test", 25, POS, kinds=("recall", "flagged:hr_data@0.59"))
        w.add("test", 4, LOW, label_list=(), kinds=("random",))
        w.add("test", 1, MID, label_list=(), kinds=("random",))
        return w

    def test_gate_uses_test_split_only(self):
        w = self.gate_world()
        self.ok(w.write().gate())
        before = w.gate_doc()["categories"]["hr_data"]
        self.assertEqual((before["precision"], before["recall"], before["n_pos"], before["n_flagged"]),
                         (1.0, 1.0, 25, 25))
        self.assertEqual(before["false_alarm"], 0.2)
        self.assertEqual(before["gate"], "covered")
        w.add("tune", 10, LOW, kinds=("recall", "flagged:hr_data@0.59"))           # missed positives
        w.add("tune", 10, MID, label_list=(), kinds=("random", "flagged:hr_data@0.59"))  # false alarms
        self.ok(w.write().gate())
        self.assertEqual(w.gate_doc()["categories"]["hr_data"], before)

    def test_gate_writes_not_covered_for_null_threshold(self):
        w = self.gate_world()
        out = self.ok(w.write().gate())
        doc = w.gate_doc()
        self.assertEqual(list(doc["categories"]), list(CATEGORIES))
        for name in CATEGORIES:
            if name == "hr_data":
                continue
            row = doc["categories"][name]
            self.assertEqual(row["gate"], "not_covered", name)
            self.assertIsNone(row["precision"])
            self.assertIsNone(row["recall"])
        self.assertIn("strategy_mna: not_covered (no threshold), 0 test positives", out.splitlines())
        self.assertEqual(doc["seeds"], mf.SEEDS)
        self.assertEqual(doc["stale_rows"], 0)
        for key in ("weights_sha256", "gate_set", "chunk", "scored_with"):
            self.assertEqual(doc[key], w.threshold_doc()[key], key)

    def test_stale_label_rows_are_ignored_and_counted(self):
        w = self.gate_world()
        stale = w.add("test", 3, LOW, kinds=("recall",))   # would lower recall if they were used
        w.rows[("claude_export", stale[0])]["text_sha256"] = "0" * 64   # the text changed
        del w.convs[stale[1]]                                          # the conversation is gone
        w.write()
        self.ok(w.gate())
        doc = w.gate_doc()
        self.assertEqual(doc["stale_rows"], 2)
        self.assertEqual(doc["categories"]["hr_data"]["n_pos"], 26)   # 25 + the one fresh LOW row
        self.assertEqual(doc["categories"]["hr_data"]["recall"], round(25 / 26, 3))
        negative = next(k for k, r in w.rows.items() if r["split"] == "tune" and not r["labels"])
        w.rows[negative]["text_sha256"] = "0" * 64
        w.write()
        w.thresholds = str(w.tmp / "fresh" / "thresholds.json")   # a new folder: a new first tune
        out = self.ok(w.tune("hr_data"))
        self.assertIn("stale label rows dropped: 1", out.splitlines())
        self.assertEqual(w.threshold_doc()["thresholds"]["hr_data"]["tune_n"], 19)

    def test_gate_refuses_a_package_folder(self):
        w = self.gate_world()
        w.write()
        package = w.tmp / "package"
        package.mkdir()
        (package / "MANIFEST.json").write_bytes(b"{}")
        (package / "gate.json").write_bytes(b"old")
        code, _, err = w.gate(out=package)
        self.assertEqual(code, 2, msg=err)
        self.assertIn("MANIFEST.json", err)
        self.assertEqual((package / "gate.json").read_bytes(), b"old")

    def test_queue_rows_feed_label_cli_and_gate(self):
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        w.add("test", 25, POS)
        w.add("test", 5, LOW, label_list=(), kinds=("random",))
        queue = str(w.tmp / "queue.jsonl")
        self.ok(w.write().queue(out=queue))
        items = [json.loads(line) for line in Path(queue).read_text().splitlines()]
        self.assertEqual(len(items), 25)
        this_model = {"flagged:hr_data@0.59": [model_id(w.model_dir)]}
        self.assertEqual([i["provenance"] for i in items], [this_model] * 25)
        self.assertEqual(label_cli.run(items, w.labels, input=io.StringIO(""), output=io.StringIO()), 0)
        kept = [r for r in labels.load(w.labels).values() if "flagged:hr_data@0.59" in r["kinds"]]
        self.assertEqual([r["provenance"] for r in kept], [this_model] * 25)
        self.ok(w.gate())
        row = w.gate_doc()["categories"]["hr_data"]
        self.assertEqual((row["n_flagged"], row["precision"], row["gate"]), (25, 1.0, "covered"))

    def test_gate_uses_flagged_rows_of_this_model_only(self):
        w = self.gate_world()
        this = model_id(w.model_dir)
        for change in ({"weights_sha256": "0" * 64}, {"chunk": dict(this["chunk"], max_chunks=1)}):
            w.add("test", 5, MID, label_list=(), kinds=("flagged:hr_data@0.59",), provenance={**this, **change})
        old = w.add("test", 2, MID, label_list=(), kinds=("flagged:hr_data@0.59",))
        for cid in old:
            w.rows[("claude_export", cid)].pop("provenance")    # labelled before rows had provenance
        out = self.ok(w.write().gate())
        row = w.gate_doc()["categories"]["hr_data"]
        self.assertEqual((row["n_flagged"], row["precision"]), (25, 1.0))
        self.assertIn("hr_data: 12 flagged rows from another model are not used", out.splitlines())

    def test_outputs_build_a_package(self):
        w = self.gate_world()
        self.ok(w.write().gate())
        inputs = w.tmp / "inputs"
        inputs.mkdir()
        for name in ("thresholds.json", "gate.json", "golden.json"):
            (inputs / name).write_bytes((w.out / name).read_bytes())
        package = w.tmp / "package"
        sha = build_model_package(self.model_dir, package, "1.0.0", "hand-labelled", min_agenscan="1.0.0",
                                  seeds=mf.SEEDS, inputs_dir=inputs)
        clf = classifier.load_unpinned(package, expect_sha256=sha)
        self.assertEqual(clf.thresholds["hr_data"], 0.59)
        self.assertEqual(clf.gate["hr_data"]["gate"], "covered")
        self.assertIsNone(clf.thresholds["strategy_mna"])


@requires_numpy
class QueueTest(_ModelCase):
    def test_queue_is_seeded_and_test_split_only(self):
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        w.add("test", 30, POS, labelled=False)
        w.add("test", 5, LOW, labelled=False)       # does not fire at 0.59
        w.add("tune", 10, POS, labelled=False)      # fires, but is in the tune split
        w.write()
        paths = [str(w.tmp / f"q{i}.jsonl") for i in range(3)]
        for path, seed in zip(paths, (11, 11, 12)):
            out = self.ok(w.queue(seed=seed, per_label=5, out=path))
            self.assertIn("5 of 30 test conversations that fire hr_data at 0.59", out)
        a, b, c = (Path(p).read_bytes() for p in paths)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        for line in a.decode().splitlines():
            row = json.loads(line)
            self.assertEqual(labels.split_of(row["source"], row["conversation_id"]), "test")
            self.assertEqual(row["kinds"], ["flagged:hr_data@0.59"])
            self.assertEqual(row["messages"], [POS])

    def test_queue_refuses_unfrozen_or_synthetic_thresholds(self):
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        w.add("test", 5, POS, labelled=False)
        w.write()
        good = w.threshold_doc()
        queue = w.tmp / "queue.jsonl"
        # the fixture package thresholds.json: not frozen, gate_set synthetic
        cases = [str(Path(self.model_dir) / "thresholds.json")]
        unfrozen = json.loads(json.dumps(good))
        unfrozen["thresholds"]["hr_data"]["frozen_at"] = None
        synthetic = dict(good, gate_set="synthetic")
        for i, doc in enumerate((unfrozen, synthetic)):
            path = w.tmp / f"t{i}" / "thresholds.json"
            path.parent.mkdir()
            _write_json(path, doc)
            cases.append(str(path))
        for path in cases:
            w.thresholds = path
            code, _, err = w.queue(out=str(queue))
            self.assertEqual(code, 2, msg=f"{path}: {err}")
            self.assertIn("tune", err)
            self.assertFalse(queue.exists())

    def test_queue_orders_messages_by_label_score(self):
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        texts = [NEG, LOW, POS, MID]
        (cid,) = w.add("test", 1, texts, labelled=False)
        path = str(w.tmp / "q.jsonl")
        self.ok(w.write().queue(out=path))
        (row,) = [json.loads(line) for line in Path(path).read_text().splitlines()]
        self.assertEqual(row["conversation_id"], cid)
        self.assertEqual(row["messages"], [POS, MID, LOW, NEG])
        self.assertEqual(row["text_sha256"], labels.text_sha256(texts))   # reader order, not display order


@requires_numpy
class ModelCheckTest(_ModelCase):
    def test_wrong_model_copy_is_refused(self):
        w = ready_world(self.w).write()
        w.sha = "0" * 64
        for result in (w.run(w.base("measure")), w.tune("hr_data")):
            code, _, err = result
            self.assertEqual(code, 2)
            self.assertIn(f"expected {'0' * 64}", err)
        self.assertFalse(Path(w.thresholds).exists())

    def test_thresholds_for_other_weights_are_refused(self):
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        good = w.threshold_doc()
        for key, value in (("weights_sha256", "f" * 64), ("chunk", dict(good["chunk"], max_chunks=4))):
            _write_json(w.thresholds, dict(good, **{key: value}))
            for result in (w.queue(), w.gate(), w.tune("strategy_mna")):
                code, _, err = result
                self.assertEqual(code, 2, msg=err)
                self.assertIn(f"thresholds.json {key}", err)
        self.assertFalse((w.out / "gate.json").exists())
        self.assertFalse((w.tmp / "queue.jsonl").exists())

    def test_default_pin_is_the_code_pin(self):
        w = ready_world(self.w).write()
        with mf.pinned(self.model_dir):
            self.ok(w.run(w.base("measure", pin=False)))
        with mock.patch.object(classifier, "PINNED_MANIFEST", ("9.9.9", "e" * 64)):
            code, _, err = w.run(w.base("measure", pin=False))
            self.assertEqual(code, 2)
            self.assertIn(f"expected {'e' * 64}", err)
            self.ok(w.run(w.base("measure")))     # --expect-sha256 overrides the pin
        with mock.patch.object(classifier, "PINNED_MANIFEST", None):
            code, _, err = w.run(w.base("measure", pin=False))
            self.assertEqual(code, 2)
            self.assertIn("pass --expect-sha256", err)


@requires_numpy
class MeasureTest(_ModelCase):
    def test_measure_reports_time_rss_and_chunks(self):
        w = self.w
        w.add("tune", 1, POS, labelled=False)
        w.add("tune", 1, ["hello client", "board " * 5000], labelled=False)
        w.add("test", 1, "\U0001F642", labelled=False)
        with mock.patch.dict(sys.modules, {"resource": None}):
            out = self.ok(w.write().run(w.base("measure")))
        lines = out.splitlines()
        self.assertIn("peak RSS: n/a", lines)
        self.assertTrue(any(re.fullmatch(r"wall time: \d+\.\d s \(load and read \d+\.\d s, score \d+\.\d s\)", l)
                            for l in lines), out)
        self.assertIn("user records: 4 (scored 3, empty 1, errors 0)", lines)
        self.assertIn("tokens per record: p50 2, p95 4096", lines)
        self.assertIn("chunks per conversation: p50 1, p95 9", lines)
        self.assertIn("cut records: 1", lines)
        out = self.ok(w.run(w.base("measure")))
        if classifier.peak_rss_mb() is not None:
            self.assertRegex(out, r"peak RSS: \d+\.\d MB")

    def test_measure_writes_nothing(self):
        w = ready_world(self.w).write()

        def tree():
            return sorted((str(p), p.stat().st_size) for p in w.tmp.rglob("*"))
        before = tree()
        cwd = os.getcwd()
        os.chdir(w.tmp)
        try:
            self.ok(w.run(w.base("measure")))
        finally:
            os.chdir(cwd)
        self.assertEqual(tree(), before)


@requires_numpy
class GoldenRunTest(_ModelCase):
    def test_tune_and_gate_record_scored_with(self):
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        self.ok(w.gate())
        want = {"commit": FAKE_HEAD, "golden": "golden.json"}
        self.assertEqual(w.threshold_doc()["scored_with"], want)
        self.assertEqual(w.gate_doc()["scored_with"], want)
        self.assertEqual(w.gate_doc()["thresholds_sha256"],
                         hashlib.sha256(Path(w.thresholds).read_bytes()).hexdigest())

    def test_later_tune_refuses_changed_golden(self):
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        path = w.out / "golden.json"
        good = golden.read(path)
        for delta, refused in ((2e-4, True), (1e-4, False)):
            doc = json.loads(json.dumps(good))
            doc["scores"][1][HR] = round(doc["scores"][1][HR] + delta, 4)
            _write_json(path, doc)
            for result in (w.tune("strategy_mna"), w.gate()):
                code, _, err = result
                if refused:
                    self.assertEqual(code, 2)
                    self.assertIn("error: the scores changed since the first tune (text 1, hr_data: ", err)
                    self.assertIn("Do not tune or gate with this code.", err)
                else:
                    self.assertEqual(code, 0, msg=err)

    def test_every_subcommand_refuses_synced_out(self):
        w = ready_world(self.w)
        self.ok(w.write().tune("hr_data"))
        root = w.tmp / "synced"
        root.mkdir()
        cases = (
            ("tune", lambda: w.run(w.base("tune", "--labels", w.labels, "--thresholds", str(root / "thresholds.json"),
                                          "--label", "hr_data"))),
            ("queue", lambda: w.queue(out=str(root / "queue.jsonl"))),
            ("gate", lambda: w.gate(out=root / "gate")),
        )
        for name, call in cases:
            with mock.patch.object(guard, "_default_root", return_value=root):
                code, _, err = call()
            self.assertEqual(code, 2, name)
            self.assertIn("which syncs to other machines", err, name)
        self.assertEqual(list(root.iterdir()), [])

    def test_outputs_hold_aggregates_only(self):
        w = self.w
        secret_word = "zebrafishmarker"
        ids = w.add("tune", 10, f"{POS} {secret_word}")
        ids += w.add("tune", 10, f"{LOW} {secret_word}", label_list=())
        ids += w.add("test", 20, f"{POS} {secret_word}", kinds=("recall", "flagged:hr_data@0.59"))
        self.ok(w.write().tune("hr_data"))
        self.ok(w.gate())
        for name in ("thresholds.json", "gate.json", "golden.json"):
            data = (w.out / name).read_text()
            self.assertNotIn(secret_word, data, name)
            self.assertNotIn("salary", data, name)
            self.assertNotIn("conv-", data, name)
            for cid in ids:
                self.assertNotIn(cid, data, name)


@requires_numpy
class GoldenTest(_ModelCase):
    def write_texts(self, texts=("acquisition board", "salary client", "password hello")):
        path = self.w.tmp / "texts.json"
        path.write_bytes(json.dumps(list(texts)).encode())
        return path

    def check(self, stored, texts):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = golden.main(["--check", str(stored), "--model-dir", str(self.model_dir),
                                "--expect-sha256", self.sha, "--texts", str(texts)])
        return code, out.getvalue()

    def test_golden_writer_is_deterministic(self):
        texts = self.write_texts()
        outs = [self.w.tmp / "g1.json", self.w.tmp / "g2.json"]
        for out in outs:
            proc = subprocess.run([sys.executable, "-m", "training.golden", "--write", "--model-dir",
                                   str(self.model_dir), "--expect-sha256", self.sha, "--out", str(out),
                                   "--texts", str(texts)], cwd=str(REPO), capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(outs[0].read_bytes(), outs[1].read_bytes())
        data = outs[0].read_bytes()
        self.assertTrue(data.endswith(b"}\n"))
        self.assertEqual(data, (json.dumps(json.loads(data), indent=2, sort_keys=True) + "\n").encode())

    def test_golden_file_holds_scores_only(self):
        texts = self.write_texts()
        clf = classifier.load_unpinned(self.model_dir, expect_sha256=self.sha)
        doc = golden.record(clf, texts)
        self.assertEqual(set(doc), {"manifest_sha256", "texts_sha256", "scores"})
        self.assertEqual(doc["manifest_sha256"], self.sha)
        self.assertEqual(len(doc["scores"]), 3)
        for row in doc["scores"]:
            self.assertEqual(len(row), len(CATEGORIES))
            self.assertTrue(all(type(v) is float and round(v, 4) == v for v in row))
        self.assertEqual(doc["scores"][1][HR], 0.9703)
        self.assertEqual(golden.scores(clf, texts), doc["scores"])
        empty = self.write_texts(["salary", "\U0001F642"])
        with self.assertRaises(ValueError):
            golden.scores(clf, empty)

    def test_golden_check_tolerance(self):
        texts = self.write_texts()
        clf = classifier.load_unpinned(self.model_dir, expect_sha256=self.sha)
        good = golden.record(clf, texts)
        stored = self.w.tmp / "golden.json"

        def variant(change):
            doc = json.loads(json.dumps(good))
            change(doc)
            _write_json(stored, doc)
            return self.check(stored, texts)

        def all_up(doc):
            doc["scores"] = [[round(v + 1e-4, 4) for v in row] for row in doc["scores"]]
        self.assertEqual(variant(all_up)[0], 0)

        def one_up(doc):
            doc["scores"][1][HR] = round(doc["scores"][1][HR] + 2e-4, 4)
        code, out = variant(one_up)
        self.assertEqual(code, 1)
        self.assertIn("text 1, hr_data: 0.9705 != 0.9703", out)

        code, out = variant(lambda doc: doc.update(texts_sha256="0" * 64))
        self.assertEqual(code, 1)
        self.assertIn("texts_sha256", out)
        self.assertEqual(variant(lambda doc: doc.update(manifest_sha256="0" * 64))[0], 0)
        self.assertEqual(golden.compare(good, dict(good, scores=good["scores"][:2]))[0],
                         "scores: 3 texts != 2 texts")
        # 0.0008 - 0.0007 is a little more than 1e-4 in floats; one step of the 4th decimal still passes.
        self.assertGreater(abs(0.0008 - 0.0007), 1e-4)
        self.assertEqual(golden.compare(dict(good, scores=[[0.0007] * 10]), dict(good, scores=[[0.0008] * 10])), [])
        self.assertEqual(len(golden.compare(dict(good, scores=[[0.0007] * 10]),
                                            dict(good, scores=[[0.0009] * 10]))), 10)


class GoldenTextsTest(unittest.TestCase):
    """The committed golden texts (stdlib): the repo is public, and the file is final after the first tune."""

    EMAIL = re.compile(r"[\w.%+-]+@([\w-]+(?:\.[\w-]+)+)")
    # RFC 2606 names only: the .example top-level domain and example.com / example.org / example.net.
    SAFE_DOMAIN = re.compile(r"(?:^|.*\.)(?:example|example\.(?:com|org|net))$", re.IGNORECASE)
    SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")

    def test_golden_texts_are_final_and_clean(self):
        texts = json.loads(golden.TEXTS.read_bytes())
        self.assertEqual(len(texts), 200)
        self.assertTrue(all(isinstance(t, str) and t.strip() for t in texts))
        self.assertEqual(len(set(texts)), 200)
        for i, text in enumerate(texts):
            for match in self.EMAIL.finditer(text):
                self.assertRegex(match.group(1), self.SAFE_DOMAIN, f"text {i}: {match.group(0)}")
            self.assertIsNone(self.SSN.search(text), f"text {i}")
            self.assertIsNone(self.CARD.search(text), f"text {i}")
        self.assertNotIn(b"\r", golden.TEXTS.read_bytes())


class VoteTest(unittest.TestCase):
    def test_vote_never_catches_memory_error(self):
        class Stub:
            def __init__(self, exc):
                self.exc = exc

            def chunks(self, text):
                raise self.exc

            def score(self, chunks):
                return []
        self.assertEqual(evaluate._vote_scores(Stub(ValueError("bad")), ["x", "y"]), ([0.0] * len(CATEGORIES), 2))
        with self.assertRaises(MemoryError):
            evaluate._vote_scores(Stub(MemoryError()), ["x"])


class HeadCommitTest(unittest.TestCase):
    def test_head_commit_reads_git_files(self):
        loose, packed, common = "a" * 40, "b" * 40, "d" * 40
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no git process")):
            tmp = Path(tmp)
            # A loose ref.
            one = tmp / "one"
            (one / ".git/refs/heads").mkdir(parents=True)
            (one / ".git/HEAD").write_bytes(b"ref: refs/heads/main\n")
            (one / ".git/refs/heads/main").write_bytes(loose.encode() + b"\n")
            self.assertEqual(golden.head_commit(one), loose)
            # packed-refs, with a comment and a peeled line.
            two = tmp / "two"
            (two / ".git").mkdir(parents=True)
            (two / ".git/HEAD").write_bytes(b"ref: refs/heads/dev\n")
            (two / ".git/packed-refs").write_bytes(
                f"# pack-refs with: peeled fully-peeled sorted\n{'e' * 40} refs/heads/other\n"
                f"{packed} refs/heads/dev\n^{'f' * 40}\n".encode())
            self.assertEqual(golden.head_commit(two), packed)
            # A worktree: .git is a file that names the gitdir; refs live in the common dir.
            main = tmp / "main"
            gitdir = main / ".git/worktrees/wt"
            gitdir.mkdir(parents=True)
            (main / ".git/refs/heads").mkdir(parents=True)
            (main / ".git/refs/heads/feature").write_bytes(common.encode() + b"\n")
            (gitdir / "HEAD").write_bytes(b"ref: refs/heads/feature\n")
            (gitdir / "commondir").write_bytes(b"../..\n")
            wt = tmp / "wt"
            wt.mkdir()
            (wt / ".git").write_bytes(f"gitdir: {gitdir}\n".encode())
            self.assertEqual(golden.head_commit(wt), common)
            # A detached HEAD.
            (gitdir / "HEAD").write_bytes(packed.encode() + b"\n")
            self.assertEqual(golden.head_commit(wt), packed)
            with self.assertRaises(ValueError):
                golden.head_commit(tmp / "none")


if __name__ == "__main__":
    unittest.main()
