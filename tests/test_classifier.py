"""The local classifier: tokenizer, forward pass, Scorer and the integrity checks (fixture model)."""
import contextlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from agenscan import classifier
from agenscan.rules import CATEGORIES
from agenscan.wordpiece import WordPiece
from tests import model_fixture as fx
from tests.needs import HAVE_NUMPY, requires_numpy
from training import safetensors_io

ROOT = Path(__file__).resolve().parent.parent
FILES = ("model.safetensors", "head.safetensors", "tokenizer.json", "config.json", "thresholds.json", "gate.json")
LOW, HIGH, MIXED = 0.0067, 0.9991, 0.9703  # sigmoid(-5), sigmoid(7), sigmoid(12 / sqrt(2) - 5)
KEY = ("claude_export", "c1")


def scores_with(**high):
    return [high.get(name, LOW) for name in CATEGORIES]


def run_python(code: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.pop("AGENSCAN_REQUIRE_MODEL", None)
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True,
                          timeout=120)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.dir = self.tmp / "model"
        fx.make_model(self.dir)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)

    def copy(self, name="copy") -> Path:
        out = self.tmp / name
        shutil.copytree(self.dir, out)
        return out

    def load(self, folder=None, **kw):
        """load_unpinned with the "numpy already imported" warning kept out of the test output."""
        with contextlib.redirect_stderr(io.StringIO()):
            return classifier.load_unpinned(str(folder or self.dir), **kw)

    def load_pinned(self, folder=None, pin_folder=None):
        with fx.pinned(pin_folder or folder or self.dir), contextlib.redirect_stderr(io.StringIO()):
            return classifier.load(str(folder or self.dir))

    def assertRefused(self, folder, *words, pinned=False):
        with self.assertRaises(classifier.ClassifierError) as ctx:
            self.load_pinned(folder) if pinned else self.load(folder)
        message = str(ctx.exception)
        self.assertIn(str(folder), message)
        for word in words:
            self.assertIn(word, message)
        return message


class WordPieceTest(unittest.TestCase):
    def test_wordpiece_matches_reference_ids(self):
        wp = WordPiece(fx.tokenizer_bytes())
        self.assertEqual(wp.unk_id, 1)
        cases = {
            "Acquisition, board!": [7, 1, 8, 1],
            "[SEP] hello": [3, 5],
            "naïve": [1],
            "codes": [6, 12],
            "ab": [1],
        }
        for text, ids in cases.items():
            with self.subTest(text=text):
                self.assertEqual(wp.encode(text), ids)

    def test_normalizer_cases(self):
        wp = WordPiece(fx.tokenizer_bytes())
        self.assertEqual(wp.encode("HELLO\u00a0board\tSALARY\u200b"), [5, 8, 9])
        self.assertEqual(wp.encode("hello \x00\ufffd\u0085board"), [5, 8])
        self.assertEqual(wp.encode("Bo\u0301ard"), [8])
        self.assertEqual(wp.encode("hello中board"), [5, 1, 8])
        self.assertEqual(wp.encode("[sep]"), [1, 1, 1])
        # Reference ids from tokenizers 0.23.3 (Rust BertNormalizer).
        self.assertEqual(wp.encode("\u039f\u0394\u039f\u03a3"), [1])  # ΟΔΟΣ
        self.assertEqual(wp.encode("board\u0378"), [1])  # unassigned (Cn) stays: no "board"
        self.assertEqual(wp.encode("\u0378"), [1])
        self.assertEqual(wp.encode("hello\U0002B830board"), [1])  # not CJK in Rust: no split
        self.assertEqual(wp.encode("hello\U0002B920board"), [5, 1, 8])  # CJK in Rust: split
        # Rust lowercases one character at a time: Σ → σ, never the final ς of str.lower().
        doc = json.loads(fx.tokenizer_bytes())
        doc["model"]["vocab"]["##\u03c3"] = len(fx.VOCAB)
        sigma = WordPiece(json.dumps(doc).encode())
        self.assertEqual(sigma.encode("board\u03a3"), [8, len(fx.VOCAB)])

    def test_long_words_are_unk_and_not_cached(self):
        wp = WordPiece(fx.tokenizer_bytes())
        for i in range(50):
            word = f"{i:04d}" + "x" * (wp.max_chars + 10)
            self.assertEqual(wp.encode(word), [wp.unk_id])
        self.assertEqual(wp._cache, {})
        self.assertEqual(wp.encode("hello"), [5])
        self.assertIn("hello", wp._cache)

    def test_encode_spans_point_at_the_input(self):
        wp = WordPiece(fx.tokenizer_bytes())
        text = "Bo\u0301ard,\fhello [SEP]Codes\u2028salary\uf900x"
        spans = wp.encode_spans(text)
        self.assertEqual([t for t, _, _ in spans], wp.encode(text))
        self.assertEqual([(t, text[a:b]) for t, a, b in spans],
                         [(8, "Bo\u0301ard"), (1, ","), (5, "hello"),
                          (3, "[SEP]"), (6, "Codes"), (12, "Codes"), (9, "salary"), (1, "\uf900"), (1, "x")])
        # The normalized text is the one of the whole-text rule: lower each character, NFD of the whole text
        # (marks of several characters in canonical order), then drop Mn. Each kept character has an origin.
        import unicodedata
        for text in ("a\u0301\u0327\u0328b", "\u00e1\u0327\u1e09\u0323", "\u05d1\u05bc\u05b7\u0591x",
                     "\u0e40\u0e01\u0e48\u0e47", "\u1100\u1161\u11a8\uac00", "\u0f71\u0f72\u0f74\u0f80",
                     "\u0915\u093c\u094d\u0937", "\U0001d15e\U0001d165\U0001d16d", "\u0130\u03a3\u00df"):
            low = "".join(c.lower() for c in text)
            want = "".join(c for c in unicodedata.normalize("NFD", low) if unicodedata.category(c) != "Mn")
            norm, origins = WordPiece._normalize(text)
            self.assertEqual(norm, want, ascii(text))
            self.assertEqual(len(origins), len(norm))
            self.assertEqual(origins, sorted(origins), ascii(text))

    def test_refuses_other_tokenizer_kinds(self):
        doc = json.loads(fx.tokenizer_bytes())
        doc["model"]["type"] = "BPE"
        with self.assertRaises(ValueError):
            WordPiece(json.dumps(doc).encode())
        doc = json.loads(fx.tokenizer_bytes())
        doc["normalizer"]["lowercase"] = False
        with self.assertRaises(ValueError):
            WordPiece(json.dumps(doc).encode())


@requires_numpy
class ScoreTest(Base):
    def setUp(self):
        super().setUp()
        self.clf = self.load()

    def scorer(self, texts, batch=256, key=KEY):
        scorer = classifier.Scorer(self.clf, batch=batch)
        for i, text in enumerate(texts):
            scorer.add(key, i, text)
        scorer.finish()
        return scorer

    def test_parity_with_reference_maths(self):
        import numpy as np

        emb = np.array(fx.embeddings(), dtype=np.float64)
        head = safetensors_io.read((self.dir / "head.safetensors").read_bytes())
        layer = {n: np.frombuffer(raw, "<f4").reshape(shape).astype(np.float64)
                 for n, (_, shape, raw) in head.items()}
        texts = ["acquisition board hello", "salary client codes", "password", "hello client client salary",
                 "board " * 700]
        for text in texts:
            chunks, _ = self.clf.chunks(text)
            got = self.clf.score(chunks)
            for ids, row in zip(chunks, got):
                v = emb[ids].mean(axis=0)
                v = v / max(np.linalg.norm(v), 1e-12)
                h = np.maximum(layer["head.0.weight"] @ v + layer["head.0.bias"], 0.0)
                want = 1.0 / (1.0 + np.exp(-(layer["head.2.weight"] @ h + layer["head.2.bias"])))
                np.testing.assert_allclose(row, want, atol=1e-4)

    def test_golden_scores(self):
        texts = ["Board acquisition talks", "hello codes", "password client"]
        want = [scores_with(strategy_mna=HIGH), scores_with(), scores_with(credentials=MIXED, customer_data=MIXED)]
        got = [self.clf.score(self.clf.chunks(t)[0])[0] for t in texts]
        self.assertEqual(got, want)

    def test_unreadable_text_gives_no_chunk(self):
        texts = ["", "🙂🙂", "שלום", json.loads('"\\ud83d"'), "\x00\x85"]
        for text in texts:
            self.assertEqual(self.clf.chunks(text), ([], False))
        scorer = self.scorer(texts)
        self.assertEqual((scorer.empty, scorer.errors, scorer.scored), (5, 0, 0))

    def test_long_text_is_cut(self):
        chunks, cut = self.clf.chunks("board " * 5000)
        self.assertEqual((len(chunks), cut), (classifier.MAX_CHUNKS, True))
        by_chars = "acquisition " * 3334  # 40,008 characters, 2,730 tokens after the cut
        self.assertGreater(len(by_chars), 40_000)
        chunks, cut = self.clf.chunks(by_chars)
        self.assertTrue(cut)
        self.assertEqual(sum(map(len, chunks)), 2730)
        scorer = self.scorer(["board " * 5000, by_chars, "board"])
        self.assertEqual((scorer.cut, scorer.scored), (2, 3))

    def test_cut_boundaries(self):
        chunks, cut = self.clf.chunks("board " * 4096)
        self.assertEqual(len("board " * 4096), 24_576)
        self.assertEqual(([len(c) for c in chunks], cut), ([512] * 8, False))
        chunks, cut = self.clf.chunks("board " * 4097)
        self.assertEqual((len(chunks), cut), (8, True))
        text = ("acquisition " * 2731)[:32768]
        self.assertEqual(len(text), 32_768)
        chunks, cut = self.clf.chunks(text)
        self.assertFalse(cut)
        self.assertLess(sum(map(len, chunks)), 4096)
        chunks, cut = self.clf.chunks(("acquisition " * 2731)[:32769])
        self.assertTrue(cut)

    def test_max_over_chunks(self):
        scorer = self.scorer(["hello " * 600 + "acquisition board"])
        self.assertEqual(scorer.fired()[KEY], ["strategy_mna"])
        self.assertEqual(scorer.top()[(KEY, "strategy_mna")], (0, 1))
        self.assertEqual(scorer.max_scores()[KEY], scores_with(strategy_mna=HIGH))
        self.assertEqual(scorer.chunks, 2)
        tie = self.scorer(["acquisition " * 1024, "acquisition board"])
        self.assertEqual(tie.top()[(KEY, "strategy_mna")], (0, 0))
        later = self.scorer(["hello", "acquisition board", "board"])
        self.assertEqual(later.top()[(KEY, "strategy_mna")], (1, 0))

    def test_scores_are_plain_rounded_floats(self):
        texts = ["acquisition board", "password client hello", "salary " * 900]
        for text in texts:
            for row in self.clf.score(self.clf.chunks(text)[0]):
                self.assertEqual(len(row), len(CATEGORIES))
                for x in row:
                    self.assertIs(type(x), float)
                    self.assertEqual(x, round(x, 4))
        scorer = self.scorer(texts)
        for row in scorer.max_scores().values():
            self.assertTrue(all(type(x) is float for x in row))
        json.dumps({"scores": list(scorer.max_scores().values())})

    def test_batch_size_does_not_change_scores(self):
        texts = ["acquisition board", "hello", "salary " * 1000, "", "password client", "board hello " * 300]
        runs = []
        for batch in (1, 256):
            scorer = classifier.Scorer(self.clf, batch=batch)
            for i, text in enumerate(texts):
                scorer.add(("s", str(i % 2)), i, text)
            scorer.finish()
            runs.append((scorer.max_scores(), scorer.top(), scorer.fired(), scorer.chunks, scorer.scored))
        self.assertEqual(runs[0], runs[1])

    def flaky_score(self, message="bad record"):
        real = self.clf.score
        salary = fx.VOCAB.index("salary")

        def score(chunks):
            if any(salary in c for c in chunks):
                raise ValueError(message)
            return real(chunks)
        return mock.patch.object(self.clf, "score", side_effect=score)

    def test_failed_batch_counts_only_bad_record(self):
        with self.flaky_score() as score:
            scorer = self.scorer(["acquisition board", "salary hello", "password client"])
        self.assertEqual((scorer.errors, scorer.scored, scorer.records), (1, 2, 3))
        self.assertEqual(score.call_count, 4)  # the batch, then each record alone
        self.assertEqual(scorer.fired()[KEY], ["strategy_mna"])
        self.assertEqual(scorer.top()[(KEY, "hr_data")], (0, 0))  # the failed record 1 left no trace
        self.assertEqual(scorer.max_scores()[KEY][CATEGORIES.index("hr_data")], LOW)

    def test_error_types_hold_class_names_only(self):
        with self.flaky_score("secret-text-4711"):
            scorer = self.scorer(["salary", "board"])
        self.assertEqual(scorer.error_types, {"ValueError": 1})
        counters = repr([scorer.error_types, scorer.records, scorer.scored, scorer.empty, scorer.errors,
                         scorer.tokens_per_record, scorer.chunks_per_conversation])
        self.assertNotIn("secret", counters)

    def test_counts_add_up(self):
        texts = ["board", "", "salary", "🙂", "board " * 5000, "hello client", "boom"]
        real_chunks = self.clf.chunks

        def chunks(text):
            if text == "boom":
                raise UnicodeError("tokenizer failed")
            return real_chunks(text)
        with self.flaky_score(), mock.patch.object(self.clf, "chunks", side_effect=chunks):
            scorer = self.scorer(texts)
        self.assertEqual((scorer.records, scorer.scored, scorer.empty, scorer.errors), (7, 3, 2, 2))
        self.assertEqual(scorer.records, scorer.scored + scorer.empty + scorer.errors)
        self.assertEqual(scorer.error_types, {"ValueError": 1, "UnicodeError": 1})
        self.assertEqual(scorer.cut, 1)
        most = classifier.MAX_CHUNKS
        self.assertEqual(scorer.chunks, 1 + most + 1)
        self.assertEqual(scorer.tokens_per_record, [1, most * classifier.CHUNK_TOKENS, 2])
        self.assertEqual(scorer.chunks_per_conversation, [most + 2])

    def test_memory_error_is_never_caught(self):
        with mock.patch.object(self.clf, "score", side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                self.scorer(["board"])
        with mock.patch.object(self.clf, "chunks", side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                self.scorer(["board"])
        with mock.patch.object(self.clf, "score", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.scorer(["board"])

    def test_disabled_and_not_covered_never_fire(self):
        scorer = self.scorer(["password client"])
        self.assertEqual(scorer.max_scores()[KEY], scores_with(credentials=MIXED, customer_data=MIXED))
        self.assertEqual(scorer.fired()[KEY], [])
        # credentials covered with a threshold still never fires: it is in DISABLED_LABELS.
        t, g = fx.read_json(self.dir, "thresholds.json"), fx.read_json(self.dir, "gate.json")
        t["thresholds"]["credentials"]["threshold"] = 0.5
        g["categories"]["credentials"]["gate"] = "covered"
        fx.write_json(self.dir, "thresholds.json", t)
        fx.write_json(self.dir, "gate.json", g)
        fx.repin(self.dir)
        self.clf = self.load()
        self.assertEqual(self.clf.thresholds["credentials"], 0.5)
        self.assertEqual(self.scorer(["password client"]).fired()[KEY], [])
        with mock.patch.object(classifier, "DISABLED_LABELS", frozenset()):
            self.assertEqual(self.scorer(["password client"]).fired()[KEY], ["credentials"])

    def test_fired_before_finish_raises(self):
        scorer = classifier.Scorer(self.clf)
        scorer.add(KEY, 0, "board")
        for read in (scorer.fired, scorer.top, scorer.max_scores):
            with self.assertRaises(RuntimeError):
                read()
        scorer.finish()
        self.assertEqual(scorer.fired()[KEY], ["strategy_mna"])
        with self.assertRaises(RuntimeError):
            scorer.add(KEY, 1, "board")

    def test_classifier_attributes(self):
        sha = fx.pin_of(self.dir)[1]
        self.assertEqual((self.clf.name, self.clf.version, self.clf.manifest_sha256, self.clf.gate_set),
                         ("potion-8M", "0.0.0rc0", sha, "synthetic"))
        self.assertEqual(list(self.clf.gate), list(CATEGORIES))
        self.assertEqual(self.clf.gate["customer_data"]["gate"], "not_covered")
        self.assertEqual(set(self.clf.gate["hr_data"]), set(fx.GATE_KEYS))
        self.assertEqual(self.clf.thresholds["hr_data"], 0.5)
        self.assertIsNone(self.clf.thresholds["customer_data"])
        self.assertEqual(Path(self.clf.folder), self.dir)


@requires_numpy
class IntegrityTest(Base):
    def test_each_changed_file_is_refused(self):
        for name in FILES:
            with self.subTest(name=name):
                folder = self.copy(f"flip-{name}")
                data = bytearray((folder / name).read_bytes())
                data[len(data) // 2] ^= 0x01
                (folder / name).write_bytes(bytes(data))
                self.assertRefused(folder, name, pinned=True)

    def test_missing_file_is_refused(self):
        for name in FILES + ("MANIFEST.json",):
            with self.subTest(name=name):
                folder = self.copy(f"missing-{name}")
                (folder / name).unlink()
                with fx.pinned(self.dir):
                    with self.assertRaises(classifier.ClassifierError) as ctx, \
                            contextlib.redirect_stderr(io.StringIO()):
                        classifier.load(str(folder))
                self.assertIn(name, str(ctx.exception))
                self.assertIn(str(folder), str(ctx.exception))

    def test_unpinned_manifest_is_refused(self):
        with self.assertRaises(classifier.ClassifierError) as ctx, contextlib.redirect_stderr(io.StringIO()):
            classifier.load(str(self.dir))
        self.assertIn("MANIFEST.json", str(ctx.exception))
        self.assertEqual(self.load().version, "0.0.0rc0")

    def test_older_manifest_is_refused(self):
        import numpy  # noqa: F401  (imported before json.loads is patched)

        other = self.tmp / "other"
        fx.make_model(other, version="0.0.0rc9")
        with fx.pinned(self.dir), mock.patch("json.loads", side_effect=AssertionError("parsed")):
            with self.assertRaises(classifier.ClassifierError), contextlib.redirect_stderr(io.StringIO()):
                classifier.load(str(other))

    def test_load_with_the_pin(self):
        clf = self.load_pinned()
        self.assertEqual(clf.manifest_sha256, fx.pin_of(self.dir)[1])
        with fx.pinned(self.dir), mock.patch.object(classifier, "PINNED_MANIFEST",
                                                    ("0.0.0rc1", fx.pin_of(self.dir)[1])):
            with self.assertRaises(classifier.ClassifierError) as ctx, contextlib.redirect_stderr(io.StringIO()):
                classifier.load(str(self.dir))
        self.assertIn("0.0.0rc1", str(ctx.exception))

    def test_load_unpinned_expected_hash_and_overrides(self):
        sha = fx.pin_of(self.dir)[1]
        self.assertEqual(self.load(expect_sha256=sha).manifest_sha256, sha)
        with self.assertRaises(classifier.ClassifierError):
            self.load(expect_sha256="0" * 64)
        clf = self.load(thresholds={"hr_data": 0.9, "customer_data": 0.4})
        self.assertEqual((clf.thresholds["hr_data"], clf.thresholds["customer_data"]), (0.9, 0.4))
        with self.assertRaises(classifier.ClassifierError):
            self.load(thresholds={"nope": 0.5})

    def test_category_order_mismatch_is_refused(self):
        alpha = self.tmp / "alpha"
        fx.make_model(alpha, class_order="alphabetical")
        self.assertRefused(alpha, "config.json")
        for name, key in (("thresholds.json", "thresholds"), ("gate.json", "categories")):
            with self.subTest(name=name):
                folder = self.copy(f"order-{name}")
                doc = fx.read_json(folder, name)
                doc[key] = dict(reversed(list(doc[key].items())))
                fx.write_json(folder, name, doc)
                fx.repin(folder)
                self.assertRefused(folder, name)

    def test_chunk_mismatch_is_refused(self):
        manifest = fx.read_json(self.dir, "MANIFEST.json")
        manifest["chunk"]["max_chunks"] = classifier.MAX_CHUNKS + 1
        fx.write_json(self.dir, "MANIFEST.json", manifest)
        fx.repin(self.dir)
        self.assertRefused(self.dir, "MANIFEST.json", "chunk")

    def test_chunk_in_thresholds_and_gate_is_checked(self):
        for name in ("thresholds.json", "gate.json"):
            with self.subTest(name=name):
                folder = self.copy(f"chunk-{name}")
                doc = fx.read_json(folder, name)
                doc["chunk"]["max_chunks"] = classifier.MAX_CHUNKS + 1
                fx.write_json(folder, name, doc)
                fx.repin(folder)
                self.assertRefused(folder, name, "chunk")

    def test_gate_unknown_state_is_refused(self):
        doc = fx.read_json(self.dir, "gate.json")
        doc["categories"]["hr_data"]["gate"] = "maybe"
        fx.write_json(self.dir, "gate.json", doc)
        fx.repin(self.dir)
        self.assertRefused(self.dir, "gate.json", "maybe")

    def test_null_threshold_needs_not_covered(self):
        clf = self.load()
        self.assertIsNone(clf.thresholds["customer_data"])
        scorer = classifier.Scorer(clf)
        scorer.add(KEY, 0, "client client")
        scorer.finish()
        self.assertEqual(scorer.max_scores()[KEY][CATEGORIES.index("customer_data")], HIGH)
        self.assertEqual(scorer.fired()[KEY], [])
        doc = fx.read_json(self.dir, "thresholds.json")
        doc["thresholds"]["hr_data"]["threshold"] = None
        fx.write_json(self.dir, "thresholds.json", doc)
        fx.repin(self.dir)
        self.assertRefused(self.dir, "thresholds.json", "hr_data")

    def test_synthetic_gate_loads_on_final_version(self):
        final = self.tmp / "final"
        fx.make_model(final, version="9.9.9")
        self.assertEqual(self.load(final).gate_set, "synthetic")   # the report says where each label was checked

    def test_extra_manifest_file_is_refused(self):
        (self.dir / "extra.bin").write_bytes(b"extra")
        manifest = fx.read_json(self.dir, "MANIFEST.json")
        manifest["files"]["extra.bin"] = ""
        fx.write_json(self.dir, "MANIFEST.json", manifest)
        fx.repin(self.dir)
        self.assertRefused(self.dir, "extra.bin")

    def test_head_with_nine_outputs_is_refused(self):
        tensors = safetensors_io.read((self.dir / "head.safetensors").read_bytes())
        _, shape, raw = tensors["head.2.weight"]
        tensors["head.2.weight"] = ("F32", [9, shape[1]], raw[:9 * shape[1] * 4])
        tensors["head.2.bias"] = ("F32", [9], tensors["head.2.bias"][2][:9 * 4])
        (self.dir / "head.safetensors").write_bytes(safetensors_io.write(tensors))
        fx.repin(self.dir)
        self.assertRefused(self.dir, "head.safetensors")

    def test_broken_safetensors_is_refused(self):
        data = (self.dir / "model.safetensors").read_bytes()
        (self.dir / "model.safetensors").write_bytes(struct.pack("<Q", 10 ** 9) + data[8:])
        fx.repin(self.dir)
        self.assertRefused(self.dir, "model.safetensors")

    def test_unknown_top_level_keys_are_ignored(self):
        for name in ("thresholds.json", "gate.json", "MANIFEST.json"):
            doc = fx.read_json(self.dir, name)
            doc["scored_with"] = {"commit": "0" * 40, "golden": "golden.json"}
            doc["note"] = "test"
            fx.write_json(self.dir, name, doc)
        fx.repin(self.dir)
        self.assertEqual(self.load().version, "0.0.0rc0")
        doc = fx.read_json(self.dir, "thresholds.json")
        del doc["thresholds"]["source_code"]["tune_n"]
        fx.write_json(self.dir, "thresholds.json", doc)
        fx.repin(self.dir)
        self.assertRefused(self.dir, "thresholds.json", "tune_n")


class InstallTest(Base):
    """The pin, the installed check and the small helpers: no numpy needed."""

    def no_installed_model(self):
        modules = mock.patch.dict(sys.modules)
        modules.start()
        self.addCleanup(modules.stop)
        sys.modules.pop("agenscan_model", None)
        spec = mock.patch("importlib.util.find_spec", return_value=None)
        spec.start()
        self.addCleanup(spec.stop)

    def test_core_only_release_never_loads_model(self):
        fake = types.ModuleType("agenscan_model")
        fake.MODEL_DIR = self.dir
        with mock.patch.object(classifier, "PINNED_MANIFEST", None), \
                mock.patch.dict(sys.modules, {"agenscan_model": fake}), \
                mock.patch("builtins.open", side_effect=AssertionError("open")) as opened, \
                mock.patch("importlib.util.find_spec", side_effect=AssertionError("find_spec")) as found:
            for call in (lambda: classifier.load(), lambda: classifier.load(str(self.dir)),
                         lambda: classifier.verified_manifest(None)):
                with self.assertRaises(classifier.ClassifierError) as ctx:
                    call()
                self.assertIn("this release has no local model", str(ctx.exception))
        opened.assert_not_called()
        found.assert_not_called()

    def test_installed(self):
        self.no_installed_model()
        self.assertFalse(classifier.installed(None))
        self.assertTrue(classifier.installed(str(self.dir)))

    def test_not_installed_is_its_own_error(self):
        self.no_installed_model()
        with fx.pinned(self.dir):
            with self.assertRaises(classifier.ModelNotInstalled):
                classifier.load()
            with self.assertRaises(classifier.ModelNotInstalled):
                classifier.verified_manifest(None)
            with mock.patch.dict(sys.modules, {"numpy": None}), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(classifier.ClassifierError) as ctx:
                    classifier.load(str(self.dir))
        self.assertNotIsInstance(ctx.exception, classifier.ModelNotInstalled)
        self.assertIsInstance(ctx.exception, classifier.NumpyError)
        self.assertTrue(str(ctx.exception).startswith("numpy"))

    def test_installed_package_folder_is_used(self):
        fake = types.ModuleType("agenscan_model")
        fake.MODEL_DIR = self.dir
        with fx.pinned(self.dir), mock.patch.dict(sys.modules, {"agenscan_model": fake}), \
                mock.patch("importlib.util.find_spec", return_value=object()):
            self.assertEqual(classifier.verified_manifest(None)["version"], "0.0.0rc0")

    def test_module_without_spec_gives_classifier_errors_only(self):
        """An agenscan_model in sys.modules without __spec__ (find_spec raises ValueError for it)."""
        fake = types.ModuleType("agenscan_model")
        self.assertIsNone(fake.__spec__)
        with fx.pinned(self.dir), mock.patch.dict(sys.modules, {"agenscan_model": fake}):
            self.assertTrue(classifier.installed(None))
            for call in (classifier.load, lambda: classifier.verified_manifest(None)):
                with self.assertRaises(classifier.ClassifierError) as ctx, \
                        contextlib.redirect_stderr(io.StringIO()):
                    call()
                self.assertNotIsInstance(ctx.exception, classifier.ModelNotInstalled)
                self.assertIn("agenscan_model", str(ctx.exception))
            fake.MODEL_DIR = self.dir
            self.assertEqual(classifier.verified_manifest(None)["version"], "0.0.0rc0")

    def test_verified_manifest_needs_no_numpy(self):
        code = (
            "import json, sys\n"
            "from agenscan import classifier\n"
            "from tests.model_fixture import pinned\n"
            f"with pinned({str(self.dir)!r}):\n"
            f"    m = classifier.verified_manifest({str(self.dir)!r})\n"
            "print(json.dumps([m['version'], sorted(m['files']), 'numpy' in sys.modules]))\n")
        proc = run_python(code)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        version, files, numpy_loaded = json.loads(proc.stdout)
        self.assertEqual((version, files, numpy_loaded), ("0.0.0rc0", sorted(FILES), False))
        pin = fx.pin_of(self.dir)
        data = bytearray((self.dir / "MANIFEST.json").read_bytes())
        data[-2] ^= 0x01
        (self.dir / "MANIFEST.json").write_bytes(bytes(data))
        with mock.patch.object(classifier, "PINNED_MANIFEST", pin):
            with self.assertRaises(classifier.ClassifierError) as ctx:
                classifier.verified_manifest(str(self.dir))
        self.assertIn("MANIFEST.json", str(ctx.exception))
        self.assertIn(str(self.dir), str(ctx.exception))

    def test_platform_info_starts_no_process(self):
        if HAVE_NUMPY:
            import numpy  # noqa: F401  (so the blas branch runs too)
        with mock.patch("subprocess.Popen", side_effect=AssertionError("process")), \
                mock.patch("socket.socket", side_effect=AssertionError("socket")):
            info = classifier.platform_info()
        self.assertEqual(set(info), {"platform", "blas"})
        self.assertTrue(info["platform"].startswith(sys.platform + "-"))
        if HAVE_NUMPY:
            self.assertIsInstance(info["blas"], (str, type(None)))
        with mock.patch.dict(sys.modules, {"numpy": None}):
            self.assertIsNone(classifier.platform_info()["blas"])

    def test_lower_priority_never_raises_and_says_if_it_worked(self):
        errors = []
        with mock.patch.object(sys, "platform", "linux"), \
                mock.patch("os.nice", create=True, side_effect=PermissionError) as nice:
            self.assertIs(classifier.lower_priority(on_error=errors.append), False)
        nice.assert_called_once_with(10)
        self.assertEqual([type(e) for e in errors], [PermissionError])
        no_windll = types.ModuleType("ctypes")
        with mock.patch.object(sys, "platform", "win32"), mock.patch.dict(sys.modules, {"ctypes": no_windll}):
            self.assertIs(classifier.lower_priority(), False)
        with mock.patch.object(sys, "platform", "linux"), mock.patch("os.nice", create=True, return_value=10):
            self.assertIs(classifier.lower_priority(on_error=errors.append), True)
        self.assertEqual(len(errors), 1)

    def test_peak_rss_units(self):
        usage = types.SimpleNamespace(ru_maxrss=204800)
        fake = types.SimpleNamespace(RUSAGE_SELF=0, getrusage=lambda who: usage)
        with mock.patch.dict(sys.modules, {"resource": fake}):
            with mock.patch.object(sys, "platform", "linux"):
                self.assertEqual(classifier.peak_rss_mb(), 200.0)
            usage.ru_maxrss = 209715200
            with mock.patch.object(sys, "platform", "darwin"):
                self.assertEqual(classifier.peak_rss_mb(), 200.0)
        with mock.patch.dict(sys.modules, {"resource": None}):
            self.assertIsNone(classifier.peak_rss_mb())


@requires_numpy
class ThreadTest(Base):
    def test_imports_and_thread_vars(self):
        code = (
            "import json, os, sys\n"
            "import agenscan.classifier as c\n"
            "before = 'numpy' in sys.modules\n"
            f"clf = c.load_unpinned({str(self.dir)!r})\n"
            "print(json.dumps([before, {v: os.environ.get(v) for v in c.THREAD_VARS}, clf.threads_trusted]))\n")
        with mock.patch.dict(os.environ, {"OMP_NUM_THREADS": "16", "OPENBLAS_NUM_THREADS": "8"}):
            proc = run_python(code)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        before, values, trusted = json.loads(proc.stdout)
        self.assertFalse(before)
        self.assertEqual(values, dict.fromkeys(classifier.THREAD_VARS, "1"))
        self.assertTrue(trusted)
        self.assertEqual(proc.stderr, "")

    def test_warns_when_numpy_already_imported(self):
        code = (
            "import numpy\n"
            "import agenscan.classifier as c\n"
            f"print(c.load_unpinned({str(self.dir)!r}).threads_trusted)\n")
        proc = run_python(code)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "False")
        self.assertIn("warning", proc.stderr)
        self.assertIn("numpy", proc.stderr)


if __name__ == "__main__":
    unittest.main()
