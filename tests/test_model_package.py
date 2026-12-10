"""The agenscan-model package format and its build tool (stdlib only, synthetic inputs)."""
import ast
import contextlib
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from agenscan import classifier
from agenscan.rules import CATEGORIES
from tests.needs import requires_setuptools
from training import safetensors_io
from training.build_model_package import build_model_package

ROOT = Path(__file__).resolve().parent.parent
ALPHA = sorted(CATEGORIES)
FILES = ("model.safetensors", "head.safetensors", "tokenizer.json", "config.json",
         "thresholds.json", "gate.json")
ROW_KEYS = ("precision", "precision_low", "precision_high", "recall", "recall_low", "recall_high",
            "n_pos", "n_flagged", "false_alarm", "gate")


def f32(values):
    return struct.pack(f"<{len(values)}f", *values)


def tensor(shape, values):
    return ("F32", shape, f32(values))


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_src(path: Path, classes=ALPHA):
    """A tiny model2vec save_pretrained folder; the last layer row i holds the value i."""
    n = len(classes)
    head = {
        "head.0.weight": tensor([5, 4], [0.1] * 20), "head.0.bias": tensor([5], [0.0] * 5),
        "head.2.weight": tensor([n, 5], [float(i) for i in range(n) for _ in range(5)]),
        "head.2.bias": tensor([n], [float(i) for i in range(n)]),
    }
    path.mkdir(parents=True, exist_ok=True)
    (path / "model.safetensors").write_bytes(
        safetensors_io.write({"embeddings": tensor([3, 4], [float(i) for i in range(12)])}))
    (path / "head.safetensors").write_bytes(safetensors_io.write(head))
    (path / "tokenizer.json").write_text('{"model": {"type": "WordPiece", "vocab": {"[UNK]": 0}}}')
    (path / "config.json").write_text(json.dumps({
        "normalize": True, "max_length": 512, "embedding_dtype": "float32",
        "head_config": {"classes": list(classes), "n_layers": 2, "activation": "sigmoid"}}))
    (path / "modules.json").write_text("[]")
    (path / "README.md").write_text("ignored")
    (path / "thresholds.json").write_text(json.dumps({"labels": {"x": 0.5}}))
    return path


def label_maps(null_metrics=True):
    thresholds, gate = {}, {}
    for name in CATEGORIES:
        covered = name != "credentials"
        thresholds[name] = {"threshold": 0.5 if covered else None, "frozen_at": None, "tune_n": None}
        row = dict.fromkeys(ROW_KEYS)
        row.update(precision=0.9, recall=0.8, n_pos=10, gate="covered" if covered else "not_covered")
        gate[name] = row
    return thresholds, gate


SEEDS = {"numpy": 1, "random": 2, "torch": 3}
VERSIONS = {"model2vec": "0.12.1", "torch": "2.9.0", "numpy": "2.3.4", "python": "3.12.7"}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.src = make_src(self.tmp / "src")
        self.out = self.tmp / "out"

    def build(self, **kw):
        thresholds, gate = label_maps()
        args = dict(thresholds=thresholds, gate=gate, seeds=SEEDS, min_agenscan="1.0.0", versions=VERSIONS)
        args.update(kw)
        return build_model_package(self.src, self.out, "1.0.0rc1", "synthetic", **args)

    def build_into(self, out):
        thresholds, gate = label_maps()
        return build_model_package(self.src, out, "1.0.0rc1", "synthetic", thresholds=thresholds, gate=gate,
                                   seeds=SEEDS, min_agenscan="1.0.0", versions=VERSIONS)

    def load(self, name):
        return json.loads((self.out / name).read_text())


class SafetensorsTests(unittest.TestCase):
    def test_safetensors_round_trip(self):
        tensors = {"b": tensor([2], [1.5, -2.0]), "a": tensor([2, 2], [1, 2, 3, 4])}
        data = safetensors_io.write(tensors)
        self.assertEqual(safetensors_io.read(data), tensors)
        self.assertEqual(safetensors_io.write(dict(reversed(tensors.items()))), data)

    def test_rejects_other_dtypes(self):
        with self.assertRaises(ValueError):
            safetensors_io.write({"a": ("F16", [1], b"\0\0")})


class BuildTests(Base):
    def test_build_reorders_head_to_categories(self):
        self.build()
        head = safetensors_io.read((self.out / "head.safetensors").read_bytes())
        bias = struct.unpack("<10f", head["head.2.bias"][2])
        self.assertEqual(bias, tuple(float(ALPHA.index(c)) for c in CATEGORIES))
        weight = struct.unpack("<50f", head["head.2.weight"][2])
        for i, name in enumerate(CATEGORIES):
            self.assertEqual(set(weight[i * 5:(i + 1) * 5]), {float(ALPHA.index(name))})
        self.assertEqual(head["head.0.weight"], safetensors_io.read(
            (self.src / "head.safetensors").read_bytes())["head.0.weight"])

    def test_build_maps_model2vec_config(self):
        self.build()
        self.assertEqual(self.load("config.json"), {"normalize": True, "head": {
            "classes": list(CATEGORIES), "linear_layers": 2,
            "hidden_activation": "relu", "output_activation": "sigmoid"}})

    def test_copies_model_and_tokenizer_byte_for_byte(self):
        self.build()
        for name in ("model.safetensors", "tokenizer.json"):
            self.assertEqual((self.out / name).read_bytes(), (self.src / name).read_bytes())
        self.assertFalse((self.out / "modules.json").exists())

    def test_build_is_idempotent(self):
        self.build()
        first = {n: (self.out / n).read_bytes() for n in FILES}
        again = self.tmp / "again"
        thresholds, gate = label_maps()
        build_model_package(self.out, again, "1.0.0rc1", "synthetic", thresholds=thresholds, gate=gate,
                            seeds=SEEDS, min_agenscan="1.0.0")
        for name in ("model.safetensors", "head.safetensors", "tokenizer.json", "config.json"):
            self.assertEqual((again / name).read_bytes(), first[name], name)
        self.assertEqual(json.loads((again / "thresholds.json").read_text())["weights_sha256"],
                         json.loads(first["thresholds.json"])["weights_sha256"])

    def test_weights_hash_covers_config(self):
        self.build()
        names = ("model.safetensors", "head.safetensors", "tokenizer.json", "config.json")
        self.assertEqual(self.load("thresholds.json")["weights_sha256"],
                         sha(b"".join((self.out / n).read_bytes() for n in names)))
        before = self.load("thresholds.json")["weights_sha256"]
        cfg = json.loads((self.src / "config.json").read_text())
        cfg["normalize"] = False
        (self.src / "config.json").write_text(json.dumps(cfg))
        self.build()
        self.assertNotEqual(self.load("thresholds.json")["weights_sha256"], before)

    def test_manifest_lists_six_files_with_sha256(self):
        digest = self.build()
        raw = (self.out / "MANIFEST.json").read_bytes()
        self.assertEqual(digest, sha(raw))
        manifest = json.loads(raw)
        self.assertEqual(manifest["format"], 1)
        self.assertEqual(manifest["version"], "1.0.0rc1")
        self.assertEqual(manifest["categories"], list(CATEGORIES))
        self.assertEqual(manifest["min_agenscan"], "1.0.0")
        self.assertEqual(manifest["gate_set"], "synthetic")
        self.assertEqual(set(manifest["files"]), set(FILES))
        for name, value in manifest["files"].items():
            self.assertEqual(value, sha((self.out / name).read_bytes()), name)
        self.assertTrue((self.out / "MODEL_CARD.md").is_file())

    def test_model_card_names_versions_seeds_base_and_gate(self):
        self.build()
        card = (self.out / "MODEL_CARD.md").read_text()
        for text in ("1.0.0rc1", "bf8b056651a2c21b8d2565580b8569da283cab23", "numpy=1", "torch=3", "credentials",
                     "not_covered", "model2vec 0.12.1", "torch 2.9.0", "numpy 2.3.4", "python 3.12.7"):
            self.assertIn(text, card)
        self.assertEqual(self.load("MANIFEST.json")["versions"], VERSIONS)

    def test_versions_are_required_for_model2vec_input(self):
        with self.assertRaises(ValueError):
            self.build(versions=None)
        with self.assertRaises(ValueError):
            self.build(versions={"torch": "2.9.0"})

    def test_rebuild_takes_versions_from_source_manifest(self):
        self.build()
        again = self.tmp / "again"
        thresholds, gate = label_maps()
        kw = dict(thresholds=thresholds, gate=gate, seeds=SEEDS, min_agenscan="1.0.0")
        build_model_package(self.out, again, "1.0.0rc1", "synthetic", **kw)
        self.assertEqual(json.loads((again / "MANIFEST.json").read_text())["versions"], VERSIONS)
        with self.assertRaises(ValueError):
            build_model_package(self.out, self.tmp / "x", "1.0.0rc1", "synthetic",
                                versions={**VERSIONS, "torch": "9"}, **kw)

    def test_refuses_out_dir_that_contains_the_source(self):
        with self.assertRaises(ValueError):
            self.build_into(self.tmp)
        self.assertTrue((self.src / "model.safetensors").is_file())
        with self.assertRaises(ValueError):
            self.build_into(self.src)

    def test_refuses_non_empty_out_dir_without_manifest(self):
        self.out.mkdir()
        (self.out / "keep.txt").write_text("mine")
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual((self.out / "keep.txt").read_text(), "mine")

    def test_rebuild_over_an_earlier_package_works(self):
        first = self.build()
        (self.out / "stale.txt").write_text("old")
        self.assertEqual(self.build(), first)
        self.assertFalse((self.out / "stale.txt").exists())
        self.assertEqual([p.name for p in self.tmp.iterdir() if p.name.startswith(".out-")], [])

    def test_refuses_to_replace_another_version_unless_asked(self):
        self.build()
        before = {p.name: p.read_bytes() for p in self.out.iterdir()}
        thresholds, gate = label_maps()
        args = dict(thresholds=thresholds, gate=gate, seeds=SEEDS, min_agenscan="1.0.0", versions=VERSIONS)
        with self.assertRaisesRegex(ValueError, "1.0.0rc1.*1.0.0rc2|1.0.0rc2.*1.0.0rc1"):
            build_model_package(self.src, self.out, "1.0.0rc2", "synthetic", **args)
        self.assertEqual({p.name: p.read_bytes() for p in self.out.iterdir()}, before)
        build_model_package(self.src, self.out, "1.0.0rc2", "synthetic", replace_other_version=True, **args)
        self.assertEqual(self.load("MANIFEST.json")["version"], "1.0.0rc2")

    def test_rename_failure_restores_the_old_package(self):
        self.build()
        before = {p.name: p.read_bytes() for p in self.out.iterdir()}
        real = Path.rename

        def flaky(path, target):
            if "-new-" in path.name:
                raise OSError("rename failed")
            return real(path, target)

        with mock.patch.object(Path, "rename", flaky):
            with self.assertRaises(OSError):
                self.build()
        self.assertEqual({p.name: p.read_bytes() for p in self.out.iterdir()}, before)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["out", "src"])

    def test_build_restores_a_package_left_by_a_killed_build(self):
        first = self.build()
        backup = self.tmp / ".out-old-abc123"
        self.out.rename(backup)  # a build killed between its two renames leaves this
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(self.build(), first)
        self.assertIn(f"restored {self.out} from {backup}", err.getvalue())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["out", "src"])
        # the restored package is checked like any earlier package: another version is refused
        self.out.rename(backup)
        thresholds, gate = label_maps()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaisesRegex(ValueError, "1.0.0rc1"):
            build_model_package(self.src, self.out, "1.0.0rc2", "synthetic", thresholds=thresholds, gate=gate,
                                seeds=SEEDS, min_agenscan="1.0.0", versions=VERSIONS)
        self.assertEqual(self.load("MANIFEST.json")["version"], "1.0.0rc1")

    def test_build_refuses_two_left_packages(self):
        self.build()
        self.out.rename(self.tmp / ".out-old-a")
        shutil.copytree(self.tmp / ".out-old-a", self.tmp / ".out-old-b")
        with self.assertRaisesRegex(ValueError, "more than one"):
            self.build()
        self.assertFalse(self.out.exists())

    def test_out_parent_is_created(self):
        self.out = self.tmp / "deep" / "er" / "out"
        self.build()
        self.assertTrue((self.out / "MANIFEST.json").is_file())
        self.assertEqual([p.name for p in self.out.parent.iterdir()], ["out"])

    def test_write_failure_leaves_the_old_package(self):
        self.build()
        before = {p.name: p.read_bytes() for p in self.out.iterdir()}
        with mock.patch.object(Path, "write_text", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.build()
        self.assertEqual({p.name: p.read_bytes() for p in self.out.iterdir()}, before)
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["out", "src"])

    def test_missing_file_is_an_error(self):
        (self.src / "tokenizer.json").unlink()
        with self.assertRaises(FileNotFoundError) as ctx:
            self.build()
        self.assertIn("tokenizer.json", str(ctx.exception))

    def test_classes_must_match_categories(self):
        make_src(self.src, classes=ALPHA[:-1] + ["other"])
        with self.assertRaises(ValueError):
            self.build()


class LabelMapTests(Base):
    def test_build_stamps_label_maps(self):
        self.build()
        weights = self.load("thresholds.json")["weights_sha256"]
        chunk = {"tokens": classifier.CHUNK_TOKENS, "max_chunks": classifier.MAX_CHUNKS,
                 "max_chars": classifier.MAX_CHARS}
        for name in ("thresholds.json", "gate.json"):
            doc = self.load(name)
            self.assertEqual((doc["weights_sha256"], doc["gate_set"], doc["chunk"]),
                             (weights, "synthetic", chunk), name)
        self.assertEqual(list(self.load("thresholds.json")["thresholds"]), list(CATEGORIES))
        self.assertEqual(list(self.load("gate.json")["categories"]), list(CATEGORIES))

    def test_build_writes_rc_label_map_fields(self):
        self.build()
        gate = self.load("gate.json")
        self.assertEqual(gate["seeds"], SEEDS)
        self.assertEqual(gate["stale_rows"], 0)
        for row in gate["categories"].values():
            self.assertEqual(set(row), set(ROW_KEYS))
        for row in self.load("thresholds.json")["thresholds"].values():
            self.assertEqual(set(row), {"threshold", "frozen_at", "tune_n"})
        self.assertIsNone(self.load("thresholds.json")["thresholds"]["credentials"]["threshold"])
        self.assertEqual(self.load("MANIFEST.json")["min_agenscan"], "1.0.0")

    def test_raw_thresholds_file_is_ignored(self):
        self.build()
        self.assertNotIn("labels", self.load("thresholds.json"))
        self.assertIn("thresholds", self.load("thresholds.json"))

    def test_build_refuses_null_threshold_when_covered(self):
        thresholds, gate = label_maps()
        thresholds["hr_data"]["threshold"] = None
        with self.assertRaises(ValueError) as ctx:
            self.build(thresholds=thresholds, gate=gate)
        self.assertIn("hr_data", str(ctx.exception))

    def test_build_refuses_null_gate_and_missing_keys(self):
        thresholds, gate = label_maps()
        gate["hr_data"]["gate"] = None
        with self.assertRaises(ValueError):
            self.build(thresholds=thresholds, gate=gate)
        thresholds, gate = label_maps()
        del gate["hr_data"]["recall_low"]
        with self.assertRaises(ValueError):
            self.build(thresholds=thresholds, gate=gate)

    def test_build_refuses_unrounded_threshold(self):
        thresholds, gate = label_maps()
        thresholds["hr_data"]["threshold"] = 0.123
        with self.assertRaises(ValueError):
            self.build(thresholds=thresholds, gate=gate)

    def test_build_default_chunk_follows_constants(self):
        with mock.patch.object(classifier, "MAX_CHUNKS", classifier.MAX_CHUNKS + 1):
            self.build()
        want = classifier.MAX_CHUNKS + 1
        for name in ("MANIFEST.json", "thresholds.json", "gate.json"):
            self.assertEqual(self.load(name)["chunk"]["max_chunks"], want, name)


class InputsDirTests(Base):
    def make_inputs(self, **over):
        """Build once to learn the weights hash, then write inputs for it."""
        self.build()
        weights = self.load("thresholds.json")["weights_sha256"]
        chunk = {"tokens": classifier.CHUNK_TOKENS, "max_chunks": classifier.MAX_CHUNKS,
                 "max_chars": classifier.MAX_CHARS}
        thresholds, gate = label_maps()
        t = {"thresholds": thresholds, "weights_sha256": weights, "gate_set": "synthetic", "chunk": dict(chunk),
             "scored_with": {"commit": "abc", "golden": "golden.json"}}
        g = {"categories": gate, "weights_sha256": weights, "gate_set": "synthetic", "chunk": dict(chunk),
             "seeds": SEEDS, "stale_rows": 3}
        t.update(over.get("t", {}))
        t_text = json.dumps(t, indent=1)
        g["thresholds_sha256"] = hashlib.sha256(t_text.encode()).hexdigest()  # as `evaluate gate` records it
        g.update(over.get("g", {}))
        inputs = self.tmp / "inputs"
        inputs.mkdir(exist_ok=True)
        (inputs / "thresholds.json").write_text(t_text)
        (inputs / "gate.json").write_text(json.dumps(g, indent=1))
        (inputs / "golden.json").write_text("{}")
        self.out = self.tmp / "out2"
        return inputs

    def build_from(self, inputs, **kw):
        args = dict(seeds=SEEDS, min_agenscan="1.0.0", inputs_dir=inputs, versions=VERSIONS)
        args.update(kw)
        return build_model_package(self.src, self.out, "1.0.0rc1", "synthetic", **args)

    def test_inputs_are_copied_byte_for_byte(self):
        inputs = self.make_inputs()
        self.build_from(inputs)
        for name in ("thresholds.json", "gate.json"):
            self.assertEqual((self.out / name).read_bytes(), (inputs / name).read_bytes())
        self.assertFalse((self.out / "golden.json").exists())

    def test_build_refuses_thresholds_for_other_weights(self):
        inputs = self.make_inputs(t={"weights_sha256": "0" * 64})
        with self.assertRaises(ValueError) as ctx:
            self.build_from(inputs)
        self.assertIn("weights_sha256", str(ctx.exception))

    def test_build_refuses_a_gate_made_with_other_thresholds(self):
        for value in ("0" * 64, None):
            with self.subTest(value=value):
                inputs = self.make_inputs(g={"thresholds_sha256": value})
                with self.assertRaisesRegex(ValueError, "thresholds_sha256"):
                    self.build_from(inputs)
        inputs = self.make_inputs()
        (inputs / "thresholds.json").write_text((inputs / "thresholds.json").read_text() + "\n")  # changed after gate
        with self.assertRaisesRegex(ValueError, "thresholds_sha256"):
            self.build_from(inputs)

    def test_build_refuses_seeds_mismatch(self):
        inputs = self.make_inputs()
        with self.assertRaises(ValueError):
            self.build_from(inputs, seeds={"numpy": 9, "random": 2, "torch": 3})

    def test_build_takes_chunk_from_inputs(self):
        chunk = {"tokens": classifier.CHUNK_TOKENS, "max_chunks": classifier.MAX_CHUNKS + 1,
                 "max_chars": classifier.MAX_CHARS}
        inputs = self.make_inputs(t={"chunk": chunk}, g={"chunk": chunk})
        self.build_from(inputs)
        self.assertEqual(self.load("MANIFEST.json")["chunk"]["max_chunks"], classifier.MAX_CHUNKS + 1)

    def test_build_refuses_chunk_mismatch(self):
        other = {"tokens": classifier.CHUNK_TOKENS, "max_chunks": classifier.MAX_CHUNKS + 1,
                 "max_chars": classifier.MAX_CHARS}
        inputs = self.make_inputs(g={"chunk": other})
        with self.assertRaises(ValueError) as ctx:
            self.build_from(inputs)
        self.assertIn(str(classifier.MAX_CHUNKS), str(ctx.exception))
        self.assertIn(str(classifier.MAX_CHUNKS + 1), str(ctx.exception))
        inputs = self.make_inputs()
        with self.assertRaises(ValueError) as ctx:
            self.build_from(inputs, chunk=other)
        self.assertIn(str(classifier.MAX_CHUNKS + 1), str(ctx.exception))

    def test_build_refuses_null_threshold_when_covered_in_inputs(self):
        thresholds, _ = label_maps()
        thresholds["hr_data"]["threshold"] = None
        inputs = self.make_inputs(t={"thresholds": thresholds})
        with self.assertRaises(ValueError):
            self.build_from(inputs)


class PackageDataTests(unittest.TestCase):
    def test_package_data_lists_model_files(self):
        data = tomllib.loads((ROOT / "packaging/agenscan-model/pyproject.toml").read_text())
        self.assertEqual(data["tool"]["setuptools"]["package-data"]["agenscan_model"],
                         ["*.json", "*.safetensors", "*.md"])
        self.assertEqual(data["project"]["name"], "agenscan-model")

    def test_licence_files_ship_in_the_model_wheel(self):
        folder = ROOT / "packaging/agenscan-model"
        data = tomllib.loads((folder / "pyproject.toml").read_text())
        self.assertEqual(data["project"]["license-files"], ["LICENSE", "NOTICE"])
        self.assertIn("setuptools>=77", data["build-system"]["requires"])
        self.assertEqual((folder / "LICENSE").read_bytes(), (ROOT / "LICENSE").read_bytes())
        notice = (folder / "NOTICE").read_text()
        self.assertIn("Copyright (c) 2024 Thomas van Dongen", notice)
        self.assertIn("potion-base-8M by Minish Lab", notice)
        self.assertIn("Permission is hereby granted, free of charge, to any person obtaining a copy", notice)
        self.assertIn('THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND', notice)

    @requires_setuptools(77)
    def test_model_wheel_builds_with_both_licence_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dist = Path(tmp) / "src", Path(tmp) / "dist"
            shutil.copytree(ROOT / "packaging/agenscan-model", src)
            subprocess.run([sys.executable, "-c", f"from setuptools import build_meta; build_meta.build_wheel({str(dist)!r})"],
                           cwd=src, check=True, capture_output=True)
            (wheel,) = dist.glob("*.whl")
            with zipfile.ZipFile(wheel) as z:
                licences = sorted(n.split("/licenses/", 1)[1] for n in z.namelist() if "/licenses/" in n)
                outside = [n for n in z.namelist() if not n.startswith(("agenscan_model/", "agenscan_model-"))]
        self.assertEqual(licences, ["LICENSE", "NOTICE"])
        self.assertEqual(outside, [])

    def test_ci_model_job_builds_the_model_wheel(self):
        text = (ROOT / ".github/workflows/test.yml").read_text()
        job = text[text.index("\n  model:\n"):text.index("\n  package:\n")]
        self.assertIn('AGENSCAN_REQUIRE_MODEL: "1"', job)
        install = next(line for line in job.splitlines() if "pip install" in line)
        self.assertIn('"setuptools>=77"', install)

    def test_requires_setuptools_fails_instead_of_skip_in_the_model_job(self):
        code = ("from tests import needs; f = lambda: 0; g = needs.requires_setuptools(10 ** 6)(f); "
                "print(g is f, getattr(g, '__unittest_skip__', False))")
        for flag, want in (("1", "True False"), (None, "False True")):
            env = {k: v for k, v in os.environ.items() if k != "AGENSCAN_REQUIRE_MODEL"}
            if flag:
                env["AGENSCAN_REQUIRE_MODEL"] = flag
            out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True,
                                 timeout=60, check=True).stdout
            self.assertEqual(out.strip(), want, flag)

    def test_pinned_manifest_is_a_literal_pair_for_the_release_check(self):
        pin = ast.literal_eval(next(
            n.value for n in ast.parse((ROOT / "agenscan/classifier.py").read_text()).body
            if isinstance(n, ast.Assign) and n.targets[0].id == "PINNED_MANIFEST"))
        self.assertEqual(pin, classifier.PINNED_MANIFEST)
        self.assertRegex(pin[1], r"^[0-9a-f]{64}$")
        self.assertEqual((classifier.MAX_CHARS, classifier.CHUNK_TOKENS, classifier.MAX_CHUNKS),
                         (32_768, 512, 8))


if __name__ == "__main__":
    unittest.main()
