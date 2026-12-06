"""A tiny local model for tests: its scores can be computed by hand (stdlib only).

Vocabulary: [PAD] [UNK] [CLS] [SEP] [MASK] hello code acquisition board salary client password ##s.
Embeddings have 4 dimensions. `hello`, `code` and `##s` are zero rows (filler); each signal word is one
axis: 0 = acquisition/board (strategy_mna), 1 = salary (hr_data), 2 = client (customer_data),
3 = password (credentials). The hidden layer is the 4x4 identity with ReLU. The output layer has weight
+12 from each axis to its label and bias -5 for every label. So a signal chunk scores sigmoid(7) = 0.9991
and a filler-only chunk scores sigmoid(-5) = 0.0067.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path
from unittest import mock

from agenscan import classifier
from agenscan.rules import CATEGORIES
from training import safetensors_io
from training.build_model_package import GATE_KEYS, VERSION_NAMES, build_model_package

VOCAB = ("[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]", "hello", "code", "acquisition", "board", "salary",
         "client", "password", "##s")
SPECIALS = VOCAB[:5]
DIM = 4
AXES = {"acquisition": 0, "board": 0, "salary": 1, "client": 2, "password": 3}
AXIS_LABELS = ("strategy_mna", "hr_data", "customer_data", "credentials")
WEIGHT = 12.0
BIAS = -5.0
THRESHOLD = 0.5
NOT_COVERED = ("customer_data", "credentials")
SEEDS = {"numpy": 0, "random": 0, "torch": 0}
VERSIONS = dict.fromkeys(VERSION_NAMES, "0.0.0")


def _tensor(shape, values):
    return ("F32", list(shape), struct.pack(f"<{len(values)}f", *values))


def _json_bytes(doc) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def tokenizer_bytes() -> bytes:
    """The tokenizer.json of the fixture: BERT uncased WordPiece over VOCAB."""
    return _json_bytes({
        "version": "1.0",
        "added_tokens": [{"id": VOCAB.index(t), "content": t, "single_word": False, "lstrip": False,
                          "rstrip": False, "normalized": False, "special": True} for t in SPECIALS],
        "normalizer": {"type": "BertNormalizer", "clean_text": True, "handle_chinese_chars": True,
                       "strip_accents": None, "lowercase": True},
        "pre_tokenizer": {"type": "BertPreTokenizer"},
        "model": {"type": "WordPiece", "unk_token": "[UNK]", "continuing_subword_prefix": "##",
                  "max_input_chars_per_word": 100, "vocab": {t: i for i, t in enumerate(VOCAB)}},
    })


def embeddings() -> list[list[float]]:
    rows = []
    for token in VOCAB:
        row = [0.0] * DIM
        if token in AXES:
            row[AXES[token]] = 1.0
        rows.append(row)
    return rows


def output_layer(classes) -> tuple[list[list[float]], list[float]]:
    """(weight rows, bias) of the output layer, one row per class in `classes` order."""
    weight = []
    for name in classes:
        row = [0.0] * DIM
        if name in AXIS_LABELS:
            row[AXIS_LABELS.index(name)] = WEIGHT
        weight.append(row)
    return weight, [BIAS] * len(classes)


def label_maps() -> tuple[dict, dict]:
    """thresholds and gate maps by the Task 4 null rule."""
    thresholds, gate = {}, {}
    for name in CATEGORIES:
        covered = name not in NOT_COVERED
        thresholds[name] = {"threshold": THRESHOLD if covered else None, "frozen_at": None, "tune_n": None}
        row = dict.fromkeys(GATE_KEYS)
        row.update(precision=0.9, recall=0.8, n_pos=10, gate="covered" if covered else "not_covered")
        gate[name] = row
    return thresholds, gate


def _write_raw(src: Path) -> Path:
    """A model2vec save_pretrained folder: head classes and rows in alphabetical order."""
    classes = sorted(CATEGORIES)
    weight, bias = output_layer(classes)
    identity = [1.0 if i == j else 0.0 for i in range(DIM) for j in range(DIM)]
    head = {
        "head.0.weight": _tensor([DIM, DIM], identity), "head.0.bias": _tensor([DIM], [0.0] * DIM),
        "head.2.weight": _tensor([len(classes), DIM], [v for row in weight for v in row]),
        "head.2.bias": _tensor([len(classes)], bias),
    }
    src.mkdir(parents=True, exist_ok=True)
    (src / "model.safetensors").write_bytes(safetensors_io.write(
        {"embeddings": _tensor([len(VOCAB), DIM], [v for row in embeddings() for v in row])}))
    (src / "head.safetensors").write_bytes(safetensors_io.write(head))
    (src / "tokenizer.json").write_bytes(tokenizer_bytes())
    (src / "config.json").write_bytes(_json_bytes({
        "normalize": True, "max_length": classifier.CHUNK_TOKENS, "embedding_dtype": "float32",
        "head_config": {"classes": classes, "n_layers": 2, "activation": "sigmoid"}}))
    return src


def _make_alphabetical(folder: Path) -> None:
    """Undo the build's reorder: alphabetical head rows and classes, as model2vec writes them."""
    classes = sorted(CATEGORIES)
    tensors = safetensors_io.read((folder / "head.safetensors").read_bytes())
    weight, bias = output_layer(classes)
    tensors["head.2.weight"] = _tensor([len(classes), DIM], [v for row in weight for v in row])
    tensors["head.2.bias"] = _tensor([len(classes)], bias)
    (folder / "head.safetensors").write_bytes(safetensors_io.write(tensors))
    config = read_json(folder, "config.json")
    config["head"]["classes"] = classes
    write_json(folder, "config.json", config)


def make_model(folder, version: str = "0.0.0rc0", class_order: str = "categories") -> str:
    """Build the fixture package into `folder` (missing or empty); return its manifest SHA-256."""
    if class_order not in ("categories", "alphabetical"):
        raise ValueError(f"class_order must be 'categories' or 'alphabetical', got {class_order!r}")
    folder = Path(folder)
    thresholds, gate = label_maps()
    with tempfile.TemporaryDirectory() as tmp:
        src = _write_raw(Path(tmp) / "raw")
        build_model_package(src, folder, version, "synthetic", min_agenscan="0.0.0", seeds=SEEDS,
                            thresholds=thresholds, gate=gate, versions=VERSIONS)
    if class_order == "alphabetical":
        _make_alphabetical(folder)
    return repin(folder)


def read_json(folder, name: str):
    return json.loads((Path(folder) / name).read_bytes())


def write_json(folder, name: str, doc) -> None:
    (Path(folder) / name).write_bytes(_json_bytes(doc))


def repin(folder) -> str:
    """Rewrite the `files` hashes in MANIFEST.json after a test edits a file; return the new hash."""
    folder = Path(folder)
    manifest = read_json(folder, "MANIFEST.json")
    manifest["files"] = {name: hashlib.sha256((folder / name).read_bytes()).hexdigest()
                         for name in manifest["files"]}
    data = _json_bytes(manifest)
    (folder / "MANIFEST.json").write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def pin_of(folder) -> tuple[str, str]:
    data = (Path(folder) / "MANIFEST.json").read_bytes()
    return json.loads(data)["version"], hashlib.sha256(data).hexdigest()


@contextlib.contextmanager
def pinned(folder):
    """Pin the fixture: patch PINNED_MANIFEST with its version and manifest hash."""
    with mock.patch.object(classifier, "PINNED_MANIFEST", pin_of(folder)):
        yield


def stub_main_cmd(folder, argv) -> list[str]:
    """A command that runs agen-scan's main(argv) with PINNED_MANIFEST set to the fixture."""
    code = ("import sys\n"
            "from agenscan import classifier\n"
            f"classifier.PINNED_MANIFEST = {pin_of(folder)!r}\n"
            "import agenscan.__main__\n"
            f"sys.exit(agenscan.__main__.main({list(argv)!r}))\n")
    return [sys.executable, "-c", code]
