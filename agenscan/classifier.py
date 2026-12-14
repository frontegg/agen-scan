"""The local model classifier: integrity-checked loader, numpy forward pass and the batched Scorer.

Importing this module must stay free of numpy and of every heavy import. Only `load()` and
`load_unpinned()` import numpy, after they set the thread variables (design §4.5).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import struct
import sys
from pathlib import Path

from agenscan.rules import CATEGORIES
from agenscan.wordpiece import WordPiece

# Thresholds are valid only for the chunk values they were tuned with. MANIFEST.json,
# thresholds.json and gate.json record them, and load() checks them against these.
MAX_CHARS = 32_768
CHUNK_TOKENS = 512
MAX_CHUNKS = 8

# (version, sha256 of MANIFEST.json) of the one agenscan-model this core release uses.
# The pin is the model of every image, also a pre-release pin such as the rc1 candidate below: image.yml
# downloads the wheel from the GitHub release model-v<version>, and the model extra in pyproject.toml must
# match it. A pre-release pin goes into sha-<commit> images and an rc version release (X.Y.ZrcN: its image and
# PyPI). A final version release and the hand-labelled gate need a final pin (verify_release.py). The release PR
# of the final version sets the final pin.
PINNED_MANIFEST = ("1.0.0rc1", "f27de70fb643a629d96e733c3049203efb1adb2871836333fb86bae5a620d165")

# Labels that never fire, whatever the model says (design §4.4). It can only turn labels off.
DISABLED_LABELS = frozenset({"credentials"})

THREAD_VARS = ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "VECLIB_MAXIMUM_THREADS")

MODEL_NAME = "potion-8M"
MODEL_FILES = ("model.safetensors", "head.safetensors", "tokenizer.json", "config.json",
               "thresholds.json", "gate.json")
THRESHOLD_KEYS = ("threshold", "frozen_at", "tune_n")
GATE_KEYS = ("precision", "precision_low", "precision_high", "recall", "recall_low", "recall_high",
             "n_pos", "n_flagged", "false_alarm", "gate")
GATES = ("covered", "not_covered")
GATE_SETS = ("synthetic", "hand-labelled")

# True after _import_numpy() set the thread variables and then imported numpy itself.
_threads_set_before_numpy = False


class ClassifierError(Exception):
    """The local model cannot be used (exit 2). The message names the model folder."""


class ModelNotInstalled(ClassifierError):
    """No agenscan_model package and no --model-dir."""


class NumpyError(ClassifierError):
    """numpy is missing or cannot be imported (exit 2). The message starts with "numpy: "."""


def _chunk_values() -> dict:
    return {"tokens": CHUNK_TOKENS, "max_chunks": MAX_CHUNKS, "max_chars": MAX_CHARS}


def installed(model_dir: str | None) -> bool:
    """True when --model-dir is given or agenscan_model can be imported. numpy is not part of it.

    A module already in sys.modules imports, so it counts as installed. This check comes before
    find_spec, which raises ValueError for such a module without a __spec__. _folder() then reads its
    MODEL_DIR or raises ClassifierError, so load() never lets a ValueError out (exit 1).
    """
    if model_dir is not None or sys.modules.get("agenscan_model") is not None:
        return True
    return importlib.util.find_spec("agenscan_model") is not None


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(folder: Path, name: str) -> bytes:
    path = folder / name
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        raise ClassifierError(f"{path}: {name} is missing from the local model folder") from None
    except OSError as exc:
        raise ClassifierError(f"{path}: cannot read {name}: {exc.strerror or exc}") from None


def _folder(model_dir: str | None) -> Path:
    """The model folder: --model-dir, else the installed agenscan_model package."""
    if PINNED_MANIFEST is None:
        raise ClassifierError("this release has no local model")
    if not installed(model_dir):
        raise ModelNotInstalled("the local model is not installed")
    if model_dir is not None:
        return Path(model_dir)
    try:
        import agenscan_model
        return Path(agenscan_model.MODEL_DIR)
    except Exception as exc:
        raise ClassifierError(f"agenscan_model: cannot find the model folder ({type(exc).__name__})") from None


def _check_manifest_hash(folder: Path, raw: bytes, want: str | None) -> str:
    sha = _sha256(raw)
    if want is not None and sha != want:
        raise ClassifierError(f"{folder / 'MANIFEST.json'}: MANIFEST.json has SHA-256 {sha}, expected {want}")
    return sha


def _parse_json(folder: Path, name: str, raw: bytes) -> dict:
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ClassifierError(f"{folder / name}: {name} is not valid JSON ({exc})") from None
    if not isinstance(doc, dict):
        raise ClassifierError(f"{folder / name}: {name} is not a JSON object")
    return doc


def _pinned_manifest(folder: Path) -> tuple[dict, str]:
    """Hash the raw MANIFEST.json bytes, compare with the pin, then parse them."""
    pin_version, pin_sha = PINNED_MANIFEST
    raw = _read(folder, "MANIFEST.json")
    sha = _check_manifest_hash(folder, raw, pin_sha)
    manifest = _parse_json(folder, "MANIFEST.json", raw)
    if manifest.get("version") != pin_version:
        raise ClassifierError(f"{folder / 'MANIFEST.json'}: version {manifest.get('version')!r}, "
                              f"this release needs {pin_version}")
    return manifest, sha


def verified_manifest(model_dir: str | None) -> dict:
    """The pinned and verified MANIFEST.json. Reads no other file and imports no numpy."""
    return _pinned_manifest(_folder(model_dir))[0]


def peak_rss_mb() -> float | None:
    """Peak resident memory of this process in MB, or None where `resource` is missing (Windows)."""
    try:
        import resource
    except ImportError:
        return None
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    divisor = 1024 * 1024 if sys.platform == "darwin" else 1024  # bytes on macOS, KB on Linux
    return round(rss / divisor, 1)


def platform_info() -> dict:
    """{"platform", "blas"} without the `platform` module, a process or a socket. Never imports numpy."""
    uname = getattr(os, "uname", None)
    machine = uname().machine if uname is not None else os.environ.get("PROCESSOR_ARCHITECTURE", "")
    blas = None
    numpy = sys.modules.get("numpy")
    if numpy is not None:
        try:
            name = numpy.show_config(mode="dicts")["Build Dependencies"]["blas"]["name"]
            blas = name if isinstance(name, str) else None
        except Exception:
            blas = None
    return {"platform": f"{sys.platform}-{machine}", "blas": blas}


def lower_priority(on_error=None) -> bool:
    """Run the scan at a lower CPU priority. Never raises: returns True when it worked, else False.

    On a failure, `on_error(exc)` (when given) gets the exception, so the caller can say so once."""
    try:
        if sys.platform == "win32":
            import ctypes
            kernel32 = ctypes.windll.kernel32
            if not kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), 0x4000):  # BELOW_NORMAL_PRIORITY_CLASS
                raise OSError("SetPriorityClass failed")
        else:
            os.nice(10)
    except Exception as exc:
        if on_error is not None:
            on_error(exc)
        return False
    return True


def _numpy_message(exc: BaseException) -> str:
    return f"numpy: cannot import numpy ({type(exc).__name__}: {exc}); the local model needs numpy"


def numpy_error() -> "NumpyError | None":
    """The NumpyError that load() raises when numpy cannot be found, else None. Looks numpy up, no import."""
    if sys.modules.get("numpy") is not None:
        return None
    try:
        if importlib.util.find_spec("numpy") is not None:
            return None
    except ValueError:  # in sys.modules without a __spec__: it imports
        return None
    return NumpyError(_numpy_message(ModuleNotFoundError("No module named 'numpy'")))


def _import_numpy():
    """Set the thread variables, then import numpy. Returns (numpy, threads_trusted)."""
    global _threads_set_before_numpy
    trusted = sys.modules.get("numpy") is None or _threads_set_before_numpy
    if not trusted:
        print("warning: numpy was imported before the local model set its thread variables; "
              "the thread count is not trusted", file=sys.stderr)
    for name in THREAD_VARS:
        os.environ[name] = "1"
    try:
        import numpy
    except MemoryError:
        raise
    except Exception as exc:  # ImportError, and a broken numpy (RuntimeError from its BLAS or Accelerate check)
        raise NumpyError(_numpy_message(exc)) from None
    if trusted:
        _threads_set_before_numpy = True
    return numpy, trusted


def _safetensors(np, folder: Path, name: str, raw: bytes) -> dict:
    """{tensor name: float32 array} from the bytes that were hashed (F32 only, no memmap)."""
    def fail(why):
        return ClassifierError(f"{folder / name}: {name} {why}")
    if len(raw) < 8:
        raise fail("is shorter than its header")
    (size,) = struct.unpack("<Q", raw[:8])
    if 8 + size > len(raw):
        raise fail("has a header longer than the file")
    try:
        header = json.loads(raw[8:8 + size])
    except ValueError:
        raise fail("has a header that is not JSON") from None
    if not isinstance(header, dict):
        raise fail("has a header that is not an object")
    base, out = 8 + size, {}
    for key, entry in header.items():
        if key == "__metadata__":
            continue
        try:
            dtype, shape, (start, end) = entry["dtype"], [int(d) for d in entry["shape"]], entry["data_offsets"]
        except (KeyError, TypeError, ValueError):
            raise fail(f"has a bad header entry for {key}") from None
        if dtype != "F32":
            raise fail(f"has {key} as {dtype}; only F32 is supported")
        count = 1
        for dim in shape:
            count *= dim
        if not (isinstance(start, int) and isinstance(end, int) and 0 <= start <= end <= len(raw) - base) \
                or end - start != count * 4:
            raise fail(f"has bad offsets for {key}")
        out[key] = np.frombuffer(raw, dtype="<f4", count=count, offset=base + start).reshape(shape)
    return out


class Classifier:
    """The loaded local model. `chunks()` tokenizes one text; `score()` scores chunks."""

    name = MODEL_NAME

    def __init__(self, *, np, folder, manifest, manifest_sha256, tokenizer, embeddings, layers, normalize,
                 thresholds, gate, threads_trusted):
        self._np = np
        self.folder = str(folder)
        self.version = manifest["version"]
        self.manifest_sha256 = manifest_sha256
        self.gate_set = manifest["gate_set"]
        self.threads_trusted = threads_trusted
        self.gate = gate
        self.thresholds = thresholds
        self._tokenizer = tokenizer
        self._embeddings = embeddings
        self._layers = layers
        self._normalize = normalize

    def chunks(self, text: str) -> tuple[list[list[int]], bool]:
        """Token chunks of one text and whether the text was cut (by MAX_CHARS or MAX_CHUNKS).

        The text is cut at MAX_CHARS before it is tokenized; [UNK] ids are dropped, then the ids are
        split into chunks of CHUNK_TOKENS; only the first MAX_CHUNKS chunks are kept.
        """
        cut = len(text) > MAX_CHARS
        ids = [token for token, _, _ in self._tokens(text)]
        chunks = [ids[i:i + CHUNK_TOKENS] for i in range(0, len(ids), CHUNK_TOKENS)]
        if len(chunks) > MAX_CHUNKS:
            chunks, cut = chunks[:MAX_CHUNKS], True
        return chunks, cut

    def _tokens(self, text: str) -> list[tuple[int, int, int]]:
        """(id, start, end) of each token that chunks() keeps: the text cut at MAX_CHARS, [UNK] dropped."""
        unk = self._tokenizer.unk_id
        return [t for t in self._tokenizer.encode_spans(text[:MAX_CHARS]) if t[0] != unk]

    def chunk_span(self, text: str, index: int) -> tuple[int, int] | None:
        """The character span (start, end) of chunk `index` of `text`, as chunks() makes it; None if no such chunk.

        The same tokens as chunks() (one code path): from the start of the word of its first token to the end
        of the word of its last token; the last chunk of the text runs to the end of the text that was read
        (MAX_CHARS), so [UNK] words after its last token are in it too."""
        if index < 0 or index >= MAX_CHUNKS:
            return None
        tokens = self._tokens(text)
        end = (index + 1) * CHUNK_TOKENS
        part = tokens[index * CHUNK_TOKENS:end]
        if not part:
            return None
        return part[0][1], part[-1][2] if end < len(tokens) else min(len(text), MAX_CHARS)

    def score(self, chunks: list[list[int]]) -> list[list[float]]:
        """10 scores per chunk in CATEGORIES order, rounded to 4 decimals, as Python floats.

        Per chunk: mean of its embedding rows; L2-normalize (floor 1e-12) when `normalize`; each hidden
        Linear layer, then ReLU; the output Linear layer, then sigmoid. The maths runs in float64.
        """
        np = self._np
        if not chunks:
            return []
        x = np.empty((len(chunks), self._embeddings.shape[1]), dtype=np.float64)
        for i, ids in enumerate(chunks):
            if not ids:
                raise ValueError("empty chunk")
            x[i] = self._embeddings[ids].sum(axis=0, dtype=np.float64) / len(ids)
        if self._normalize:
            x = x / np.maximum(np.linalg.norm(x, axis=1, keepdims=True), 1e-12)
        *hidden, (w_out, b_out) = self._layers
        for w, b in hidden:
            x = np.maximum(x @ w.T + b, 0.0)
        p = 1.0 / (1.0 + np.exp(-(x @ w_out.T + b_out)))
        return [[round(v, 4) for v in row] for row in p.tolist()]

    def fires(self, label: str, score: float) -> bool:
        """A label fires when it is not disabled, its gate is covered and score >= threshold (that order)."""
        if label in DISABLED_LABELS or self.gate[label]["gate"] != "covered":
            return False
        threshold = self.thresholds[label]
        return threshold is not None and score >= threshold


def _check_chunk(folder: Path, name: str, doc: dict) -> None:
    if doc.get("chunk") != _chunk_values():
        raise ClassifierError(f"{folder / name}: {name} chunk {doc.get('chunk')!r} is not the chunk of this "
                              f"release {_chunk_values()}")


def _check_rows(folder: Path, name: str, rows, keys) -> dict:
    if not isinstance(rows, dict) or list(rows) != list(CATEGORIES):
        found = list(rows) if isinstance(rows, dict) else rows
        raise ClassifierError(f"{folder / name}: {name} must name the categories in this order: "
                              f"{list(CATEGORIES)}, got {found!r}")
    for label, row in rows.items():
        if not isinstance(row, dict) or set(row) != set(keys):
            got = sorted(row) if isinstance(row, dict) else row
            raise ClassifierError(f"{folder / name}: {name} {label} must have exactly the keys {list(keys)}, "
                                  f"got {got!r}")
    return rows


def _check_manifest(folder: Path, manifest: dict) -> dict:
    """The MANIFEST.json fields; returns its `files` map."""
    where = folder / "MANIFEST.json"
    version, gate_set = manifest.get("version"), manifest.get("gate_set")
    if manifest.get("format") != 1:
        raise ClassifierError(f"{where}: MANIFEST.json format {manifest.get('format')!r} is not supported")
    if not isinstance(version, str) or not version:
        raise ClassifierError(f"{where}: MANIFEST.json version {version!r} is not a version")
    if manifest.get("categories") != list(CATEGORIES):
        raise ClassifierError(f"{where}: MANIFEST.json categories must be {list(CATEGORIES)}, "
                              f"got {manifest.get('categories')!r}")
    if gate_set not in GATE_SETS:
        raise ClassifierError(f"{where}: MANIFEST.json gate_set {gate_set!r} is not one of {GATE_SETS}")
    if gate_set == "synthetic" and "rc" not in version:
        raise ClassifierError(f"{where}: version {version} is a final version, but its gate_set is synthetic")
    _check_chunk(folder, "MANIFEST.json", manifest)
    files = manifest.get("files")
    if not isinstance(files, dict):
        raise ClassifierError(f"{where}: MANIFEST.json has no files map")
    for name in files:
        if name not in MODEL_FILES:
            raise ClassifierError(f"{where}: MANIFEST.json names a file that is not a model file: {name}")
    for name in MODEL_FILES:
        if name not in files:
            raise ClassifierError(f"{where}: MANIFEST.json does not name {name}")
    return files


def _head_layers(np, folder: Path, raw: bytes, head_cfg: dict, dim: int) -> list:
    """[(weight, bias)] of the Linear layers, sorted by their integer index, as float64."""
    where = folder / "head.safetensors"
    tensors = _safetensors(np, folder, "head.safetensors", raw)
    indexes = set()
    for key in tensors:
        prefix, _, kind = key.rpartition(".")
        head, _, index = prefix.partition(".")
        if head != "head" or not index.isdigit() or kind not in ("weight", "bias"):
            raise ClassifierError(f"{where}: head.safetensors has an unknown tensor {key}")
        indexes.add(int(index))
    if len(indexes) != head_cfg.get("linear_layers"):
        raise ClassifierError(f"{where}: head.safetensors has {len(indexes)} layers, config.json names "
                              f"{head_cfg.get('linear_layers')!r}")
    layers, width = [], dim
    for index in sorted(indexes):
        w, b = tensors.get(f"head.{index}.weight"), tensors.get(f"head.{index}.bias")
        if w is None or b is None or w.ndim != 2 or b.shape != (w.shape[0],) or w.shape[1] != width:
            raise ClassifierError(f"{where}: head.safetensors layer {index} does not fit (input {width})")
        layers.append((w.astype(np.float64), b.astype(np.float64)))
        width = w.shape[0]
    if width != len(CATEGORIES):
        raise ClassifierError(f"{where}: head.safetensors has {width} outputs, there are "
                              f"{len(CATEGORIES)} categories")
    return layers


def _label_maps(folder: Path, gate_set: str, t_raw: bytes, g_raw: bytes) -> tuple[dict, dict]:
    """(thresholds {label: float | None}, gate {label: row}) after the §4.2 checks."""
    t_doc = _parse_json(folder, "thresholds.json", t_raw)
    g_doc = _parse_json(folder, "gate.json", g_raw)
    for name, doc in (("thresholds.json", t_doc), ("gate.json", g_doc)):
        _check_chunk(folder, name, doc)
        if doc.get("gate_set") != gate_set:
            raise ClassifierError(f"{folder / name}: {name} gate_set {doc.get('gate_set')!r} is not the "
                                  f"MANIFEST.json gate_set {gate_set!r}")
    t_rows = _check_rows(folder, "thresholds.json", t_doc.get("thresholds"), THRESHOLD_KEYS)
    gate = _check_rows(folder, "gate.json", g_doc.get("categories"), GATE_KEYS)
    thresholds = {}
    for label in CATEGORIES:
        state, value = gate[label]["gate"], t_rows[label]["threshold"]
        if state not in GATES:
            raise ClassifierError(f"{folder / 'gate.json'}: gate.json {label} gate {state!r} is not one of {GATES}")
        if value is None:
            if state != "not_covered":
                raise ClassifierError(f"{folder / 'thresholds.json'}: thresholds.json {label} threshold is "
                                      "null, but its gate is covered")
        elif isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ClassifierError(f"{folder / 'thresholds.json'}: thresholds.json {label} threshold "
                                  f"{value!r} is not a number")
        thresholds[label] = None if value is None else float(value)
    return thresholds, gate


def _load(folder: Path, *, pinned: bool, expect_sha256: str | None = None,
          thresholds_override: dict | None = None) -> Classifier:
    np, trusted = _import_numpy()
    if pinned:
        manifest, sha = _pinned_manifest(folder)
    else:
        raw = _read(folder, "MANIFEST.json")
        sha = _check_manifest_hash(folder, raw, expect_sha256)
        manifest = _parse_json(folder, "MANIFEST.json", raw)
    files = _check_manifest(folder, manifest)

    # Read each file once, hash those bytes, then parse the same bytes.
    raw = {}
    for name in MODEL_FILES:
        data = _read(folder, name)
        if _sha256(data) != files[name]:
            raise ClassifierError(f"{folder / name}: {name} was changed (its SHA-256 is not the one in "
                                  "MANIFEST.json)")
        raw[name] = data

    try:
        tokenizer = WordPiece(raw["tokenizer.json"])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ClassifierError(f"{folder / 'tokenizer.json'}: tokenizer.json cannot be used ({exc})") from None

    config = _parse_json(folder, "config.json", raw["config.json"])
    head_cfg = config.get("head")
    if not isinstance(head_cfg, dict) or head_cfg.get("classes") != list(CATEGORIES):
        got = head_cfg.get("classes") if isinstance(head_cfg, dict) else None
        raise ClassifierError(f"{folder / 'config.json'}: config.json head classes must be "
                              f"{list(CATEGORIES)}, got {got!r}")
    if head_cfg.get("hidden_activation") != "relu" or head_cfg.get("output_activation") != "sigmoid":
        raise ClassifierError(f"{folder / 'config.json'}: config.json head must use relu, then sigmoid")
    if not isinstance(config.get("normalize"), bool):
        raise ClassifierError(f"{folder / 'config.json'}: config.json normalize must be true or false")

    model = _safetensors(np, folder, "model.safetensors", raw["model.safetensors"])
    embeddings = model.get("embeddings")
    if set(model) != {"embeddings"} or embeddings.ndim != 2:
        raise ClassifierError(f"{folder / 'model.safetensors'}: model.safetensors must hold one 2-D tensor "
                              f"named embeddings, got {sorted(model)}")
    top_id = max(tokenizer.vocab.values())
    if top_id >= embeddings.shape[0]:
        raise ClassifierError(f"{folder / 'model.safetensors'}: model.safetensors has {embeddings.shape[0]} "
                              f"rows, tokenizer.json has ids up to {top_id}")
    layers = _head_layers(np, folder, raw["head.safetensors"], head_cfg, embeddings.shape[1])

    thresholds, gate = _label_maps(folder, manifest["gate_set"], raw["thresholds.json"], raw["gate.json"])
    for label, value in (thresholds_override or {}).items():
        if label not in thresholds or isinstance(value, bool) or not (value is None or isinstance(value, (int, float))):
            raise ClassifierError(f"{folder}: threshold override {label}={value!r} is not valid")
        thresholds[label] = None if value is None else float(value)

    return Classifier(np=np, folder=folder, manifest=manifest, manifest_sha256=sha, tokenizer=tokenizer,
                      embeddings=embeddings, layers=layers, normalize=config["normalize"],
                      thresholds=thresholds, gate=gate, threads_trusted=trusted)


def load(model_dir: str | None = None) -> Classifier:
    """Load the pinned local model from --model-dir or from the installed agenscan_model package."""
    return _load(_folder(model_dir), pinned=True)


def load_unpinned(path, thresholds: dict | None = None, expect_sha256: str | None = None) -> Classifier:
    """For training/ only: every check of load() but the pin. `expect_sha256` checks the manifest hash;
    `thresholds` ({label: float | None}) replaces the thresholds of the named labels."""
    return _load(Path(path), pinned=False, expect_sha256=expect_sha256, thresholds_override=thresholds)


class Scorer:
    """Scores records in batches and keeps, per key, the max score per label and where it came from.

    A record stays whole inside one batch. A batch that raises is scored again record by record, so
    only the bad record counts in `errors`. MemoryError and every BaseException that is not an
    Exception (KeyboardInterrupt, egress.Blocked) are never caught.
    """

    def __init__(self, classifier: Classifier, batch: int = 256):
        self.classifier = classifier
        self.batch = max(1, int(batch))
        self.records = self.scored = self.chunks = self.cut = self.empty = self.errors = 0
        self.error_types: dict[str, int] = {}
        self.tokens_per_record: list[int] = []
        self.chunks_per_conversation: list[int] = []
        self._pending: list[tuple] = []  # (key, record_index, chunks, cut)
        self._pending_chunks = 0
        self._max: dict = {}
        self._top: dict = {}
        self._chunks_by_key: dict = {}
        self._finished = False

    def _error(self, exc: Exception) -> None:
        self.errors += 1
        name = type(exc).__name__
        self.error_types[name] = self.error_types.get(name, 0) + 1

    def add(self, key, record_index: int, text: str) -> None:
        if self._finished:
            raise RuntimeError("Scorer.add() after finish()")
        self.records += 1
        try:
            chunks, cut = self.classifier.chunks(text)
        except MemoryError:
            raise
        except Exception as exc:
            self._error(exc)
            return
        if not chunks:
            self.empty += 1
            return
        self._pending.append((key, record_index, chunks, cut))
        self._pending_chunks += len(chunks)
        if self._pending_chunks >= self.batch:
            self._flush()

    def _flush(self) -> None:
        pending, self._pending, self._pending_chunks = self._pending, [], 0
        if not pending:
            return
        try:
            scores = self.classifier.score([c for _, _, chunks, _ in pending for c in chunks])
        except MemoryError:
            raise
        except Exception:
            scores = None
        if scores is not None:
            at = 0
            for record in pending:
                n = len(record[2])
                self._commit(record, scores[at:at + n])
                at += n
            return
        for record in pending:
            try:
                rows = self.classifier.score(record[2])
            except MemoryError:
                raise
            except Exception as exc:
                self._error(exc)
                continue
            self._commit(record, rows)

    def _commit(self, record, rows) -> None:
        """Count a scored record and update the max. On a tie the first chunk stays (strict >)."""
        key, record_index, chunks, cut = record
        self.scored += 1
        self.chunks += len(chunks)
        self.cut += bool(cut)
        self.tokens_per_record.append(sum(len(c) for c in chunks))
        self._chunks_by_key[key] = self._chunks_by_key.get(key, 0) + len(chunks)
        best = self._max.get(key)
        for chunk_index, row in enumerate(rows):
            if best is None:
                best = self._max[key] = list(row)
                for label in CATEGORIES:
                    self._top[(key, label)] = (record_index, chunk_index)
                continue
            for j, label in enumerate(CATEGORIES):
                if row[j] > best[j]:
                    best[j] = row[j]
                    self._top[(key, label)] = (record_index, chunk_index)

    def finish(self) -> None:
        if self._finished:
            return
        self._flush()
        self.chunks_per_conversation = list(self._chunks_by_key.values())
        self._finished = True

    def _done(self) -> None:
        if not self._finished:
            raise RuntimeError("call Scorer.finish() first")

    def max_scores(self) -> dict:
        self._done()
        return {key: list(row) for key, row in self._max.items()}

    def top(self) -> dict:
        self._done()
        return dict(self._top)

    def fired(self) -> dict:
        self._done()
        fires = self.classifier.fires
        return {key: [label for j, label in enumerate(CATEGORIES) if fires(label, row[j])]
                for key, row in self._max.items()}
