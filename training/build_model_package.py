"""Build the agenscan-model package folder from a model2vec training output (stdlib only).

The input is a model2vec `save_pretrained` folder, or an already-built package (then the head
is not reordered again, so a rebuild gives the same weight bytes).
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

from agenscan import classifier
from agenscan.rules import CATEGORIES
from training import safetensors_io

BASE_MODEL = "minishlab/potion-base-8M"
BASE_REVISION = "bf8b056651a2c21b8d2565580b8569da283cab23"
WEIGHT_FILES = ("model.safetensors", "head.safetensors", "tokenizer.json", "config.json")
MODEL_FILES = WEIGHT_FILES + ("thresholds.json", "gate.json")
THRESHOLD_KEYS = ("threshold", "frozen_at", "tune_n")
GATE_KEYS = ("precision", "precision_low", "precision_high", "recall", "recall_low", "recall_high",
             "n_pos", "n_flagged", "false_alarm", "gate")
GATES = ("covered", "not_covered")
SEED_NAMES = ("numpy", "random", "torch")
VERSION_NAMES = ("model2vec", "torch", "numpy", "python")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(doc) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _read_input(src: Path, name: str) -> bytes:
    path = src / name
    if not path.is_file():
        raise FileNotFoundError(f"{path}: {name} is missing from the input folder")
    return path.read_bytes()


def _head_info(config: dict) -> tuple[list[str], dict]:
    """(classes, normalize-free head info) from model2vec `head_config` or a built `head`."""
    head = config.get("head_config") or config.get("head")
    if not isinstance(head, dict) or not isinstance(head.get("classes"), list):
        raise ValueError("config.json has no head_config.classes")
    return list(head["classes"]), head


def _reorder_head(head_bytes: bytes, classes: list[str]) -> bytes:
    """Rewrite the last Linear layer so row i is CATEGORIES[i]."""
    if sorted(classes) != sorted(CATEGORIES):
        raise ValueError(f"head classes {sorted(classes)} are not the categories {sorted(CATEGORIES)}")
    tensors = safetensors_io.read(head_bytes)
    indexes = sorted({int(m.group(1)) for n in tensors if (m := re.fullmatch(r"head\.(\d+)\.weight", n))})
    if not indexes:
        raise ValueError("head.safetensors has no head.<i>.weight tensor")
    last = indexes[-1]
    wname, bname = f"head.{last}.weight", f"head.{last}.bias"
    if bname not in tensors:
        raise ValueError(f"head.safetensors has {wname} but no {bname}")
    _, wshape, wraw = tensors[wname]
    _, bshape, braw = tensors[bname]
    n = len(classes)
    if wshape[0] != n or bshape != [n]:
        raise ValueError(f"last layer has {wshape[0]} outputs, the head names {n} classes")
    row = len(wraw) // n
    order = [classes.index(name) for name in CATEGORIES]
    tensors[wname] = ("F32", wshape, b"".join(wraw[i * row:(i + 1) * row] for i in order))
    tensors[bname] = ("F32", bshape, b"".join(braw[i * 4:(i + 1) * 4] for i in order))
    return safetensors_io.write(tensors)


def _check_threshold_map(doc: dict, label: str) -> None:
    if list(doc) != list(CATEGORIES):
        raise ValueError(f"{label} must name the categories in CATEGORIES order, got {list(doc)}")
    for name, row in doc.items():
        if set(row) != set(THRESHOLD_KEYS):
            raise ValueError(f"{label}[{name}] must have exactly {list(THRESHOLD_KEYS)}, got {sorted(row)}")


def _check_gate_map(doc: dict, label: str) -> None:
    if list(doc) != list(CATEGORIES):
        raise ValueError(f"{label} must name the categories in CATEGORIES order, got {list(doc)}")
    for name, row in doc.items():
        if set(row) != set(GATE_KEYS):
            raise ValueError(f"{label}[{name}] must have exactly {list(GATE_KEYS)}, got {sorted(row)}")
        if row["gate"] not in GATES:
            raise ValueError(f"{label}[{name}] gate must be one of {GATES}, got {row['gate']!r}")


def _check_pair(thresholds: dict, gate: dict) -> None:
    _check_threshold_map(thresholds, "thresholds")
    _check_gate_map(gate, "gate")
    for name in CATEGORIES:
        value = thresholds[name]["threshold"]
        if value is None:
            if gate[name]["gate"] == "covered":
                raise ValueError(f"{name}: threshold is null, but the label is covered")
        elif not isinstance(value, (int, float)) or isinstance(value, bool) or round(value, 2) != value:
            raise ValueError(f"{name}: threshold {value!r} is not a number with at most 2 decimals")


def _model_card(version, gate_set, min_agenscan, seeds, versions, chunk, weights, gate_map) -> str:
    lines = [
        f"# agenscan-model {version}", "",
        "Local model for AgenScan: a static-embedding classifier (model2vec) with a small head.", "",
        f"- Version: {version}",
        f"- Needs agenscan: {min_agenscan} or later",
        f"- Base model: {BASE_MODEL}, revision {BASE_REVISION} (fine-tuned copy)",
        f"- Gate set: {gate_set}",
        f"- Weights SHA-256: {weights}",
        f"- Chunk: {chunk['tokens']} tokens, at most {chunk['max_chunks']} chunks, "
        f"at most {chunk['max_chars']} characters",
        "- Seeds: " + ", ".join(f"{k}={seeds[k]}" for k in sorted(seeds)),
        "- Library versions: " + ", ".join(f"{k} {versions[k]}" for k in VERSION_NAMES), "",
        "## Gate", "",
        "| Category | Gate | Precision | Recall | Positives |", "|---|---|---|---|---|",
    ]
    show = lambda v: "-" if v is None else str(v)  # noqa: E731
    for name in CATEGORIES:
        row = gate_map[name]
        lines.append(f"| {name} | {row['gate']} | {show(row['precision'])} | {show(row['recall'])} "
                     f"| {show(row['n_pos'])} |")
    lines += ["", "See NOTICE in the wheel metadata for the licenses of the base model and the data.", ""]
    return "\n".join(lines)


def _check_versions(versions) -> dict:
    if not isinstance(versions, dict) or set(versions) != set(VERSION_NAMES) or not all(
            isinstance(v, str) and v for v in versions.values()):
        raise ValueError(f"versions must map {sorted(VERSION_NAMES)} to strings, got {versions!r}")
    return dict(versions)


def _resolve_versions(src: Path, versions) -> dict:
    """`versions=` for raw model2vec input; the source MANIFEST.json for an already-built package."""
    config = json.loads(_read_input(src, "config.json"))
    if "head_config" in config:
        if versions is None:
            raise ValueError("versions= is required for model2vec input")
        return _check_versions(versions)
    manifest_path = src / "MANIFEST.json"
    old = json.loads(manifest_path.read_text(encoding="utf-8")).get("versions") if manifest_path.is_file() else None
    if old is None:
        raise ValueError(f"{manifest_path} has no versions to take over")
    old = _check_versions(old)
    if versions is not None and _check_versions(versions) != old:
        raise ValueError(f"versions {versions} differ from the source MANIFEST.json versions {old}")
    return old


def _restore_left_package(out: Path) -> None:
    """Put back the package that a killed build moved away, when `out` is missing."""
    if out.exists() or out.is_symlink() or not out.parent.is_dir():
        return
    left = sorted(p for p in out.parent.glob(f".{out.name}-old-*") if p.is_dir())
    if not left:
        return
    if len(left) > 1:
        raise ValueError(f"{out} is missing and more than one earlier package is left: "
                         f"{', '.join(str(p) for p in left)}. Rename the right one to {out} by hand")
    left[0].rename(out)
    print(f"restored {out} from {left[0]}: an earlier build stopped before it finished", file=sys.stderr)


def build_model_package(src_dir, out_dir, version: str, gate_set: str, *, min_agenscan: str,
                        seeds: dict, inputs_dir=None, thresholds=None, gate=None, chunk=None,
                        stale_rows: int = 0, versions: dict | None = None,
                        replace_other_version: bool = False) -> str:
    """Write the package folder `out_dir`; return the SHA-256 of its MANIFEST.json.

    An earlier package of another version in `out_dir` is replaced only with `replace_other_version=True`.
    The swap is two renames (old package away, new one in). A build killed between them leaves no `out_dir`
    and one `.<name>-old-*` folder: the next build puts it back first, and says so.
    Do not build while a scan reads `out_dir`: the scan can see a missing or half-swapped folder. It then fails
    closed (the loader checks every file hash), but it does not scan with the model.
    """
    src, out = Path(src_dir), Path(out_dir)
    _restore_left_package(out)
    out_real = out.resolve()
    for label, folder in (("src_dir", src), ("inputs_dir", None if inputs_dir is None else Path(inputs_dir))):
        if folder is not None and (out_real == folder.resolve() or out_real in folder.resolve().parents):
            raise ValueError(f"out_dir {out} is, or contains, {label} {folder}")
    if out.exists() and (not out.is_dir() or (any(out.iterdir()) and not (out / "MANIFEST.json").is_file())):
        raise ValueError(f"out_dir {out} is not empty and holds no MANIFEST.json (not an earlier package)")
    if (out / "MANIFEST.json").is_file() and not replace_other_version:
        try:
            old_version = json.loads((out / "MANIFEST.json").read_bytes()).get("version")
        except (ValueError, AttributeError):
            old_version = None
        if old_version != version:
            raise ValueError(f"out_dir {out} holds the package of version {old_version!r}, not {version!r}; "
                             "pass replace_other_version=True to replace it")
    if set(seeds) != set(SEED_NAMES):
        raise ValueError(f"seeds must be {sorted(SEED_NAMES)}, got {sorted(seeds)}")
    versions = _resolve_versions(src, versions)
    model = _read_input(src, "model.safetensors")
    head_in = _read_input(src, "head.safetensors")
    tokenizer = _read_input(src, "tokenizer.json")
    config_in = json.loads(_read_input(src, "config.json"))
    classes, head_cfg = _head_info(config_in)
    layers = head_cfg.get("n_layers", head_cfg.get("linear_layers"))
    if not isinstance(layers, int) or layers < 1:
        raise ValueError("config.json has no layer count (n_layers)")

    head = _reorder_head(head_in, classes)
    config = _json_bytes({"normalize": bool(config_in["normalize"]), "head": {
        "classes": list(CATEGORIES), "linear_layers": layers,
        "hidden_activation": "relu", "output_activation": "sigmoid"}})
    weights = _sha256(model + head + tokenizer + config)

    if inputs_dir is not None:
        inputs = Path(inputs_dir)
        t_bytes, g_bytes = _read_input(inputs, "thresholds.json"), _read_input(inputs, "gate.json")
        t_doc, g_doc = json.loads(t_bytes), json.loads(g_bytes)
        for label, doc in (("thresholds.json", t_doc), ("gate.json", g_doc)):
            if doc.get("weights_sha256") != weights:
                raise ValueError(f"{label}: weights_sha256 {doc.get('weights_sha256')} is not the "
                                 f"weights_sha256 of these weights ({weights})")
            if doc.get("gate_set") != gate_set:
                raise ValueError(f"{label}: gate_set {doc.get('gate_set')!r} != {gate_set!r}")
        if g_doc.get("thresholds_sha256") != _sha256(t_bytes):
            raise ValueError(f"gate.json thresholds_sha256 {g_doc.get('thresholds_sha256')} is not the SHA-256 of "
                             f"this thresholds.json ({_sha256(t_bytes)}): run `evaluate gate` again with it")
        if g_doc.get("seeds") != seeds:
            raise ValueError(f"gate.json seeds {g_doc.get('seeds')} != seeds {seeds}")
        chunk_final = t_doc["chunk"]
        if g_doc["chunk"] != chunk_final:
            raise ValueError(f"chunk differs: thresholds.json has {chunk_final}, gate.json has {g_doc['chunk']}")
        if chunk is not None and chunk != chunk_final:
            raise ValueError(f"chunk differs: thresholds.json has {chunk_final}, chunk= is {chunk}")
        t_map, g_map = t_doc["thresholds"], g_doc["categories"]
    else:
        if thresholds is None or gate is None:
            raise ValueError("pass inputs_dir, or both thresholds and gate")
        chunk_final = chunk if chunk is not None else {
            "tokens": classifier.CHUNK_TOKENS, "max_chunks": classifier.MAX_CHUNKS,
            "max_chars": classifier.MAX_CHARS}
        t_map, g_map = thresholds, gate
        stamp = {"weights_sha256": weights, "gate_set": gate_set, "chunk": chunk_final}
        t_bytes = _json_bytes({"thresholds": t_map, **stamp})
        g_bytes = _json_bytes({"categories": g_map, **stamp, "seeds": seeds, "stale_rows": stale_rows})
    _check_pair(t_map, g_map)

    contents = {"model.safetensors": model, "head.safetensors": head, "tokenizer.json": tokenizer,
                "config.json": config, "thresholds.json": t_bytes, "gate.json": g_bytes}
    manifest = _json_bytes({
        "format": 1, "version": version, "categories": list(CATEGORIES), "min_agenscan": min_agenscan,
        "gate_set": gate_set, "chunk": chunk_final, "versions": versions,
        "files": {name: _sha256(contents[name]) for name in MODEL_FILES}})

    card = _model_card(version, gate_set, min_agenscan, seeds, versions, chunk_final, weights, g_map)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{out.name}-new-", dir=out.parent))
    backup = None
    try:
        for name, data in contents.items():
            (tmp / name).write_bytes(data)
        (tmp / "MANIFEST.json").write_bytes(manifest)
        (tmp / "MODEL_CARD.md").write_text(card, encoding="utf-8")
        if out.exists():
            backup = Path(tempfile.mkdtemp(prefix=f".{out.name}-old-", dir=out.parent))
            backup.rmdir()
            out.rename(backup)
        tmp.rename(out)
    except BaseException:
        if backup is not None and backup.exists() and not out.exists():
            backup.rename(out)
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    if backup is not None:
        shutil.rmtree(backup, ignore_errors=True)
    return _sha256(manifest)
