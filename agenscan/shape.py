"""Shape of an export: file names, key names, types and counts. Never values.

Use it when the scan stops with "the export format is not known". The output
is safe to share: it holds no prompt text, no names and no IDs.
"""
from __future__ import annotations

import json
import os
import re
import zipfile
from collections import Counter
from typing import Any, Iterator

from .records import InputError

KEY_OK = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}$")
ENUM_KEYS = ("sender", "role", "type")          # the only fields whose values are shown
ENUM_OK = re.compile(r"^[a-z_]{1,24}$")
MAX_DEPTH = 8
MAX_PATHS = 400


def _files(path: str) -> Iterator[tuple[str, int, Any]]:
    """Yield (name, size, parsed JSON or None) for each file."""
    if os.path.isdir(path):
        for root, _dirs, names in os.walk(path):
            for name in sorted(names):
                full = os.path.join(root, name)
                rel = os.path.relpath(full, path)
                if zipfile.is_zipfile(full):        # an export in parts: one ZIP for each part
                    for inner, size, data in _files(full):
                        yield f"{rel}/{inner}", size, data
                else:
                    yield rel, os.path.getsize(full), _parse(name, lambda f=full: open(f, "rb"))
        return
    if not os.path.isfile(path) or not zipfile.is_zipfile(path):
        raise InputError(f"{path}: not a folder and not a ZIP file")
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if not info.is_dir():
                yield info.filename, info.file_size, _parse(info.filename, lambda i=info: zf.open(i))


def _parse(name: str, opener) -> Any:
    lower = name.lower()
    if not lower.endswith((".json", ".jsonl", ".ndjson")):
        return None
    try:
        with opener() as fh:
            if lower.endswith(".json"):
                return json.load(fh)
            return [json.loads(line) for line in fh if line.strip()]
    except (ValueError, OSError):
        return None


def _safe_name(name: str) -> str:
    """File names can hold a person or organization name: keep the known ones only."""
    parts = []
    for part in name.replace("\\", "/").split("/"):
        stem, ext = os.path.splitext(part)
        parts.append((stem if re.fullmatch(r"[a-z_]{1,32}(-\d{1,4})?", stem) else "<name>") + ext.lower()[:8])
    return "/".join(parts)


def _walk(node: Any, path: str, depth: int, paths: Counter, enums: dict[str, Counter]) -> None:
    kind = type(node).__name__
    if isinstance(node, str):
        kind = "str:empty" if not node else "str"
    paths[f"{path}  <{kind}>"] += 1
    if depth >= MAX_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            shown = key if isinstance(key, str) and KEY_OK.match(key) else "<key>"
            if shown in ENUM_KEYS and isinstance(value, str) and ENUM_OK.match(value):
                enums.setdefault(f"{path}.{shown}", Counter())[value] += 1
            _walk(value, f"{path}.{shown}", depth + 1, paths, enums)
    elif isinstance(node, list):
        for item in node:
            _walk(item, f"{path}[]", depth + 1, paths, enums)


def describe(path: str) -> str:
    lines = [f"shape of {os.path.basename(path.rstrip('/'))}: key names, types and counts. No values."]
    count = 0
    for name, size, data in _files(path):
        count += 1
        lines.append(f"\n== {_safe_name(name)}  ({size} bytes)")
        if data is None:
            lines.append("   not JSON, or not readable")
            continue
        paths: Counter = Counter()
        enums: dict[str, Counter] = {}
        _walk(data, "$", 0, paths, enums)
        for entry, n in sorted(paths.items())[:MAX_PATHS]:
            lines.append(f"   {n:>8}  {entry}")
        if len(paths) > MAX_PATHS:
            lines.append(f"   ... {len(paths) - MAX_PATHS} more paths")
        for field, values in sorted(enums.items()):
            lines.append(f"   values of {field}: " + ", ".join(f"{v}={n}" for v, n in values.most_common(12)))
    if not count:
        raise InputError(f"{path}: no files found")
    return "\n".join(lines)
