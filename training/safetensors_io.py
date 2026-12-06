"""Read and write the safetensors format with the standard library only (F32 only).

Layout: 8-byte little-endian header length, a JSON header
{name: {dtype, shape, data_offsets}} (plus an optional "__metadata__"), then the raw buffer.
"""
from __future__ import annotations

import json
import struct

DTYPE = "F32"
ITEM_BYTES = 4


def _count(shape) -> int:
    n = 1
    for dim in shape:
        n *= dim
    return n


def read(data: bytes) -> dict[str, tuple[str, list[int], bytes]]:
    """{name: (dtype, shape, raw bytes)}. Raises ValueError on a malformed or non-F32 file."""
    if len(data) < 8:
        raise ValueError("safetensors: file is shorter than the 8-byte header length")
    (size,) = struct.unpack("<Q", data[:8])
    if 8 + size > len(data):
        raise ValueError("safetensors: header is longer than the file")
    try:
        header = json.loads(data[8:8 + size])
    except ValueError as exc:
        raise ValueError(f"safetensors: header is not JSON: {exc}") from exc
    if not isinstance(header, dict):
        raise ValueError("safetensors: header is not an object")
    buffer = memoryview(data)[8 + size:]
    out = {}
    for name, entry in header.items():
        if name == "__metadata__":
            continue
        if entry.get("dtype") != DTYPE:
            raise ValueError(f"safetensors: {name} has dtype {entry.get('dtype')}, only {DTYPE} is supported")
        shape = list(entry["shape"])
        start, end = entry["data_offsets"]
        if not 0 <= start <= end <= len(buffer):
            raise ValueError(f"safetensors: {name} has offsets outside the buffer")
        if end - start != _count(shape) * ITEM_BYTES:
            raise ValueError(f"safetensors: {name} has {end - start} bytes for shape {shape}")
        out[name] = (DTYPE, shape, bytes(buffer[start:end]))
    return out


def write(tensors: dict[str, tuple[str, list[int], bytes]]) -> bytes:
    """Bytes of a safetensors file. Keys are sorted, so the same tensors give the same bytes."""
    header, parts, offset = {}, [], 0
    for name in sorted(tensors):
        dtype, shape, raw = tensors[name]
        if dtype != DTYPE:
            raise ValueError(f"safetensors: {name} has dtype {dtype}, only {DTYPE} is supported")
        if len(raw) != _count(shape) * ITEM_BYTES:
            raise ValueError(f"safetensors: {name} has {len(raw)} bytes for shape {list(shape)}")
        header[name] = {"dtype": dtype, "shape": list(shape), "data_offsets": [offset, offset + len(raw)]}
        parts.append(raw)
        offset += len(raw)
    blob = json.dumps(header, separators=(",", ":")).encode("utf-8")
    blob += b" " * (-len(blob) % 8)  # pad so the buffer starts 8-byte aligned
    return struct.pack("<Q", len(blob)) + blob + b"".join(parts)
