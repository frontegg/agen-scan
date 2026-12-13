"""Reader for device bundles that the collector script makes.

Input: a folder that holds `*.tar.gz` bundles or extracted bundle folders.
The reader never writes bundle content to disk. It reads tar members in memory.
"""
from __future__ import annotations

import io
import json
import os
import tarfile
import re
from typing import Callable, Iterator
from urllib.parse import urlsplit

from ..records import ASSISTANT, FILE, MCP_SERVER, TOOL_CALL, TOOL_RESULT, USER, InputError, ReadStats, Record
from .common import MAX_TEXT, as_text, blocks_to_records

MAX_MEMBER_BYTES = 512 * 1024 * 1024

class _Bundle:
    """A uniform view of a bundle: a tar.gz file or a folder."""

    def __init__(self, path: str):
        self.path = path
        self.name = os.path.basename(path.rstrip("/"))

    def members(self) -> Iterator[tuple[str, Callable[[], bytes]]]:
        if os.path.isdir(self.path):
            for root, _dirs, files in os.walk(self.path):
                for f in files:
                    full = os.path.join(root, f)
                    rel = os.path.relpath(full, self.path).replace(os.sep, "/")
                    yield rel, (lambda p=full: open(p, "rb").read())
            return
        with tarfile.open(self.path, "r:*") as tf:
            for member in tf:
                if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                    continue
                parts = member.name.split("/")
                rel = "/".join(parts[1:]) if len(parts) > 1 else member.name
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                data = fh.read()
                yield rel, (lambda d=data: d)


def _find_bundles(path: str) -> list[str]:
    if not os.path.isdir(path):
        if os.path.isfile(path) and tarfile.is_tarfile(path):
            return [path]
        raise InputError(f"{path}: not a folder and not a tar file")
    if os.path.exists(os.path.join(path, "manifest.json")):
        return [path]
    out = []
    for entry in sorted(os.listdir(path)):
        full = os.path.join(path, entry)
        if entry.endswith((".tar.gz", ".tgz")) or os.path.exists(os.path.join(full, "manifest.json")):
            out.append(full)
    return out


def read(path: str) -> tuple[Iterator[Record], ReadStats]:
    stats = ReadStats()
    bundles = _find_bundles(path)
    if not bundles:
        raise InputError(f"{path}: no device bundle found (expected *.tar.gz or a folder with manifest.json)")
    records: list[Record] = []
    for b in bundles:
        records.extend(_read_bundle(_Bundle(b), stats))
    stats.records = len(records)
    stats.user_records = sum(1 for r in records if r.role == USER)
    if stats.records == 0:
        raise InputError(f"{path}: {len(bundles)} bundles found, 0 records parsed: {dict(stats.unrecognized)}")
    return iter(records), stats


def _read_bundle(bundle: _Bundle, stats: ReadStats) -> Iterator[Record]:
    owner = bundle.name
    pending: list[tuple[str, bytes]] = []
    for rel, load in bundle.members():
        if os.path.basename(rel).startswith("._") or rel.startswith("._"):
            continue  # macOS AppleDouble metadata, not content
        data = load()
        if rel == "manifest.json":
            try:
                m = json.loads(data)
                owner = f"{m.get('user', 'unknown')}@{m.get('host', 'unknown')}"
                if m.get("truncated"):
                    stats.warnings.append(f"{owner}: the bundle reached its size cap of {m.get('max_mb')} MB. "
                                          "Older transcripts are missing.")
                if m.get("days"):
                    stats.warnings.append(f"{owner}: the bundle covers the last {m.get('days')} days only.")
                if str(m.get("mcp_inventory", "collected")) != "collected":
                    stats.warnings.append(f"{owner}: MCP inventory {m.get('mcp_inventory')}.")
            except (ValueError, AttributeError):
                stats.unrecognized["manifest:invalid_json"] += 1
        else:
            pending.append((rel, data))
    for rel, data in pending:
        stats.files_read += 1
        if rel.startswith("claude-code/projects/") and rel.endswith(".jsonl"):
            yield from _claude_code(rel, data, owner, stats)
        elif rel.startswith("codex/sessions/") and rel.endswith(".jsonl"):
            yield from _codex(rel, data, owner, stats)
        elif rel.startswith("mcp/") and rel.endswith(".json"):
            yield from _mcp(rel, data, owner, stats)
        elif rel.endswith("history.jsonl"):
            stats.skipped["history_file:covered_by_transcripts"] += 1
        else:
            stats.unrecognized[f"bundle_file:{rel.split('/')[0]}"] += 1


def _jsonl(data: bytes, stats: ReadStats, label: str) -> Iterator[dict]:
    for line in io.BytesIO(data):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            stats.unrecognized[f"{label}:invalid_json_line"] += 1
            continue
        if isinstance(obj, dict):
            yield obj
        else:
            stats.unrecognized[f"{label}:line_not_object"] += 1


def _claude_code(rel: str, data: bytes, owner: str, stats: ReadStats) -> Iterator[Record]:
    parts = rel.split("/")
    project = parts[2] if len(parts) > 3 else ""
    session = os.path.splitext(parts[-1])[0]
    seen = False
    for obj in _jsonl(data, stats, "claude_code"):
        kind = obj.get("type")
        if kind == "attachment":
            yield from _attachment(obj, owner, session, project, stats)
            continue
        if kind not in ("user", "assistant"):
            # A line with no message is session metadata. A line of an unknown
            # type that holds a message is content this reader does not know.
            if kind == "api-request-blob":
                stats.skipped["claude_code:request_blob_duplicate"] += 1
            elif "message" in obj:
                stats.unrecognized[f"claude_code:type={kind}"] += 1
            else:
                stats.skipped["claude_code:metadata_line"] += 1
            continue
        message = obj.get("message")
        if not isinstance(message, dict):
            stats.unrecognized["claude_code:no_message"] += 1
            continue
        base = dict(source="claude_code", user=owner, conversation_id=str(obj.get("sessionId") or session),
                    timestamp=str(obj.get("timestamp") or ""), project=project)
        role = USER if kind == "user" else ASSISTANT
        content = message.get("content")
        if isinstance(content, str):
            if content.strip():
                seen = True
                yield Record(role=role, text=content[:MAX_TEXT], **base)
        elif isinstance(content, list):
            for rec in blocks_to_records(content, base, role, stats):
                seen = True
                yield rec
        else:
            stats.unrecognized["claude_code:content_shape"] += 1
    if seen:
        stats.conversations += 1


def _codex(rel: str, data: bytes, owner: str, stats: ReadStats) -> Iterator[Record]:
    session = os.path.splitext(os.path.basename(rel))[0]
    project = ""
    seen = False
    for obj in _jsonl(data, stats, "codex"):
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
        kind = obj.get("type")
        if kind == "session_meta":
            session = str(payload.get("session_id") or payload.get("id") or session)
            project = str(payload.get("cwd") or "")
            continue
        if kind != "response_item":
            stats.skipped["codex:metadata_line"] += 1
            continue
        base = dict(source="codex", user=owner, conversation_id=session,
                    timestamp=str(obj.get("timestamp") or ""), project=project)
        call_id = payload.get("call_id")  # ties a call to its output
        tool_ids = {"tool_use_id": call_id[:200]} if isinstance(call_id, str) and call_id else {}
        ptype = payload.get("type")
        if ptype == "message":
            role = payload.get("role")
            if role not in ("user", "assistant"):
                stats.skipped[f"codex:role={role}"] += 1
                continue
            text = as_text(payload.get("content"))
            if text.strip():
                seen = True
                yield Record(role=USER if role == "user" else ASSISTANT, text=text, **base)
        elif ptype in ("function_call", "local_shell_call", "custom_tool_call", "mcp_tool_call"):
            seen = True
            args = payload.get("arguments", payload.get("input", payload.get("action")))
            name = str(payload.get("name") or ptype)
            namespace = payload.get("namespace")  # an MCP tool can come as name "search", namespace "mcp__jira"
            if isinstance(namespace, str) and namespace:
                name = f"{namespace}__{name}" if namespace.startswith("mcp__") else f"{namespace}:{name}"
            yield Record(role=TOOL_CALL, tool_name=name[:300], text=as_text(args), **tool_ids, **base)
        elif ptype in ("function_call_output", "custom_tool_call_output", "mcp_tool_call_output"):
            seen = True
            yield Record(role=TOOL_RESULT, text=as_text(payload.get("output")), **tool_ids, **base)
        elif ptype == "reasoning":
            stats.skipped["codex:reasoning"] += 1
        else:
            stats.unrecognized[f"codex:payload={ptype}"] += 1
    if seen:
        stats.conversations += 1


# Attachment kinds that hold data which went to the model.
_ATTACHMENT_TEXT = {"file": ("content", FILE), "edited_text_file": ("snippet", FILE),
                    "queued_command": ("prompt", USER), "instructions": ("files", FILE)}


def _attachment(obj: dict, owner: str, session: str, project: str, stats: ReadStats) -> Iterator[Record]:
    att = obj.get("attachment")
    kind = att.get("type") if isinstance(att, dict) else None
    spec = _ATTACHMENT_TEXT.get(kind)
    if spec is None:
        stats.skipped[f"claude_code:attachment:{kind}"] += 1
        return
    field, role = spec
    text = as_text(att.get(field))
    if text.strip():
        yield Record(source="claude_code", user=owner, conversation_id=str(obj.get("sessionId") or session),
                     role=role, text=text, file_name=str(att.get("filename") or "")[:200],
                     timestamp=str(obj.get("timestamp") or ""), project=project)


_SAFE_WORD = re.compile(r"^[A-Za-z0-9@._/-]{1,140}$")


def _safe_target(server: dict) -> str:
    """Cut the target again in the reader: a bundle can come from an older or edited collector."""
    if server.get("url"):
        parts = urlsplit(str(server["url"]))
        return f"{parts.scheme}://{parts.hostname}" if parts.scheme and parts.hostname else "[unreadable url]"
    words = [os.path.basename(str(server.get("command") or ""))[:60], str(server.get("package") or "")]
    return " ".join(w for w in words if w and _SAFE_WORD.match(w))


def _mcp(rel: str, data: bytes, owner: str, stats: ReadStats) -> Iterator[Record]:
    try:
        doc = json.loads(data)
    except ValueError:
        stats.unrecognized["mcp:invalid_json"] += 1
        return
    servers = doc.get("servers") if isinstance(doc, dict) else None
    if not isinstance(servers, list):
        stats.unrecognized["mcp:no_servers_list"] += 1
        return
    for s in servers:
        if not isinstance(s, dict):
            continue
        yield Record(source="device", user=owner, conversation_id=f"mcp:{doc.get('client', rel)}",
                     role=MCP_SERVER, tool_name=str(s.get("name") or "")[:100], text=_safe_target(s),
                     project=str(doc.get("client") or ""))
