"""Reader for a dump that `agen-scan fetch-claude` wrote. No network."""
from __future__ import annotations

import json
import os
from typing import Iterator
from urllib.parse import urlsplit

from ..records import FILE, USER, InputError, ReadStats, Record
from .common import blocks_to_records, speaker

SOURCE = "claude_api"


def _load(path: str, stats: ReadStats):
    try:
        with open(path, "rb") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        stats.unrecognized["dump:invalid_json"] += 1
        return None


def _name_mcp_tools(blocks: list) -> list:
    """Chat tool blocks name the MCP server in `integration_name` or `mcp_server_url`."""
    out = []
    for b in blocks:
        if isinstance(b, dict) and b.get("type") in ("tool_use", "tool_result"):
            server = b.get("integration_name") or (urlsplit(str(b.get("mcp_server_url") or "")).hostname or "")
            if server and not str(b.get("name") or "").startswith("mcp__"):
                b = {**b, "name": f"mcp__{server}__{b.get('name') or ''}"}
        out.append(b)
    return out


def read(path: str) -> tuple[Iterator[Record], ReadStats]:
    stats = ReadStats()
    if not os.path.isfile(os.path.join(path, "manifest.json")):
        raise InputError(f"{path}: manifest.json not found. This is not an agen-scan fetch-claude dump.")
    manifest = _load(os.path.join(path, "manifest.json"), stats)
    notes = manifest.get("notes") if isinstance(manifest, dict) else None
    # The fetch gaps (user list or sessions not read, --max-chats reached): the report's limits box shows them.
    stats.warnings.extend(f"fetch-claude: {note}" for note in (notes if isinstance(notes, list) else [])
                          if isinstance(note, str) and note)
    users = _load(os.path.join(path, "users.json"), stats) or {}
    records: list[Record] = []
    for sub, handler in (("chats", _chat), ("sessions", _session)):
        folder = os.path.join(path, sub)
        if not os.path.isdir(folder):
            continue
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".json"):
                continue
            doc = _load(os.path.join(folder, name), stats)
            stats.files_read += 1
            if isinstance(doc, dict):
                before = len(records)
                records.extend(handler(doc, users, stats))
                if len(records) > before:
                    stats.conversations += 1
            elif doc is not None:
                stats.unrecognized[f"{sub}:not_object"] += 1
    stats.records = len(records)
    stats.user_records = sum(1 for r in records if r.role == USER)
    if stats.files_read and stats.records == 0:
        raise InputError(f"{path}: {stats.files_read} files read, 0 records parsed: {dict(stats.unrecognized)}")
    return iter(records), stats


def _chat(doc: dict, users: dict, stats: ReadStats) -> Iterator[Record]:
    user = doc.get("user") if isinstance(doc.get("user"), dict) else {}
    who = user.get("email_address") or users.get(user.get("id", ""), user.get("id") or "unknown")
    messages = doc.get("chat_messages")
    if not doc.get("id") or not isinstance(messages, list):
        stats.unrecognized["chat:no_id_or_messages"] += 1
        return
    for msg in messages:
        role = speaker(msg.get("role")) if isinstance(msg, dict) else None
        if role is None:
            stats.unrecognized["chat_message:role"] += 1
            continue
        base = dict(source=SOURCE, user=who, conversation_id=str(doc["id"]),
                    timestamp=str(msg.get("created_at") or ""), project=str(doc.get("project_id") or ""))
        content = msg.get("content")
        if isinstance(content, list):
            yield from blocks_to_records(_name_mcp_tools(content), base, role, stats)
        else:
            stats.unrecognized["chat_message:content_shape"] += 1
        for f in msg.get("files") or []:
            if isinstance(f, dict):
                yield Record(role=FILE, file_name=str(f.get("filename") or ""), **base)


def _session(doc: dict, users: dict, stats: ReadStats) -> Iterator[Record]:
    session = doc.get("session") if isinstance(doc.get("session"), dict) else {}
    data = doc.get("data")
    if not session.get("id") or not isinstance(data, list):
        stats.unrecognized["session:no_id_or_data"] += 1
        return
    user = session.get("user") if isinstance(session.get("user"), dict) else {}
    who = user.get("email_address") or users.get(user.get("id", ""), user.get("id") or "unknown")
    surface = str(session.get("product_surface") or "claude_session").replace("/", "_")
    for msg in data:
        if not isinstance(msg, dict):
            stats.unrecognized["session_message:not_object"] += 1
            continue
        if isinstance(msg.get("provenance"), dict) and msg["provenance"].get("type") == "synthetic_marker":
            stats.skipped["session_message:synthetic_marker"] += 1
            continue
        role = speaker(msg.get("role"))
        if role is None:
            stats.unrecognized["session_message:role"] += 1
            continue
        base = dict(source=surface, user=who, conversation_id=str(session["id"]),
                    timestamp=str(msg.get("created_at") or ""), project=str(session.get("workspace_id") or ""))
        if isinstance(msg.get("content"), list):
            yield from blocks_to_records(msg["content"], base, role, stats)
        else:
            stats.unrecognized["session_message:content_shape"] += 1
