"""Helpers shared by the readers."""
from __future__ import annotations

import json
from typing import Any

from ..records import (ASSISTANT, FILE, TOOL_CALL, TOOL_RESULT, USER, ReadStats, Record)

MAX_TEXT = 2_000_000


def as_text(value: Any) -> str:
    """Flatten a tool input, a tool result or a content value to text."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:MAX_TEXT]
    if isinstance(value, list):
        parts = []
        for item in value:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
            else:
                parts.append(as_text(item))
        return "\n".join(p for p in parts if p)[:MAX_TEXT]
    try:
        return json.dumps(value, ensure_ascii=False)[:MAX_TEXT]
    except (TypeError, ValueError):
        return str(value)[:MAX_TEXT]


INNER_TOOL_KEYS = ("toolName", "tool_name", "tool", "name")


def _tool_fields(block: dict, base: dict) -> dict:
    """Fields of a tool block: the connector, its server, the inner tool and the time of the call."""
    fields = dict(base)
    for key, source in (("connector", "integration_name"), ("server_url", "mcp_server_url")):
        if isinstance(block.get(source), str):
            fields[key] = block[source][:300]
    tool_use_id = block.get("tool_use_id") or block.get("id")
    if isinstance(tool_use_id, str) and tool_use_id:
        fields["tool_use_id"] = tool_use_id[:200]
    if isinstance(block.get("start_timestamp"), str) and block["start_timestamp"]:
        fields["timestamp"] = block["start_timestamp"]
    call = block.get("input")
    if isinstance(call, dict) and str(block.get("name") or "").endswith(("call-tool", "call_tool")):
        for key in INNER_TOOL_KEYS:
            if isinstance(call.get(key), str) and call[key]:
                fields["inner_tool"] = call[key][:200]
                break
    return fields


def blocks_to_records(blocks: list, base: dict, speaker_role: str, stats: ReadStats) -> list[Record]:
    """Turn Anthropic-style content blocks into records.

    `base` holds the fields every record of this message shares.
    """
    out: list[Record] = []
    for block in blocks:
        if isinstance(block, str):
            if block.strip():
                out.append(Record(role=speaker_role, text=block[:MAX_TEXT], **base))
            continue
        if not isinstance(block, dict):
            stats.unrecognized["content_block:not_object"] += 1
            continue
        kind = block.get("type")
        if kind == "text":
            text = block.get("text") or ""
            if text.strip():
                out.append(Record(role=speaker_role, text=text[:MAX_TEXT], **base))
        elif kind in ("tool_use", "server_tool_use", "mcp_tool_use"):
            out.append(Record(role=TOOL_CALL, tool_name=str(block.get("name") or ""),
                              text=as_text(block.get("input")), **_tool_fields(block, base)))
        elif kind in ("tool_result", "mcp_tool_result") or (isinstance(kind, str) and kind.endswith("_tool_result")):
            content = block.get("content")
            if isinstance(content, dict) and "encrypted_content" in content:
                stats.skipped["tool_result:encrypted"] += 1
                continue
            out.append(Record(role=TOOL_RESULT, tool_name=str(block.get("name") or ""),
                              text=as_text(content), **_tool_fields(block, base)))
        elif kind == "injected_prompt_block":        # text that the product added to the user turn
            prompt = block.get("prompt")
            if isinstance(prompt, str) and prompt.strip():
                label = str(block.get("injection_source") or "unknown")[:60]
                out.append(Record(role=FILE, file_name=f"injected prompt ({label})", text=prompt[:MAX_TEXT],
                                  **base))
            else:
                stats.skipped["block:injected_prompt_empty"] += 1
        elif kind in ("thinking", "redacted_thinking"):
            stats.skipped["block:thinking"] += 1
        elif kind == "token_budget":                 # a marker from the product; it holds no text
            stats.skipped["block:token_budget"] += 1
        elif kind in ("image", "document"):
            stats.skipped[f"block:{kind}_binary"] += 1
        else:
            stats.unrecognized[f"content_block:{kind}"] += 1
    return out


def speaker(value: Any) -> str | None:
    if value in ("human", "user"):
        return USER
    if value in ("assistant", "model"):
        return ASSISTANT
    return None
