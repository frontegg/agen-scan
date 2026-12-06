"""Reader for a ChatGPT data export (ZIP or folder), from a personal or an Edu account.

The user asks for the export in the ChatGPT settings and gets a ZIP link by email. A Business or Enterprise
workspace cannot export. This reader reads `conversations.json`, or `conversations-<n>.json` in number order
(`-2` before `-10`), and `user.json` for the owner.

OpenAI publishes no schema. The field names come from open-source parsers (research: the `sources-research.md`
panel note, section 1). The reader reads every node of `mapping` that has a message, on every branch: an
edited prompt also left the machine. It counts every content type and part that it does not read.

Custom instructions also left the machine: ChatGPT sends them with every conversation. The reader reads them
once per export as a user record (the first conversation that holds them): a `user_editable_context` content
(`user_profile`, `user_instructions`), or in older exports a system message with `user_context_message_data`
(`about_user_message`, `about_model_message`). Other system messages are the product's, not the user's.
"""
from __future__ import annotations

import datetime
import json
import math
import os
import re
import zipfile
from typing import Any, Iterator

from ..records import ASSISTANT, TOOL_CALL, TOOL_RESULT, USER, InputError, ReadStats, Record
from .common import MAX_TEXT

SOURCE = "chatgpt_export"
DEFAULT_OWNER = "chatgpt user"
CONVERSATIONS = re.compile(r"^conversations(?:-\d+)?\.json$")  # never `shared_conversations.json`
USER_FILE = "user.json"
ROLES = {"user": USER, "assistant": ASSISTANT, "tool": TOOL_RESULT}
# Content types known from the parsers that hold no text this reader reads: counted in `skipped`.
NOT_READ = frozenset({"thoughts", "reasoning_recap", "tether_quote", "tether_browsing_display", "sonic_webpage",
                      "system_error", "computer_output"})
CUSTOM_CONTENT = "user_editable_context"
CUSTOM_FIELDS = ("user_profile", "user_instructions")          # in a user_editable_context content
OLD_CUSTOM_FIELDS = ("about_user_message", "about_model_message")  # in metadata.user_context_message_data
# Media parts: known, no text. Voice mode adds the two audio ones beside its `audio_transcription` part.
KNOWN_PARTS = frozenset({"image_asset_pointer", "audio_asset_pointer", "real_time_user_audio_video_asset_pointer"})
MAX_KEYS = 20


def _label(value: Any) -> str:
    """A short label for a stats key. The values come from the file."""
    return str(value)[:40]


def _order(name: str) -> tuple:
    """`conversations.json` first, then `conversations-<n>.json` by the number n (padded or not)."""
    number = re.match(r"conversations-(\d+)\.json$", name)
    return (1, int(number.group(1))) if number else (0, 0)


def _parse(name: str, data: bytes) -> Any:
    try:
        return json.loads(data)
    except ValueError:
        raise InputError(f"{name} is not valid JSON. The export is damaged or not complete.") from None


def _one_export(path: str, users: int) -> None:
    """Two user.json files mean two exports: their chats would all get the first owner."""
    if users > 1:
        raise InputError(f"{path} holds more than one ChatGPT export ({users} user.json files). "
                         "Give each export with its own --chatgpt-export.")


def _load(path: str) -> tuple[list[tuple[str, Any]], Any, bool]:
    """(conversation files as (name, data) in name order, user.json data, user.json found)."""
    files: list[tuple[str, Any]] = []
    user, has_user = None, False
    if os.path.isdir(path):
        found = []
        for root, dirs, names in os.walk(path):
            dirs.sort()
            found.extend(os.path.join(root, n) for n in names if CONVERSATIONS.match(n) or n == USER_FILE)
        _one_export(path, sum(1 for f in found if os.path.basename(f) == USER_FILE))
        for full in sorted(found, key=lambda f: (_order(os.path.basename(f)), f)):
            with open(full, "rb") as fh:
                data = _parse(f"{path}: {os.path.basename(full)}", fh.read())
            if os.path.basename(full) == USER_FILE:
                user, has_user = data, True
            else:
                files.append((os.path.basename(full), data))
        return files, user, has_user
    if not os.path.isfile(path) or not zipfile.is_zipfile(path):
        raise InputError(f"{path}: not a folder and not a ZIP file")
    with zipfile.ZipFile(path) as zf:
        members = [i for i in zf.infolist() if not i.is_dir()]
        _one_export(path, sum(1 for i in members if os.path.basename(i.filename) == USER_FILE))
        for info in sorted(members, key=lambda i: (_order(os.path.basename(i.filename)), i.filename)):
            base = os.path.basename(info.filename)
            if not (CONVERSATIONS.match(base) or base == USER_FILE):
                continue
            data = _parse(f"{path}: {base}", zf.read(info))
            if base == USER_FILE:
                user, has_user = data, True
            else:
                files.append((base, data))
    return files, user, has_user


def _owner(user: Any, has_user: bool, stats: ReadStats) -> str:
    if not has_user:
        stats.skipped["user.json:missing"] += 1
        return DEFAULT_OWNER
    if not isinstance(user, dict):
        stats.unrecognized["user.json:not_object"] += 1
        return DEFAULT_OWNER
    for key in ("email", "id"):
        if isinstance(user.get(key), str) and user[key].strip():
            return user[key].strip()[:300]
    return DEFAULT_OWNER


def _shape(data: Any) -> str:
    """Key names or the type name of a top level: never a value."""
    if isinstance(data, dict):
        keys = sorted(str(k)[:40] for k in data)
        more = f", and {len(keys) - MAX_KEYS} more" if len(keys) > MAX_KEYS else ""
        return f"an object with the keys {', '.join(keys[:MAX_KEYS])}{more}"
    return f"a {type(data).__name__}"


def read(path: str) -> tuple[Iterator[Record], ReadStats]:
    stats = ReadStats()
    files, user, has_user = _load(path)
    stats.files_read = len(files) + (1 if has_user else 0)
    if not files:
        raise InputError(f"{path}: conversations.json not found. This is not a ChatGPT data export.")
    for name, data in files:
        if not isinstance(data, list):
            raise InputError(f"{path}: {name}: the top level is {_shape(data)}, not a list. "
                             "The export format is not known.")
    owner = _owner(user, has_user, stats)
    records: list[Record] = []
    total = 0
    seen_custom: set[str] = set()
    for _, conversations in files:
        total += len(conversations)
        for conv in conversations:
            records.extend(_conversation(conv, owner, stats, seen_custom))
    stats.records = len(records)
    stats.user_records = sum(1 for r in records if r.role == USER)
    if total and stats.records == 0:
        raise InputError(f"{path}: {total} conversations found, 0 records parsed. "
                         f"The export format is not known: {dict(stats.unrecognized)}")
    return iter(records), stats


def _iso(value: Any) -> str:
    """Unix seconds as UTC ISO 8601, or "" when the value is not a time."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return ""
    try:
        moment = datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return ""
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _conversation(conv: Any, owner: str, stats: ReadStats, seen_custom: set[str]) -> Iterator[Record]:
    if not isinstance(conv, dict):
        stats.unrecognized["conversation:not_object"] += 1
        return
    conv_id = conv.get("conversation_id") or conv.get("id")
    mapping = conv.get("mapping")
    if not isinstance(conv_id, str) or not conv_id or not isinstance(mapping, dict):
        stats.unrecognized["conversation:no_id_or_mapping"] += 1
        return
    stats.conversations += 1
    base = dict(source=SOURCE, user=owner, conversation_id=conv_id[:200], title=str(conv.get("title") or "")[:300])
    started = _iso(conv.get("create_time"))
    for node in mapping.values():  # every node, on every branch, in file order
        if not isinstance(node, dict):
            stats.unrecognized["node:not_object"] += 1
            continue
        msg = node.get("message")
        if msg is None:
            stats.skipped["node:no_message"] += 1  # the root, and a node with no message
            continue
        if not isinstance(msg, dict):
            stats.unrecognized["message:not_object"] += 1
            continue
        record = _message(msg, base, started, stats, seen_custom)
        if record is not None:
            yield record


def _custom_instructions(role_name: Any, content: Any, metadata: dict) -> str | None:
    """The text of custom instructions, or None when the message holds none."""
    if isinstance(content, dict) and content.get("content_type") == CUSTOM_CONTENT:
        source, fields = content, CUSTOM_FIELDS
    elif role_name == "system" and isinstance(metadata.get("user_context_message_data"), dict):
        source, fields = metadata["user_context_message_data"], OLD_CUSTOM_FIELDS
    else:
        return None
    return "\n\n".join(source[f] for f in fields if isinstance(source.get(f), str) and source[f].strip())


def _message(msg: dict, base: dict, started: str, stats: ReadStats, seen_custom: set[str]) -> Record | None:
    author = msg.get("author") if isinstance(msg.get("author"), dict) else {}
    role_name = author.get("role")
    metadata = msg.get("metadata") if isinstance(msg.get("metadata"), dict) else {}
    custom = _custom_instructions(role_name, msg.get("content"), metadata)
    if custom is not None:
        if not custom:
            stats.skipped["custom_instructions:empty"] += 1
            return None
        if custom in seen_custom:
            stats.skipped["custom_instructions:repeated"] += 1  # the same text in each conversation: read once
            return None
        seen_custom.add(custom)
        return Record(role=USER, text=custom[:MAX_TEXT], timestamp=_iso(msg.get("create_time")) or started, **base)
    if role_name == "system":
        stats.skipped["role:system"] += 1
        return None
    role = ROLES.get(role_name) if isinstance(role_name, str) else None
    if role is None:
        stats.unrecognized[f"author.role={_label(role_name)!r}"] += 1
        return None
    if isinstance(metadata.get("attachments"), list) and metadata["attachments"]:
        stats.skipped["attachment:not_read"] += len(metadata["attachments"])  # the export holds no file text
    content = msg.get("content")
    if not isinstance(content, dict) or not isinstance(content.get("content_type"), str):
        stats.unrecognized["content:shape"] += 1
        return None
    kind = content["content_type"]
    if kind in ("text", "multimodal_text"):
        text = _parts(content.get("parts"), stats)
    elif kind in ("code", "execution_output"):
        text = content.get("text") if isinstance(content.get("text"), str) else ""
        if kind == "execution_output":
            role = TOOL_RESULT
    elif kind in NOT_READ:
        stats.skipped[f"content:{kind}"] += 1
        return None
    else:
        stats.unrecognized[f"content:{_label(kind)}"] += 1
        return None
    if not text.strip():
        stats.skipped["message:empty"] += 1
        return None
    tool = author.get("name") if role == TOOL_RESULT and isinstance(author.get("name"), str) else ""
    recipient = msg.get("recipient")
    if role == ASSISTANT and isinstance(recipient, str) and recipient not in ("", "all"):
        role, tool = TOOL_CALL, recipient  # an assistant message to a tool (python, browser, dalle.text2im)
    return Record(role=role, text=text[:MAX_TEXT], tool_name=tool[:200],
                  timestamp=_iso(msg.get("create_time")) or started, **base)


def _parts(parts: Any, stats: ReadStats) -> str:
    """The string parts of a text or multimodal_text content, and the `text` of `audio_transcription` parts
    (voice mode: what was said). Other parts are counted, not read."""
    if not isinstance(parts, list):
        stats.unrecognized["content:parts_not_list"] += 1
        return ""
    texts = []
    for part in parts:
        if isinstance(part, str):
            texts.append(part)
        elif isinstance(part, dict):
            kind = part.get("content_type")
            if not isinstance(kind, str):  # a list or an object cannot be a set member: count its type
                stats.unrecognized[f"part:{type(kind).__name__}"] += 1
            elif kind == "audio_transcription":
                if isinstance(part.get("text"), str):
                    texts.append(part["text"])
                else:
                    stats.unrecognized["part:audio_transcription:text"] += 1
            elif kind in KNOWN_PARTS:
                stats.skipped[f"part:{kind}"] += 1
            else:
                stats.unrecognized[f"part:{_label(kind)}"] += 1
        else:
            stats.unrecognized[f"part:{type(part).__name__}"] += 1
    return "\n".join(t for t in texts if t)
