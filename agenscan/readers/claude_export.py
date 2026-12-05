"""Reader for a Claude organization data export (ZIP or folder).

The Primary Owner of a Claude Team or Enterprise organization starts the
export in the organization settings. This reader expects `conversations.json`
and uses `users.json` and `projects.json` when they are present.

The export format is not published as a schema. The reader counts every shape
it does not know and stops when it finds no conversation at all.
"""
from __future__ import annotations

import json
import os
import zipfile
from typing import Any, Iterator

from ..records import FILE, PROJECT_DOC, USER, InputError, ReadStats, Record
from .common import MAX_TEXT, blocks_to_records, speaker

SOURCE = "claude_export"
WANTED = ("conversations.json", "users.json", "projects.json")


def _add(found: dict[str, Any], name: str, data: Any) -> None:
    """Keep the first copy of a member. An export in parts repeats a name: join the lists."""
    if name not in found:
        found[name] = data
    elif isinstance(found[name], list) and isinstance(data, list):
        found[name].extend(data)


def _load_zip(path: str, found: dict[str, Any]) -> None:
    with zipfile.ZipFile(path) as zf:
        for info in sorted(zf.infolist(), key=lambda i: i.filename):
            base = os.path.basename(info.filename)
            if base in WANTED:
                with zf.open(info) as fh:
                    _add(found, base, json.load(fh))


def _load_members(path: str) -> dict[str, Any]:
    found: dict[str, Any] = {}
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            dirs.sort()
            for name in sorted(files):
                full = os.path.join(root, name)
                if name in WANTED:
                    with open(full, "rb") as fh:
                        _add(found, name, json.load(fh))
                elif name.lower().endswith(".zip") and zipfile.is_zipfile(full):
                    _load_zip(full, found)       # an export in parts: one ZIP for each part
        return found
    if not os.path.isfile(path) or not zipfile.is_zipfile(path):
        raise InputError(f"{path}: not a folder and not a ZIP file")
    _load_zip(path, found)
    return found


def _user_index(users: Any, stats: ReadStats) -> dict[str, str]:
    index: dict[str, str] = {}
    if users is None:
        stats.skipped["users.json:missing"] += 1
        return index
    if not isinstance(users, list):
        stats.unrecognized["users.json:not_list"] += 1
        return index
    for u in users:
        if isinstance(u, dict) and u.get("uuid"):
            index[u["uuid"]] = u.get("email_address") or u.get("email") or u.get("full_name") or u["uuid"]
        else:
            stats.unrecognized["users.json:entry"] += 1
    return index


def read(path: str) -> tuple[Iterator[Record], ReadStats]:
    stats = ReadStats()
    members = _load_members(path)
    stats.files_read = len(members)
    conversations = members.get("conversations.json")
    if conversations is None:
        raise InputError(f"{path}: conversations.json not found. This is not a Claude data export.")
    if not isinstance(conversations, list):
        raise InputError(f"{path}: conversations.json is not a list. The export format is not known.")
    users = _user_index(members.get("users.json"), stats)
    records = list(_conversations(conversations, users, stats))
    records.extend(_projects(members.get("projects.json"), users, stats))
    stats.records = len(records)
    stats.user_records = sum(1 for r in records if r.role == USER)
    if conversations and stats.records == 0:
        raise InputError(
            f"{path}: {len(conversations)} conversations found, 0 records parsed. "
            f"The export format is not known: {dict(stats.unrecognized)}")
    return iter(records), stats


def _conversations(conversations: list, users: dict[str, str], stats: ReadStats) -> Iterator[Record]:
    for conv in conversations:
        if not isinstance(conv, dict):
            stats.unrecognized["conversation:not_object"] += 1
            continue
        conv_id = str(conv.get("uuid") or conv.get("id") or "")
        messages = conv.get("chat_messages")
        if not conv_id or not isinstance(messages, list):
            stats.unrecognized["conversation:no_id_or_messages"] += 1
            continue
        account = conv.get("account") if isinstance(conv.get("account"), dict) else {}
        user = users.get(account.get("uuid", ""), account.get("uuid") or "unknown")
        project = conv.get("project") if isinstance(conv.get("project"), dict) else {}
        stats.conversations += 1
        for msg in messages:
            if not isinstance(msg, dict):
                stats.unrecognized["message:not_object"] += 1
                continue
            role = speaker(msg.get("sender") or msg.get("role"))
            if role is None:
                stats.unrecognized[f"message:sender={msg.get('sender')!r}"] += 1
                continue
            base = dict(source=SOURCE, user=user, conversation_id=conv_id,
                        timestamp=str(msg.get("created_at") or ""),
                        project=str(project.get("name") or project.get("uuid") or ""),
                        title=str(conv.get("name") or "")[:300])
            content = msg.get("content")
            if isinstance(content, list) and content:
                yield from blocks_to_records(content, base, role, stats)
            elif isinstance(msg.get("text"), str) and msg["text"].strip():
                yield Record(role=role, text=msg["text"][:MAX_TEXT], **base)
            else:
                stats.skipped["message:empty"] += 1
            for att in msg.get("attachments") or []:
                if isinstance(att, dict):
                    yield Record(role=FILE, file_name=str(att.get("file_name") or ""),
                                 text=str(att.get("extracted_content") or "")[:MAX_TEXT], **base)
                else:
                    stats.unrecognized["attachment:not_object"] += 1
            for f in msg.get("files") or []:
                if isinstance(f, dict):
                    yield Record(role=FILE, file_name=str(f.get("file_name") or ""), **base)
                else:
                    stats.unrecognized["file:not_object"] += 1


def _projects(projects: Any, users: dict[str, str], stats: ReadStats) -> Iterator[Record]:
    if projects is None:
        stats.skipped["projects.json:missing"] += 1
        return
    if not isinstance(projects, list):
        stats.unrecognized["projects.json:not_list"] += 1
        return
    for proj in projects:
        if not isinstance(proj, dict) or not proj.get("uuid"):
            stats.unrecognized["project:entry"] += 1
            continue
        creator = proj.get("creator") if isinstance(proj.get("creator"), dict) else {}
        user = users.get(creator.get("uuid", ""), creator.get("full_name") or "unknown")
        base = dict(source=SOURCE, user=user, conversation_id=f"project:{proj['uuid']}",
                    timestamp=str(proj.get("created_at") or ""), project=str(proj.get("name") or proj["uuid"]))
        if isinstance(proj.get("prompt_template"), str) and proj["prompt_template"].strip():
            yield Record(role=PROJECT_DOC, file_name="(project instructions)",
                         text=proj["prompt_template"][:MAX_TEXT], **base)
        for doc in proj.get("docs") or []:
            if isinstance(doc, dict):
                yield Record(role=PROJECT_DOC, file_name=str(doc.get("filename") or ""),
                             text=str(doc.get("content") or "")[:MAX_TEXT], **base)
            else:
                stats.unrecognized["project_doc:not_object"] += 1
