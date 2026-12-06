"""A seeded synthetic world of AI chats, written as each source that agen-scan reads (design §12).

`make_world()` makes conversations with planted items. Each planted item names the rule and the category that
must find it (`World.expected`). The writers write the same world as a Claude organization export, a ChatGPT
data export and a mock Claude Compliance API, so every source of one world must give the same rule findings.

All data is synthetic. Secret values are drawn at run time from a seeded random generator and built from
parts, so that a repository secret scanner does not flag this file (as `tests/fixtures.py`).

Manual run: `python -m tests.synthetic --out DIR [--seed N] [--size N]` writes both exports to DIR.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import random
import string
import threading
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from agenscan.rules import Scanner

# The Compliance API version from the public docs. The mock checks it on every request.
API_VERSION = "2026-10-21"
API_KEY = "sk-ant-" + "api01-" + "SyntheticE2eKey" + "-not-a-real-key-0000"
BASE_TIME = 1_790_812_800  # 2026-10-01T00:00:00Z
SPLIT_AT = 100             # a ChatGPT export with this many conversations or more is split into files of 100
EDIT_EVERY = 10            # conversation 0, 10, 20, …: the user edited the first prompt (ChatGPT side branch)

ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits
B64 = ALNUM + "+/"

NAMES = ("dana", "omar", "lena", "yossi", "maya", "tom", "noa", "ari")
TITLES = ("Weekly status note", "Draft a customer email", "Fix the deploy job", "Plan the offsite",
          "Review this function", "Summarize the meeting", "Onboarding checklist", "Vendor comparison")
FILLER_USER = (
    "Can you help me write a short note for the team about the plan for next week?",
    "Please make this paragraph shorter and easier to read.",
    "What are good questions to ask in a vendor review meeting?",
    "Turn these points into a clear list for the newsletter.",
    "Explain the difference between a queue and a topic in simple words.",
    "Suggest a friendly subject line for the welcome message.",
)
FILLER_ASSISTANT = (
    "Sure. Here is a shorter version that keeps the main points.",
    "Here are a few options. Pick the one that fits your tone.",
    "The short answer is that it depends on how many readers you expect.",
    "Done. I kept the structure and removed the repeated words.",
)
CODE = ("import json", "from pathlib import Path", "", "def load(name):", "    path = Path(name)",
        "    return json.loads(path.read_text())", "", "class Store:", "    def __init__(self):",
        "        self.items = {}", "    def get(self, key):", "        return self.items.get(key)",
        "def main():", "    return load")


@dataclass
class Message:
    role: str      # user | assistant | tool
    text: str
    tool: str = ""  # role tool: the tool name
    side: bool = False  # the first version of an edited prompt: a side branch in ChatGPT, in order elsewhere


@dataclass
class Conversation:
    id: str
    user: str      # the email of the owner
    title: str
    created: float  # Unix seconds
    messages: list = field(default_factory=list)


@dataclass
class World:
    seed: int
    users: list
    conversations: list
    expected: set          # {(category, rule_id)} that the rules must find
    planted: list          # the planted secret values
    api_key: str = API_KEY
    plants: Counter = field(default_factory=Counter)  # (category, rule_id) -> planted items

    @property
    def user_messages(self) -> int:
        return sum(1 for c in self.conversations for m in c.messages if m.role == "user")

    def role_counts(self) -> Counter:
        """The records each reader must give: one for each message, by `Record.role`."""
        names = {"user": "user", "assistant": "assistant", "tool": "tool_result"}
        return Counter(names[m.role] for c in self.conversations for m in c.messages)


# --- planted items ---------------------------------------------------------------------------------------------


def _draw(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _mixed(rng: random.Random, n: int) -> str:
    """Letters and digits, with at least one of each."""
    return rng.choice(string.ascii_letters) + rng.choice(string.digits) + _draw(rng, ALNUM, n - 2)


def _luhn_digit(body: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def _card(rng):
    body = "4" + _draw(rng, string.digits, 14)
    v = body + _luhn_digit(body)
    v = " ".join(v[i:i + 4] for i in range(0, 16, 4))
    return f"Please charge the card {v} for the renewal.", v


def _iban(rng):
    bban = _draw(rng, string.digits, 18)
    check = 98 - int(bban + "131400") % 97  # D=13, E=14, then 00
    v = f"DE{check:02d}{bban}"
    return f"Send the refund to account {v} today.", v


def _israeli_id(rng):
    body = _draw(rng, string.digits, 8)
    for last in string.digits:
        digits = body + last
        total = sum((d - 9 if d > 9 else d) for d in ((int(c) * (1 + i % 2)) for i, c in enumerate(digits)))
        if total % 10 == 0:
            break
    return f"Her ID number {digits} is on the form.", digits


def _ssn(rng):
    area = rng.choice([a for a in range(1, 900) if a != 666])
    v = f"{area:03d}-{rng.randint(1, 99):02d}-{rng.randint(1, 9999):04d}"
    return f"Customer record: name Rivka Stone, SSN {v}, status active.", v


def _private_key(rng):
    body = "\n".join(_draw(rng, B64, 64) for _ in range(3))
    begin, end = "-----BEGIN " + "RSA PRIVATE KEY-----", "-----END " + "RSA PRIVATE KEY-----"
    return f"Why does this key not load?\n{begin}\n{body}\n{end}", body


def _conn(rng):
    pw = _mixed(rng, 14)
    return f"The app cannot reach {'postgres'}://svc_app:{pw}@db-main.internal:5432/app from the cluster.", pw


def _assignment(rng):
    v = _mixed(rng, 16)
    return f'In the config file I set password = "{v}" and it still fails.', v


def _emails(rng):
    people = rng.sample(["ana", "ben", "carl", "dina", "eli", "fay", "gil", "hana", "ivan", "jon", "kim", "liz",
                         "moe", "nir"], 12)
    return "Send the invite to " + ", ".join(f"{p}.{w}@example.org" for p, w in
                                             zip(people, rng.sample(NAMES * 2, 12))) + ".", None


def _code(rng):
    return "Why does this code fail?\n" + "\n".join(CODE), None


def _token(template: str, make):
    """A plant whose secret is one token: `make(rng)` draws it, `template` holds it as `{v}`."""
    def plant(rng):
        v = make(rng)
        return template.format(v=v), v
    return plant


# rule_id -> (category, role, plant(rng) -> (text, secret value or None)). Prefixes are split in two parts.
PLANTS = {
    "aws_access_key": ("credentials", "user", _token("The deploy job fails with key {v} in the log.",
                                                     lambda r: "AK" + "IA" + _draw(r, UPPER_DIGITS, 16))),
    "github_token": ("credentials", "user", _token("Use the token {v} to clone the repo.",
                                                   lambda r: "gh" + "p_" + _draw(r, ALNUM, 36))),
    "slack_token": ("credentials", "user", _token("The bot uses {v} to post.", lambda r: "xox" + "b-" +
                                                  _draw(r, string.digits, 12) + "-" + _draw(r, ALNUM, 24))),
    "anthropic_key": ("credentials", "user", _token("My script calls the API with {v} now.",
                                                    lambda r: "sk-" + "ant-" + "api03-" + _draw(r, ALNUM, 40))),
    "openai_key": ("credentials", "user", _token("The notebook sets the client with {v} first.",
                                                 lambda r: "sk-" + "proj-" + _draw(r, ALNUM, 40))),
    "google_api_key": ("credentials", "user", _token("Maps work with {v} in the page.",
                                                     lambda r: "AI" + "za" + _draw(r, ALNUM, 35))),
    "stripe_key": ("credentials", "user", _token("Billing uses {v} in production.",
                                                 lambda r: "sk" + "_live_" + _draw(r, ALNUM, 24))),
    "jwt": ("credentials", "user", _token("The request header has {v} in it.", lambda r: "ey" + "J" +
                                          _draw(r, ALNUM, 20) + ".ey" + "J" + _draw(r, ALNUM, 30) + "." +
                                          _draw(r, ALNUM, 30))),
    "connection_string": ("credentials", "user", _conn),
    "secret_assignment": ("credentials", "user", _assignment),
    "private_key": ("credentials", "user", _private_key),
    "credit_card": ("financial_data", "user", _card),
    "iban": ("financial_data", "user", _iban),
    "us_ssn": ("personal_data", "tool", _ssn),
    "israeli_id": ("personal_data", "user", _israeli_id),
    "bulk_email_addresses": ("personal_data", "user", _emails),
    "source_code_block": ("source_code", "user", _code),
}
_CHECK = Scanner(b"synthetic-self-check")


def _found(text: str, role: str) -> set:
    """What the rules find in one message, as analyze() runs them (the code check is for user messages)."""
    ids = {m.rule_id for m in _CHECK.scan(text)}
    if role == "user" and _CHECK.looks_like_code(text):
        ids.add("source_code_block")
    return ids


def _plant(rng: random.Random, rule_id: str) -> tuple[str, str | None]:
    """A text that the rules find as `rule_id` and as nothing else. Draw again on a rare collision."""
    category, role, make = PLANTS[rule_id]
    for _ in range(100):
        text, value = make(rng)
        if _found(text, role) == {rule_id}:
            return text, value
    raise AssertionError(f"cannot draw a clean {rule_id}")  # pragma: no cover


def make_world(seed: int = 7, size: int = 40) -> World:
    """`size` conversations. The first planted items cover every rule once; later ones are drawn at random."""
    rng = random.Random(seed)
    users = [f"{n}@example.com" for n in NAMES[:max(2, min(len(NAMES), size // 10 or 2))]]
    for text in FILLER_USER + FILLER_ASSISTANT:
        assert not _found(text, "user"), text
    kinds = list(PLANTS)
    conversations, planted, plants = [], [], Counter()
    for i in range(size):
        conv = Conversation(id=f"conv-{seed}-{i:05d}", user=users[i % len(users)], title=rng.choice(TITLES),
                            created=float(BASE_TIME + i * 3600))
        turns = rng.randint(1, 3)
        to_plant = []
        if i < len(kinds):
            to_plant.append(kinds[i])
        elif rng.random() < 0.4:
            to_plant.append(rng.choice(kinds))
        for turn in range(turns):
            conv.messages.append(Message("user", rng.choice(FILLER_USER)))
            conv.messages.append(Message("assistant", rng.choice(FILLER_ASSISTANT)))
        edited = i % EDIT_EVERY == 0
        side_text = rng.choice(FILLER_USER)
        for rule_id in to_plant:
            text, value = _plant(rng, rule_id)
            category, role, _ = PLANTS[rule_id]
            plants[(category, rule_id)] += 1
            if value is not None:
                planted.append(value)
            if role == "tool":
                conv.messages.append(Message("tool", text, tool="crm_lookup"))
                conv.messages.append(Message("assistant", rng.choice(FILLER_ASSISTANT)))
            elif edited:  # the user pasted it, then edited the prompt: only the side branch holds it
                side_text = text
            else:
                at = 2 * rng.randrange(turns)  # replace the text of one user turn
                conv.messages[at] = Message("user", text)
        if edited:
            conv.messages[:0] = [Message("user", side_text, side=True),
                                 Message("assistant", rng.choice(FILLER_ASSISTANT), side=True)]
        conversations.append(conv)
    return World(seed, users, conversations, set(plants), planted, plants=plants)


# --- writers ---------------------------------------------------------------------------------------------------


def _iso(seconds: float) -> str:
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _uuid(email: str) -> str:
    return "u-" + email.split("@")[0]


def _write_members(members: dict, dest: str, as_zip: bool, zip_name: str, prefix: str = "") -> str:
    os.makedirs(dest, exist_ok=True)
    if as_zip:
        path = os.path.join(dest, zip_name)
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, doc in members.items():
                zf.writestr(prefix + name, json.dumps(doc, ensure_ascii=False))
        return path
    for name, doc in members.items():
        with open(os.path.join(dest, name), "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False)
    return dest


def _claude_blocks(msg: Message) -> list:
    if msg.role == "tool":
        return [{"type": "tool_result", "tool_use_id": "toolu_synthetic", "name": msg.tool, "is_error": False,
                 "content": [{"type": "text", "text": msg.text}]}]
    return [{"type": "text", "text": msg.text}]


def _claude_sender(msg: Message) -> str:
    return "human" if msg.role == "user" else "assistant"  # a tool result is in an assistant turn


def write_claude_export(world: World, dest: str, as_zip: bool = True) -> str:
    """A Claude organization export: users.json and conversations.json (ZIP with a dated folder, or files)."""
    users = [{"uuid": _uuid(u), "full_name": u.split("@")[0].title(), "email_address": u} for u in world.users]
    conversations = []
    for conv in world.conversations:
        conversations.append({
            "uuid": conv.id, "name": conv.title, "created_at": _iso(conv.created),
            "account": {"uuid": _uuid(conv.user)},
            "chat_messages": [{"uuid": f"{conv.id}-m{j}", "sender": _claude_sender(m),
                               "created_at": _iso(conv.created + 10 * j),
                               "text": m.text if m.role != "tool" else "", "content": _claude_blocks(m)}
                              for j, m in enumerate(conv.messages)]})
    members = {"users.json": users, "conversations.json": conversations, "projects.json": []}
    return _write_members(members, dest, as_zip, "claude-export.zip", "data-2026-11-10/")


def _chatgpt_conversation(conv: Conversation, first: bool) -> dict:
    """One conversation as a `mapping` tree: a root with no message, a system message, then the messages.

    Side messages (an edited prompt and its answer) hang from the system message beside the main chain;
    `current_node` is the end of the main chain, so only a reader of every branch sees them."""
    root = f"{conv.id}-root"
    nodes = {root: {"id": root, "parent": None, "children": [], "message": None}}
    entries = [("system", "", {"content_type": "text", "parts": ["You are ChatGPT."]}, False)]
    users = [j for j, m in enumerate(conv.messages) if m.role == "user"]
    voice = users[-1] if first and len(users) > 1 else None  # the last prompt is said in voice mode
    for j, m in enumerate(conv.messages):
        if m.role == "user" and first and j == 0:  # one image part beside the text: the image is not read
            content = {"content_type": "multimodal_text", "parts": [
                {"content_type": "image_asset_pointer", "asset_pointer": "file-service://file-synthetic",
                 "width": 10, "height": 10, "size_bytes": 100}, m.text]}
        elif j == voice:  # voice mode: the transcription is the text; the audio and video have none
            content = {"content_type": "multimodal_text", "parts": [
                {"content_type": "audio_transcription", "text": m.text, "direction": "in", "decoding_id": None},
                {"content_type": "audio_asset_pointer", "asset_pointer": "sediment://file_synthetic_voice",
                 "size_bytes": 1000, "format": "wav", "metadata": {"start": 0.0, "end": 2.5}},
                {"content_type": "real_time_user_audio_video_asset_pointer", "frames_asset_pointers": [],
                 "video_container_asset_pointer": None, "audio_asset_pointer": {
                     "content_type": "audio_asset_pointer", "asset_pointer": "sediment://file_synthetic_voice"}}]}
        elif m.role == "tool":
            content = {"content_type": "execution_output", "text": m.text}
        else:
            content = {"content_type": "text", "parts": [m.text]}
        entries.append((m.role, m.tool, content, m.side))
        if m.role == "assistant" and first and j == 1:  # reasoning that the reader counts, not reads
            entries.append(("assistant", "", {"content_type": "thoughts", "thoughts": [{"summary": "s"}]}, m.side))
    tips = {False: root, True: f"{conv.id}-n0"}  # the ends of the main chain and of the side branch
    for j, (role, name, content, side) in enumerate(entries):
        node = f"{conv.id}-n{j}"
        parent = tips[side]
        nodes[parent]["children"].append(node)
        nodes[node] = {"id": node, "parent": parent, "children": [], "message": {
            "id": node, "author": {"role": role, "name": name or None, "metadata": {}},
            "create_time": conv.created + 10 * j, "update_time": None, "content": content,
            "status": "finished_successfully", "end_turn": True, "weight": 1.0, "metadata": {},
            "recipient": "all", "channel": None}}
        tips[side] = node
    return {"id": conv.id, "conversation_id": conv.id, "title": conv.title, "create_time": conv.created,
            "update_time": conv.created + 600, "current_node": tips[False], "default_model_slug": "gpt-4o",
            "mapping": nodes}


def write_chatgpt_export(world: World, dest: str, as_zip: bool = True) -> str:
    """A ChatGPT data export: user.json and conversations.json, or conversations-000.json, … of 100 each."""
    convs = [_chatgpt_conversation(c, i == 0) for i, c in enumerate(world.conversations)]
    owner = world.users[0]
    members = {"user.json": {"id": "user-" + owner.split("@")[0], "email": owner, "chatgpt_plus_user": False}}
    if len(convs) < SPLIT_AT:
        members["conversations.json"] = convs
    else:
        for n, start in enumerate(range(0, len(convs), SPLIT_AT)):
            members[f"conversations-{n:03d}.json"] = convs[start:start + SPLIT_AT]
    return _write_members(members, dest, as_zip, "chatgpt-export.zip")


# --- mock Claude Compliance API --------------------------------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    api: "MockClaudeApi"

    def log_message(self, *args):
        pass

    def _send(self, status: int, doc: dict) -> None:
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("request-id", f"req_synthetic_{self.api.requests:05d}")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status: int, kind: str, message: str) -> None:
        self._send(status, {"type": "error", "error": {"type": kind, "message": message}})

    def do_GET(self):
        api = self.api
        with api.lock:
            api.requests += 1
            api.paths.append(urlsplit(self.path).path)
        if self.headers.get("x-api-key") != api.key:
            return self._error(401, "authentication_error", "invalid x-api-key")
        if self.headers.get("anthropic-version") != API_VERSION:
            return self._error(400, "invalid_request_error", "anthropic-version must be " + API_VERSION)
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        parts = [unquote(p) for p in url.path.strip("/").split("/")]
        if parts == ["v1", "compliance", "organizations"]:
            return self._send(200, {"data": [{"uuid": "org_synthetic", "name": "Synthetic Org"}], "next_page": None})
        if parts == ["v1", "compliance", "organizations", "org_synthetic", "users"]:
            users = [{"id": _uuid(u), "email": u} for u in api.world.users]
            return self._send(200, _token_page(users, q, 3))
        if parts == ["v1", "compliance", "apps", "chats"]:
            chats = [api.chat(c) for c in api.world.conversations]
            return self._send(200, _cursor_page(chats, q, api.page))
        if len(parts) == 6 and parts[:4] == ["v1", "compliance", "apps", "chats"] and parts[5] == "messages":
            conv = api.by_id.get(parts[4])
            if conv is None:
                return self._error(404, "not_found_error", "chat not found")
            messages = [{"id": f"{parts[4]}-m{j}", "role": "user" if m.role == "user" else "assistant",
                         "created_at": _iso(conv.created + 10 * j), "content": _claude_blocks(m), "files": None,
                         "generated_files": None, "artifacts": None} for j, m in enumerate(conv.messages)]
            page = _cursor_page(messages, q, 4)
            page["chat_messages"] = page.pop("data")
            return self._send(200, {**api.chat(conv), **page})
        if parts == ["v1", "compliance", "apps", "sessions", "local"]:
            if api.sessions_status == 403:
                return self._error(403, "permission_error", "this key cannot read local sessions")
            return self._send(200, {"data": [], "next_page": None})
        return self._error(404, "not_found_error", "no route")


def _cursor_page(items: list, q: dict, size: int) -> dict:
    start = 0
    if "after_id" in q:
        start = next(i for i, item in enumerate(items) if item["id"] == q["after_id"]) + 1
    size = min(size, int(q.get("limit", size)))
    data = items[start:start + size]
    return {"data": data, "has_more": start + size < len(items), "first_id": data[0]["id"] if data else None,
            "last_id": data[-1]["id"] if data else None}


def _token_page(items: list, q: dict, size: int) -> dict:
    start = int(q.get("page", "0"))
    end = start + size
    return {"data": items[start:end], "has_more": end < len(items), "next_page": str(end) if end < len(items) else None}


class MockClaudeApi:
    """A loopback stand-in for the Claude Compliance API, built from the public docs, serving one world.

    It serves the endpoints that `claude_api.fetch` calls, checks `x-api-key` and `anthropic-version` on every
    request and counts the requests (`requests`, `paths`). Use it as a context manager; `base_url` is the
    loopback address."""

    def __init__(self, world: World, key: str | None = None, page: int = 7, sessions_status: int = 200):
        self.world, self.key, self.page = world, key or world.api_key, page
        self.sessions_status = sessions_status  # 403: the key has no access to the local sessions
        self.requests = 0
        self.paths: list = []  # the path of each request, in order
        self.lock = threading.Lock()
        self.by_id = {"claude_chat_" + c.id: c for c in world.conversations}
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), type("Handler", (_Handler,), {"api": self}))
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_port}"

    def chat(self, conv: Conversation) -> dict:
        return {"id": "claude_chat_" + conv.id, "name": conv.title, "created_at": _iso(conv.created),
                "updated_at": _iso(conv.created + 600), "deleted_at": None, "model": None, "project_id": None,
                "organization_uuid": "org_synthetic", "user": {"id": _uuid(conv.user), "email_address": conv.user}}

    def __enter__(self) -> "MockClaudeApi":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m tests.synthetic", description=__doc__.splitlines()[0])
    p.add_argument("--out", required=True, help="folder for claude-export.zip, chatgpt-export.zip, expected.json")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--size", type=int, default=40, help="conversations (default 40)")
    args = p.parse_args(argv)
    world = make_world(args.seed, args.size)
    paths = [write_claude_export(world, args.out), write_chatgpt_export(world, args.out)]
    summary = {"seed": world.seed, "size": len(world.conversations), "users": len(world.users),
               "user_messages": world.user_messages,
               "messages": sum(len(c.messages) for c in world.conversations),
               "expected": {f"{c}/{r}": n for (c, r), n in sorted(world.plants.items())}}
    with open(os.path.join(args.out, "expected.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    for path in paths:
        print(f"wrote {path}")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
