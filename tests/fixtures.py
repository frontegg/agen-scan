"""Synthetic test data. No real conversation and no real secret is in this file."""
import io
import json
import os
import tarfile
import zipfile

# Built from parts so that a repository secret scanner does not flag this file.
AWS_KEY = "AKIA" + "QWERTYUIOPASDFGH"   # the shape of a key ID; not a real key
GH_TOKEN = "ghp_" + "a1B2c3D4e5" * 4
CARD = "4242 4242 4242 4242"
SSN = "123-45-6789"
CONN = "postgres://app:" + "s3cretPw99" + "@db.internal:5432/prod"
XSS = "<script>alert(1)</script>"


def claude_export(tmp, as_zip=True):
    users = [{"uuid": "u1", "full_name": "Dana Levi", "email_address": "dana@example.com"},
             {"uuid": "u2", "full_name": "Omar Haddad", "email_address": "omar@example.com"}]
    conversations = [
        {"uuid": "c1", "name": "deploy help", "account": {"uuid": "u1"}, "chat_messages": [
            {"uuid": "m1", "sender": "human", "created_at": "2026-10-01T10:00:00Z", "text": "",
             "content": [{"type": "text", "text": f"Why does this fail? key {AWS_KEY} and {CONN}"}],
             "attachments": [{"file_name": "customers.csv", "extracted_content": f"name,card\nA,{CARD}"}],
             "files": [{"file_name": "diagram.png"}]},
            {"uuid": "m2", "sender": "assistant", "created_at": "2026-10-01T10:00:05Z",
             "content": [{"type": "text", "text": f"Rotate {AWS_KEY} now."},
                         {"type": "tool_use", "name": "mcp__jira__search", "input": {"q": "deploy"}},
                         {"type": "tool_result", "name": "mcp__jira__search", "content": [
                             {"type": "text", "text": f"ticket by {XSS} ssn {SSN}"}]}]}]},
        {"uuid": "c2", "name": XSS, "account": {"uuid": "u2"}, "chat_messages": [
            {"uuid": "m3", "sender": "human", "created_at": "2026-10-02T09:00:00Z",
             "text": "Summarize our acquisition plan for the board. " * 5},
            {"uuid": "m4", "sender": "robot", "text": "unknown sender"}]},
        "not-an-object",
    ]
    projects = [{"uuid": "p1", "name": "Payroll", "creator": {"uuid": "u2"}, "prompt_template": "Be brief.",
                 "docs": [{"uuid": "d1", "filename": "salaries.txt", "content": f"token {GH_TOKEN}"}]}]
    files = {"users.json": users, "conversations.json": conversations, "projects.json": projects}
    if as_zip:
        path = os.path.join(tmp, "export.zip")
        with zipfile.ZipFile(path, "w") as zf:
            for name, doc in files.items():
                zf.writestr("data-2026-11-10/" + name, json.dumps(doc))
        return path
    for name, doc in files.items():
        with open(os.path.join(tmp, name), "w") as fh:
            json.dump(doc, fh)
    return tmp


def device_bundle(tmp, truncated=False, extra_codex=()):
    name = "agen-scan-host1-dana-20261110T000000Z"
    cc = [
        {"type": "mode", "mode": "x", "sessionId": "s1"},
        {"type": "user", "sessionId": "s1", "timestamp": "2026-11-01T08:00:00Z",
         "message": {"role": "user", "content": f"export TOKEN and call api_key = \"Zx9Kq7Lm2Pw4Rt6Y\""}},
        {"type": "assistant", "sessionId": "s1", "timestamp": "2026-11-01T08:00:02Z", "message": {
            "role": "assistant", "content": [
                {"type": "thinking", "thinking": "..."},
                {"type": "text", "text": "Running it."},
                {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": f"psql {CONN}"}},
                {"type": "tool_use", "id": "t2", "name": "mcp__github__create_issue", "input": {"title": "x"}}]}},
        {"type": "user", "sessionId": "s1", "timestamp": "2026-11-01T08:00:03Z", "message": {
            "role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": f"row {SSN}"}]}},
        {"type": "api-request-blob", "sessionId": "s1", "message": {"content": [{"type": "text", "text": "dup"}]}},
        {"type": "future-kind", "sessionId": "s1", "message": {"content": "?"}},
        {"type": "attachment", "sessionId": "s1", "attachment": {
            "type": "file", "filename": "prod.env", "content": f"STRIPE={'sk_live_' + 'a1b2c3d4e5f6g7h8i9j0'}"}},
        {"type": "attachment", "sessionId": "s1", "attachment": {"type": "queued_command", "prompt": "next step"}},
        {"type": "attachment", "sessionId": "s1", "attachment": {"type": "hook_success", "stdout": "ok"}},
    ]
    codex = [
        {"type": "session_meta", "payload": {"session_id": "cx1", "cwd": "/repo"}},
        {"type": "response_item", "timestamp": "2026-11-02T08:00:00Z", "payload": {
            "type": "message", "role": "user", "content": [{"type": "input_text", "text": f"use {GH_TOKEN}"}]}},
        {"type": "response_item", "payload": {"type": "message", "role": "developer",
                                              "content": [{"type": "input_text", "text": "sys"}]}},
        {"type": "response_item", "payload": {"type": "function_call", "name": "shell", "call_id": "k1",
                                              "arguments": "{\"cmd\":\"ls\"}"}},
        {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "k1", "output": "a b"}},
        {"type": "event_msg", "payload": {"type": "task_complete"}},
    ]
    # An older or edited collector could leave a key in a URL path or in args. The reader cuts it.
    mcp = {"client": "claude-code", "servers": [
        {"name": "github", "type": "http", "url": "https://mcp.example.com/gh?key=" + GH_TOKEN},
        {"name": "files", "command": "/usr/local/bin/npx", "package": "@acme/mcp-files",
         "args": ["--token", GH_TOKEN]},
        {"name": "odd", "command": "run me; " + GH_TOKEN, "package": GH_TOKEN + " x"}]}
    members = {
        "manifest.json": json.dumps({"host": "host1", "user": "dana", "truncated": truncated, "max_mb": 5,
                                     "days": 3 if truncated else 0,
                                     "mcp_inventory": "skipped: no python3" if truncated else "collected"}),
        "claude-code/projects/-Users-dana-repo/s1.jsonl": "\n".join(json.dumps(x) for x in cc) + "\nnot json\n",
        "codex/sessions/2026/11/02/rollout-x.jsonl": "\n".join(json.dumps(x) for x in [*codex, *extra_codex]),
        "mcp/claude-code.json": json.dumps(mcp),
        "claude-code/projects/-Users-dana-repo/._s1.jsonl": "\x00binary",
    }
    folder = os.path.join(tmp, "bundles")
    os.makedirs(folder, exist_ok=True)
    with tarfile.open(os.path.join(folder, name + ".tar.gz"), "w:gz") as tf:
        for rel, text in members.items():
            data = text.encode()
            info = tarfile.TarInfo(f"{name}/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return folder
