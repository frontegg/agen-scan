import json
import os
import tempfile
import unittest
import zipfile

from agenscan.records import InputError
from agenscan.readers import claude_export, device_bundle
from tests import fixtures as fx


class ClaudeExportTest(unittest.TestCase):
    def test_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            records, stats = claude_export.read(fx.claude_export(tmp))
            records = list(records)
        by_role = {}
        for r in records:
            by_role.setdefault(r.role, []).append(r)
        self.assertEqual(stats.conversations, 2)
        self.assertEqual({r.user for r in records}, {"dana@example.com", "omar@example.com"})
        self.assertEqual(len(by_role["user"]), 2)
        self.assertEqual(by_role["tool_call"][0].tool_name, "mcp__jira__search")
        self.assertEqual({r.file_name for r in by_role["file"]}, {"customers.csv", "diagram.png"})
        self.assertEqual({r.file_name for r in by_role["project_doc"]}, {"(project instructions)", "salaries.txt"})
        self.assertEqual(stats.unrecognized["conversation:not_object"], 1)
        self.assertEqual(stats.unrecognized["message:sender='robot'"], 1)
        self.assertEqual(stats.records, len(records))

    def test_folder_matches_zip(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            z, _ = claude_export.read(fx.claude_export(a))
            f, _ = claude_export.read(fx.claude_export(b, as_zip=False))
            self.assertEqual(list(z), list(f))

    def test_unknown_shapes_fail_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(InputError):
                claude_export.read(os.path.join(tmp))  # no conversations.json
            path = os.path.join(tmp, "x.zip")
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("conversations.json", json.dumps({"not": "a list"}))
            with self.assertRaises(InputError):
                claude_export.read(path)
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("conversations.json", json.dumps([{"id": 1, "turns": []}]))
            with self.assertRaisesRegex(InputError, "0 records parsed"):
                claude_export.read(path)
            with open(os.path.join(tmp, "plain.txt"), "w") as fh:
                fh.write("x")
            with self.assertRaises(InputError):
                claude_export.read(os.path.join(tmp, "plain.txt"))

    def test_missing_optional_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "conversations.json"), "w") as fh:
                json.dump([{"uuid": "c", "account": {"uuid": "u9"},
                            "chat_messages": [{"sender": "human", "text": "hello"}]}], fh)
            records, stats = claude_export.read(tmp)
            self.assertEqual([r.user for r in records], ["u9"])
            self.assertEqual(stats.skipped["users.json:missing"], 1)


class DeviceBundleTest(unittest.TestCase):
    def test_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            records, stats = device_bundle.read(fx.device_bundle(tmp))
            records = list(records)
        self.assertEqual({r.user for r in records}, {"dana@host1"})
        self.assertEqual({r.source for r in records}, {"claude_code", "codex", "device"})
        tools = {r.tool_name for r in records if r.role == "tool_call"}
        self.assertEqual(tools, {"Bash", "mcp__github__create_issue", "shell"})
        servers = {r.tool_name: r.text for r in records if r.role == "mcp_server"}
        self.assertEqual(servers, {"github": "https://mcp.example.com", "files": "npx @acme/mcp-files", "odd": ""})
        self.assertFalse(any(fx.GH_TOKEN in r.text for r in records if r.role == "mcp_server"))
        files = [(r.role, r.file_name) for r in records if r.file_name]
        self.assertEqual(files, [("file", "prod.env")])
        self.assertIn("next step", [r.text for r in records if r.role == "user"])
        self.assertEqual(stats.skipped["claude_code:attachment:hook_success"], 1)
        self.assertEqual(stats.warnings, [])
        self.assertEqual(stats.conversations, 2)
        self.assertEqual(stats.skipped["block:thinking"], 1)
        self.assertEqual(stats.skipped["claude_code:request_blob_duplicate"], 1)
        self.assertEqual(stats.unrecognized["claude_code:type=future-kind"], 1)
        self.assertEqual(stats.unrecognized["claude_code:invalid_json_line"], 1)
        self.assertNotIn("dup", [r.text for r in records])
        self.assertFalse(any("developer" in r.role or r.text == "sys" for r in records))

    def test_no_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(InputError):
                device_bundle.read(tmp)
            with self.assertRaises(InputError):
                device_bundle.read(os.path.join(tmp, "missing"))


if __name__ == "__main__":
    unittest.main()
