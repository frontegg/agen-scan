import importlib.util
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from tests import fixtures as fx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("mcp_inventory", os.path.join(ROOT, "collector", "mcp_inventory.py"))
inv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inv)

SHORT_KEY = "k9Zq2Lw8"


class McpInventoryTest(unittest.TestCase):
    def test_url_keeps_scheme_and_host_only(self):
        self.assertEqual(inv.clean_url(f"https://user:pw@mcp.example.com:8443/v1/{fx.GH_TOKEN}/sse?key=abc#f"),
                         "https://mcp.example.com:8443")
        self.assertEqual(inv.clean_url("not a url"), "[unreadable url]")
        self.assertEqual(inv.clean_url("http://[bad"), "[unreadable url]")

    def test_args_keep_flag_names_only(self):
        args = ["-y", "@acme/mcp-server", "--header", f"Authorization: Bearer {fx.GH_TOKEN}",
                f"--api-key={fx.GH_TOKEN}", SHORT_KEY, "https://x.example.com/" + fx.GH_TOKEN, "--bad flag=1"]
        self.assertEqual(inv.clean_args(args), ["-y", "--header", "--api-key"])
        self.assertEqual(inv.clean_args("not a list"), [])
        self.assertEqual(inv.package_of(args), "@acme/mcp-server")
        self.assertEqual(inv.package_of(["mcp-remote@latest", SHORT_KEY]), "mcp-remote")
        self.assertEqual(inv.package_of([SHORT_KEY, fx.GH_TOKEN]), "")
        self.assertEqual(inv.package_of(None), "")

    def test_no_secret_reaches_the_inventory_files(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as out:
            config = {"mcpServers": {
                "hosted": {"type": "http", "url": f"https://mcp.example.com/{fx.GH_TOKEN}/mcp",
                           "headers": {"Authorization": f"Bearer {fx.GH_TOKEN}"}},
                "local": {"command": "/opt/tools/npx", "args": ["-y", "acme-mcp", "--token", fx.GH_TOKEN, SHORT_KEY],
                          "env": {"API_KEY": fx.AWS_KEY}},
                "broken": "not an object"},
                "projects": {"/repo": {"mcpServers": {"hosted": {"url": "https://other.example.com/x"}}},
                             "/bad": "x"},
                "oauthAccount": {"emailAddress": "dana@example.com"}}
            with open(os.path.join(home, ".claude.json"), "w") as fh:
                json.dump(config, fh)
            os.makedirs(os.path.join(home, ".cursor"))
            with open(os.path.join(home, ".cursor", "mcp.json"), "w") as fh:
                fh.write("{ not json")
            os.makedirs(os.path.join(home, ".codex"))
            with open(os.path.join(home, ".codex", "config.toml"), "w") as fh:
                fh.write(f'[mcp_servers.docs]\ncommand = "uvx"\nargs = ["docs-mcp", "{SHORT_KEY}"]\n'
                         f'[mcp_servers.docs.env]\nTOKEN = "{fx.GH_TOKEN}"\n')
            subprocess.run(["python3", os.path.join(ROOT, "collector", "mcp_inventory.py"), home, out], check=True)
            written = {name: open(os.path.join(out, name)).read() for name in sorted(os.listdir(out))}
        self.assertEqual(sorted(written), ["claude-code.json", "codex.json"])
        everything = "".join(written.values())
        for secret in (fx.GH_TOKEN, fx.AWS_KEY, SHORT_KEY, "Bearer", "dana@example.com"):
            self.assertNotIn(secret, everything)
        doc = json.loads(written["claude-code.json"])
        by_name = {s["name"]: s for s in doc["servers"] if s.get("url") != "https://other.example.com"}
        self.assertEqual(by_name["hosted"], {"name": "hosted", "type": "http", "url": "https://mcp.example.com",
                                              "headers_names": ["Authorization"]})
        self.assertEqual(by_name["local"], {"name": "local", "type": "stdio", "command": "npx",
                                             "flags": ["-y", "--token"], "package": "acme-mcp",
                                             "env_names": ["API_KEY"]})
        self.assertEqual(len(doc["servers"]), 3)
        codex = json.loads(written["codex.json"])["servers"][0]
        self.assertEqual((codex["command"], codex["package"], codex["env_names"]), ("uvx", "docs-mcp", ["TOKEN"]))


@unittest.skipUnless(shutil.which("sh") and shutil.which("tar"), "needs sh and tar")
class CollectShTest(unittest.TestCase):
    def run_collect(self, home, out, *args):
        env = dict(os.environ, HOME=home)
        return subprocess.run(["sh", os.path.join(ROOT, "collector", "collect.sh"), "--out", out, *args],
                              env=env, capture_output=True, text=True)

    def test_collects_the_allowlist_only(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as out:
            project = os.path.join(home, ".claude", "projects", "-Users-dana-my repo")
            sessions = os.path.join(home, ".codex", "sessions", "2026", "11")
            os.makedirs(project)
            os.makedirs(sessions)
            for path, text in ((os.path.join(project, "s1.jsonl"), "{}"),
                               (os.path.join(sessions, "rollout-1.jsonl"), "{}"),
                               (os.path.join(sessions, "notes.txt"), "not a transcript"),
                               (os.path.join(home, ".codex", "auth.json"), '{"token": "x"}'),
                               (os.path.join(home, ".claude", ".credentials.json"), "{}"),
                               (os.path.join(home, ".claude.json"), '{"mcpServers": {}}')):
                with open(path, "w") as fh:
                    fh.write(text)
            before = sorted(os.listdir(os.path.join(home, ".codex")))
            result = self.run_collect(home, out)
            self.assertEqual(result.returncode, 0, result.stderr)
            bundles = os.listdir(out)
            self.assertEqual(len(bundles), 1)
            bundle = os.path.join(out, bundles[0])
            self.assertEqual(oct(os.stat(bundle).st_mode & 0o777), "0o600")
            with tarfile.open(bundle) as tf:
                names = sorted(n.split("/", 1)[1] for n in tf.getnames() if "/" in n and not tf.getmember(n).isdir())
                manifest = json.load(tf.extractfile(tf.getnames()[0] + "/manifest.json"))
            self.assertIn("claude-code/projects/-Users-dana-my repo/s1.jsonl", names)
            self.assertIn("codex/sessions/2026/11/rollout-1.jsonl", names)
            self.assertFalse([n for n in names if "auth" in n or "credentials" in n or n.endswith(".txt")])
            self.assertFalse(manifest["truncated"])
            self.assertEqual(sorted(os.listdir(os.path.join(home, ".codex"))), before)  # read-only

    def test_bad_options_and_empty_home(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as out:
            self.assertEqual(self.run_collect(home, out).returncode, 0)
            self.assertEqual(os.listdir(out), [])  # nothing to collect, no bundle
            self.assertEqual(self.run_collect(home, out, "--days", "x").returncode, 2)
            self.assertEqual(self.run_collect(home, out, "--upload-url", "http://plain.example.com").returncode, 2)
            self.assertEqual(self.run_collect(home, out, "--nope").returncode, 2)


if __name__ == "__main__":
    unittest.main()
