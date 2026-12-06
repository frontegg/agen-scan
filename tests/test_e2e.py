"""End-to-end tests on a synthetic world (design §12): the real CLI in a subprocess, one run for each source.

Loopback only. `--model off` keeps the runs fast and free of numpy.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from collections import Counter
from pathlib import Path

from agenscan.__main__ import main
from tests import synthetic

ROOT = Path(__file__).resolve().parent.parent
KEY_ENV = "ANTHROPIC_COMPLIANCE_ACCESS_KEY"
REPORT_FILES = ("findings.json", "report.html", "report.md")


def _env(**extra) -> dict:
    env = {k: v for k, v in os.environ.items()
           if k not in (KEY_ENV, "AGEN_SCAN_API_BASE", "AGEN_SCAN_MODEL", "OLLAMA_URL", "AGEN_SCAN_DEBUG")}
    env.update(extra)
    return env


def _cli(*args: str, env=None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "agenscan", *args], cwd=ROOT, env=env or _env(),
                          capture_output=True, text=True, timeout=120)


def _rule_findings(out: str) -> Counter:
    with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
        doc = json.load(fh)
    return Counter((f["category"], f["rule_id"]) for f in doc["findings"] if f["detector"] == "rule")


def _files(*folders: str):
    for folder in folders:
        for base, _, names in os.walk(folder):
            for name in names:
                yield os.path.join(base, name)


class EndToEndTest(unittest.TestCase):
    """One world. Each source is scanned once, on first use, and the tests share the runs."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="agenscan-e2e-")
        cls.world = synthetic.make_world()
        cls.runs = {}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def path(self, *parts: str) -> str:
        return os.path.join(self.tmp, *parts)

    def run_source(self, source: str):
        """(process, report folder, extra) of the scan of one source of the world."""
        if source not in self.runs:
            out = self.path("report-" + source)
            extra = {}
            if source == "claude_export":
                proc = _cli("scan", "--claude-export", synthetic.write_claude_export(self.world, self.path("claude")),
                            "--model", "off", "--out", out)
            elif source == "chatgpt_export":
                proc = _cli("scan", "--chatgpt-export",
                            synthetic.write_chatgpt_export(self.world, self.path("chatgpt")),
                            "--model", "off", "--out", out)
            else:
                dump = extra["dump"] = self.path("claude-api")
                with synthetic.MockClaudeApi(self.world) as api:
                    proc = _cli("scan", "--fetch-claude", dump, "--model", "off", "--out", out,
                                env=_env(**{KEY_ENV: self.world.api_key, "AGEN_SCAN_API_BASE": api.base_url}))
                extra["requests"] = api.requests
            self.runs[source] = (proc, out, extra)
        return self.runs[source]

    def check_source(self, source: str) -> Counter:
        proc, out, _ = self.run_source(source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        found = _rule_findings(out)
        self.assertEqual(set(found), self.world.expected)
        self.assertEqual(found, self.world.plants)  # one finding for each planted item, no more
        return found

    def test_e2e_claude_export(self):
        self.check_source("claude_export")

    def test_e2e_chatgpt_export(self):
        self.check_source("chatgpt_export")
        proc, out, _ = self.run_source("chatgpt_export")
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(doc["model"]["user_records"], self.world.user_messages)
        self.assertEqual(set(doc["totals"]["by_source"]), {"chatgpt_export"})

    def test_e2e_claude_api_one_command(self):
        self.check_source("claude_api")
        proc, _, extra = self.run_source("claude_api")
        lines = proc.stderr.splitlines()
        fetched = f"fetched {len(self.world.conversations)} chats into {extra['dump']}"
        self.assertIn(fetched, lines)
        self.assertEqual([line for line in lines if line.startswith("note:")], [])  # every mock route answered
        read = next(i for i, line in enumerate(lines) if line.startswith("read claude_api: "))
        self.assertLess(lines.index(fetched), read)
        self.assertTrue(os.path.isfile(os.path.join(extra["dump"], "manifest.json")))  # the dump stays
        if os.name == "posix":
            self.assertEqual(os.stat(extra["dump"]).st_mode & 0o777, 0o700)

    def test_e2e_sources_agree(self):
        found = {source: self.check_source(source) for source in ("claude_export", "chatgpt_export", "claude_api")}
        self.assertEqual(set(found["claude_export"]), set(found["chatgpt_export"]))
        self.assertEqual(set(found["claude_export"]), set(found["claude_api"]))
        masks = {}
        for source in found:
            with open(os.path.join(self.run_source(source)[1], "findings.json"), encoding="utf-8") as fh:
                masks[source] = Counter((f["rule_id"], f["role"], f["mask"]) for f in json.load(fh)["findings"])
        self.assertEqual(masks["claude_export"], masks["chatgpt_export"])
        self.assertEqual(masks["claude_export"], masks["claude_api"])

    def test_e2e_report_masks_planted_secrets(self):
        self.assertGreater(len(self.world.planted), 10)
        for source in ("claude_export", "chatgpt_export", "claude_api"):
            proc, out, _ = self.run_source(source)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            for name in REPORT_FILES:
                with open(os.path.join(out, name), encoding="utf-8") as fh:
                    text = fh.read()
                leaked = [v for v in self.world.planted if v in text]
                self.assertEqual(leaked, [], f"{source}: {name}")
            self.assertFalse(any(v in proc.stdout + proc.stderr for v in self.world.planted))
        # The check is not empty: the input holds the values.
        with zipfile.ZipFile(os.path.join(self.path("chatgpt"), "chatgpt-export.zip")) as zf:
            body = zf.read("conversations.json").decode()
        self.assertTrue(all(v.replace("\n", "\\n") in body for v in self.world.planted))

    def test_e2e_key_in_no_output(self):
        proc, out, extra = self.run_source("claude_api")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        key = self.world.api_key.encode()
        files = list(_files(extra["dump"], out))
        self.assertGreater(len(files), len(self.world.conversations))
        for path in files:
            with open(path, "rb") as fh:
                self.assertNotIn(key, fh.read(), path)
        self.assertNotIn(self.world.api_key, proc.stdout + proc.stderr)

    def test_e2e_no_request_after_fetch(self):
        """No request reaches the mock after the fetch stage, and the scan stage runs under the guard."""
        world = synthetic.make_world(seed=11, size=10)
        dump, out = self.path("nr-dump"), self.path("nr-report")
        argv = ["scan", "--fetch-claude", dump, "--model", "off", "--out", out]
        # Markers around egress.guard(): when the scan stage enters and leaves the guard.
        stub = ("import sys, contextlib\n"
                "from agenscan import egress\n"
                "import agenscan.__main__ as cli\n"
                "real = egress.guard\n"
                "@contextlib.contextmanager\n"
                "def guard():\n"
                "    print('guard: enter', file=sys.stderr, flush=True)\n"
                "    with real():\n"
                "        yield\n"
                "    print('guard: exit', file=sys.stderr, flush=True)\n"
                "egress.guard = guard\n"
                f"sys.exit(cli.main({argv!r}))\n")
        with synthetic.MockClaudeApi(world) as api:
            env = _env(**{KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url})
            proc = subprocess.Popen([sys.executable, "-c", stub], cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE, text=True)
            timer = threading.Timer(120, proc.kill)
            timer.start()
            seen = {}
            try:
                for line in proc.stderr:
                    if line.startswith("fetched ") and " chats into " in line:
                        seen["fetched"] = api.requests
                    elif line.startswith("guard: "):
                        seen[line.strip()] = api.requests
                code = proc.wait()
            finally:
                timer.cancel()
                proc.stderr.close()
            final = api.requests
        self.assertEqual(code, 0)
        self.assertEqual(list(seen), ["fetched", "guard: enter", "guard: exit"])
        self.assertGreater(final, 0)
        self.assertEqual(set(seen.values()), {final})
        with open(os.path.join(dump, "manifest.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["requests"], final)

    def test_e2e_scan_stage_blocks_a_request(self):
        """--fetch-claude does not open the guard: a request from the scan stage stops the scan (exit 4)."""
        world = synthetic.make_world(seed=12, size=5)
        dump, out = self.path("bl-dump"), self.path("bl-report")
        argv = ["scan", "--fetch-claude", dump, "--model", "off", "--out", out]
        with synthetic.MockClaudeApi(world) as api:
            stub = ("import sys, urllib.request\n"
                    "from agenscan.readers import claude_api_dump\n"
                    "import agenscan.__main__ as cli\n"
                    "real = claude_api_dump.read\n"
                    "def read(path):\n"
                    f"    urllib.request.urlopen({api.base_url + '/v1/compliance/organizations'!r}, timeout=5)\n"
                    "    return real(path)\n"
                    "claude_api_dump.read = read\n"
                    f"sys.exit(cli.main({argv!r}))\n")
            env = _env(**{KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url})
            proc = subprocess.run([sys.executable, "-c", stub], cwd=ROOT, env=env, capture_output=True, text=True,
                                  timeout=120)
            final = api.requests
        self.assertEqual(proc.returncode, 4, proc.stderr)
        self.assertIn("was blocked during the scan", proc.stderr)
        self.assertFalse(any(os.path.exists(os.path.join(out, n)) for n in REPORT_FILES))
        with open(os.path.join(dump, "manifest.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["requests"], final)

    def test_fetch_error_means_no_scan(self):
        world = synthetic.make_world(seed=13, size=3)
        dump, out = self.path("err-dump"), self.path("err-report")
        with synthetic.MockClaudeApi(world) as api:
            proc = _cli("scan", "--fetch-claude", dump, "--model", "off", "--out", out,
                        env=_env(**{KEY_ENV: "sk-not-the-key", "AGEN_SCAN_API_BASE": api.base_url}))
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertRegex(proc.stderr, r"error: HTTP 401: invalid x-api-key \(request-id req_synthetic_\d+\)")
        self.assertNotIn("read claude_api", proc.stderr)
        self.assertFalse(os.path.exists(out))

    def test_fetch_options_limit_the_fetch_and_mix_with_other_inputs(self):
        dump, out = self.path("mix-dump"), self.path("mix-report")
        chatgpt = synthetic.write_chatgpt_export(self.world, self.path("mix-chatgpt"))
        with synthetic.MockClaudeApi(self.world) as api:
            proc = _cli("scan", "--fetch-claude", dump, "--max-chats", "3", "--since-days", "30", "--no-sessions",
                        "--chatgpt-export", chatgpt, "--model", "off", "--out", out,
                        env=_env(**{KEY_ENV: self.world.api_key, "AGEN_SCAN_API_BASE": api.base_url}))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f"fetched 3 chats into {dump}", proc.stderr.splitlines())
        self.assertFalse([p for p in api.paths if "/sessions/" in p])  # --no-sessions
        with open(os.path.join(dump, "manifest.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assertRegex(manifest["since"] or "", r"^\d{4}-\d\d-\d\dT")
        self.assertEqual((manifest["chats"], manifest["sessions"]), (3, 0))
        self.assertIn("stopped at --max-chats 3", manifest["notes"])
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            self.assertEqual(set(json.load(fh)["totals"]["by_source"]), {"claude_api", "chatgpt_export"})

    def test_fetch_options_need_fetch_claude(self):
        export = synthetic.write_claude_export(synthetic.make_world(size=2), self.path("opts"))
        out = self.path("opts-report")
        for option in (["--since-days", "30"], ["--max-chats", "0"], ["--no-sessions"]):
            with self.subTest(option=option[0]):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    code = main(["scan", "--claude-export", export, "--model", "off", "--out", out, *option])
                self.assertEqual(code, 2)
                self.assertIn(f"error: {option[0]} needs --fetch-claude.", err.getvalue())
                self.assertFalse(os.path.exists(out))

    def test_fetch_claude_needs_the_key(self):
        out = self.path("nokey-report")
        proc = _cli("scan", "--fetch-claude", self.path("nokey-dump"), "--model", "off", "--out", out)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(f"error: set {KEY_ENV}. The key is read from the environment only.", proc.stderr)
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
