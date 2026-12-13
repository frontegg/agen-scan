"""End-to-end tests on a synthetic world (design §12): the real CLI in a subprocess, one run for each source.

Loopback only. `--model off` keeps the runs fast and free of numpy.
"""
import contextlib
import datetime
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

from unittest import mock

from agenscan import classifier
from agenscan.__main__ import main
from agenscan.readers import chatgpt_export, claude_api_dump, claude_export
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


def _forms(value: str) -> set:
    """The ways a planted value can show: as is, JSON-escaped, each line of a multi-line value, a card without
    spaces."""
    forms = {value, json.dumps(value)[1:-1], value.replace(" ", "")}
    forms.update(line for line in value.splitlines() if line)
    return forms


def _main(*argv: str) -> tuple[int, str]:
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = main(list(argv))
    return code, err.getvalue()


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
                extra["input"] = synthetic.write_claude_export(self.world, self.path("claude"))
                proc = _cli("scan", "--claude-export", extra["input"], "--model", "off", "--out", out)
            elif source == "chatgpt_export":
                extra["input"] = synthetic.write_chatgpt_export(self.world, self.path("chatgpt"))
                proc = _cli("scan", "--chatgpt-export", extra["input"], "--model", "off", "--out", out)
            else:
                dump = extra["dump"] = extra["input"] = self.path("claude-api")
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

    def test_e2e_records_by_role(self):
        """Each reader gives one record for each message of the world, by role, on every branch."""
        want = self.world.role_counts()
        self.assertGreater(want["tool_result"], 0)
        readers = {"claude_export": claude_export.read, "chatgpt_export": chatgpt_export.read,
                   "claude_api": claude_api_dump.read}
        for source, read in readers.items():
            with self.subTest(source=source):
                proc, out, extra = self.run_source(source)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                records, _ = read(extra["input"])
                self.assertEqual(Counter(r.role for r in records), want)
                with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
                    doc = json.load(fh)
                (stats,) = doc["read_stats"].values()
                self.assertEqual((stats["records"], stats["user_records"], doc["model"]["user_records"]),
                                 (sum(want.values()), want["user"], want["user"]))

    def test_e2e_chatgpt_reads_the_side_branch(self):
        """Conversation 0: the user pasted a key, then edited the prompt. Only the side branch holds the key."""
        first = self.world.conversations[0]
        self.assertTrue(first.messages[0].side)
        tree = synthetic._chatgpt_conversation(first, True)
        mapping, node, current = tree["mapping"], tree["current_node"], set()
        while node:
            current.add(node)
            node = mapping[node]["parent"]
        side = [n for n, v in mapping.items() if v["message"] and n not in current]
        self.assertEqual(mapping[side[0]]["message"]["content"]["parts"][-1], first.messages[0].text)
        proc, out, _ = self.run_source("chatgpt_export")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            found = {(f["conversation_id"], f["rule_id"]) for f in json.load(fh)["findings"]}
        self.assertIn((first.id, "aws_access_key"), found)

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
                leaked = [f for v in self.world.planted for f in _forms(v) if f in text]
                self.assertEqual(leaked, [], f"{source}: {name}")
            self.assertFalse([f for v in self.world.planted for f in _forms(v) if f in proc.stdout + proc.stderr])
        # The check is not empty: the input holds the values.
        with zipfile.ZipFile(os.path.join(self.path("chatgpt"), "chatgpt-export.zip")) as zf:
            body = zf.read("conversations.json").decode()
        self.assertTrue(all(json.dumps(v)[1:-1] in body for v in self.world.planted))
        self.assertTrue(any("\n" in v for v in self.world.planted))  # the private key body: one check per line
        self.assertTrue(any(" " in v for v in self.world.planted))    # the card: with and without spaces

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
        self.assertIn(f"note: {dump} stays and holds the fetched chats. Scan it again with --claude-api-dump {dump}.",
                      proc.stderr)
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

    def test_fetch_gaps_show_in_the_report(self):
        """A 403 on the local sessions is a gap, not an error: exit 0, and the report's limits box names it."""
        world = synthetic.make_world(seed=15, size=3)
        dump, out = self.path("gap-dump"), self.path("gap-report")
        with synthetic.MockClaudeApi(world, sessions_status=403) as api:
            proc = _cli("scan", "--fetch-claude", dump, "--max-chats", "2", "--model", "off", "--out", out,
                        env=_env(**{KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url}))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(out, "report.html"), encoding="utf-8") as fh:
            page = fh.read()
        box = page[page.index("The input has limits"):]
        box = box[:box.index("</div>")]
        self.assertIn("fetch-claude: local sessions not read: HTTP 403: this key cannot read local sessions", box)
        self.assertIn("fetch-claude: stopped at --max-chats 2", box)
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            warnings = json.load(fh)["read_stats"]["claude_api: gap-dump"]["warnings"]
        self.assertEqual(len(warnings), 2, warnings)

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
        with open(os.path.join(out, "report.html"), encoding="utf-8") as fh:
            self.assertIn("paths not shown: agen-scan scan --chatgpt-export chatgpt-export.zip --fetch-claude mix-dump "
                          "--since-days 30 --max-chats 3 --no-sessions --model off\"", fh.read())
        # --isolate --fetch-claude: the parent fetched; the child scans the dump and shows the parent's fetch.
        import agenscan.__main__ as cli
        out_iso = self.path("mix-report-iso")
        fetched = json.dumps({"dump": dump, "since_days": 30, "max_chats": 3, "no_sessions": True})
        with mock.patch.object(cli, "_is_isolated_child", return_value=True), \
                mock.patch.dict(os.environ, {cli.FETCHED_ENV: fetched}):
            code, err = _main("scan", f"--claude-api-dump={dump}", "--model", "off", "--out", out_iso)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out_iso, "report.html"), encoding="utf-8") as fh:
            self.assertIn("paths not shown: agen-scan scan --fetch-claude mix-dump --since-days 30 --max-chats 3 "
                          "--no-sessions --model off\"", fh.read())
        # An existing dump and a new fetch: the report keeps each input's own flag.
        dump2, out2 = self.path("mix-dump2"), self.path("mix-report2")
        with synthetic.MockClaudeApi(self.world) as api:
            proc = _cli("scan", "--claude-api-dump", dump, "--fetch-claude", dump2, "--max-chats", "1",
                        "--model", "off", "--out", out2,
                        env=_env(**{KEY_ENV: self.world.api_key, "AGEN_SCAN_API_BASE": api.base_url}))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(os.path.join(out2, "report.html"), encoding="utf-8") as fh:
            self.assertIn("paths not shown: agen-scan scan --claude-api-dump mix-dump --fetch-claude mix-dump2 "
                          "--max-chats 1 --model off\"", fh.read())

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

    def test_fetch_folder_must_be_outside_the_report_folder(self):
        """The dump holds the prompts in clear text: the same folder, a sub-folder, a link to either, or another
        letter case on a case-insensitive disk is refused before any request, and nothing is made."""
        new_out = self.path("new-report")  # neither folder exists yet
        cases = [("new", os.path.join(new_out, "raw"), new_out), ("new same", new_out, new_out)]
        out = self.path("shared-report")
        os.makedirs(out)
        cases += [("same", out, out), ("nested", os.path.join(out, "raw"), out),
                  ("nested deeper", os.path.join(out, "a", "..", "b", "raw"), out)]
        link = self.path("link-to-report")
        try:
            os.symlink(out, link, target_is_directory=True)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:  # only "no right to make links" (Windows) may skip
                raise
        else:
            child = os.path.join(out, "child")
            os.makedirs(child)
            to_child = self.path("link-to-child")
            os.symlink(child, to_child, target_is_directory=True)
            cases += [("link", os.path.join(link, "raw"), out), ("link as out", os.path.join(out, "raw"), link)]
            if os.name != "nt":
                # POSIX resolves the link before the `..`: link-to-child/.. is the report folder. Windows drops
                # `link\..` as text first, so there the path names a folder beside the report folder.
                cases.append(("link then ..", os.path.join(to_child, "..", "raw"), out))
        swapped = os.path.join(os.path.dirname(out), os.path.basename(out).swapcase())
        if os.path.exists(swapped):  # a case-insensitive disk (macOS, Windows)
            cases.append(("other case", os.path.join(swapped, "raw"), out))
        for name, dump, report_dir in cases:
            with self.subTest(case=name):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
                        mock.patch.dict(os.environ, {"ANTHROPIC_COMPLIANCE_ACCESS_KEY": "sk-test"}):
                    code = main(["scan", "--fetch-claude", dump, "--model", "off", "--out", report_dir])
                self.assertEqual(code, 2, err.getvalue())
                self.assertIn("is in the report folder", err.getvalue())
                self.assertFalse(os.path.exists(new_out))
                self.assertFalse(os.path.exists(os.path.join(out, "raw")))

    def test_fetch_folder_beside_the_report_folder_is_allowed(self):
        """A folder with the same name start, a sibling, or the parent of the report folder is not inside it."""
        from agenscan.__main__ import _dump_in_report_error
        out = self.path("side-report")
        others = (self.path("side-report-raw"), self.path("side-raw"), os.path.dirname(out))
        for made in (False, True):
            if made:
                os.makedirs(out)
            for dump in others:
                with self.subTest(dump=dump, made=made):
                    self.assertIsNone(_dump_in_report_error(dump, out))
            self.assertIsNotNone(_dump_in_report_error(os.path.join(out, "x"), out))

    def test_fetch_folder_must_be_new_or_empty(self):
        """A reused dump folder would mix old chats into the report: exit 2 before any request."""
        world = synthetic.make_world(seed=14, size=3)
        dump = self.path("used-dump")
        os.makedirs(dump)
        with open(os.path.join(dump, "manifest.json"), "w") as fh:
            fh.write("{}")
        message = f"error: {dump} is not empty. Give a new folder, or scan it with --claude-api-dump."
        with synthetic.MockClaudeApi(world) as api:
            env = _env(**{KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url})
            scan = _cli("scan", "--fetch-claude", dump, "--model", "off", "--out", self.path("used-report"), env=env)
            fetch = _cli("fetch-claude", "--out", dump, env=env)
            requests = api.requests
        self.assertEqual((scan.returncode, fetch.returncode, requests), (2, 2, 0))
        self.assertIn(message, scan.stderr)
        self.assertIn(message, fetch.stderr)
        self.assertFalse(os.path.exists(self.path("used-report")))
        self.assertEqual(os.listdir(dump), ["manifest.json"])  # nothing deleted

    def test_non_empty_folder_without_a_dump_gets_no_scan_advice(self):
        """--claude-api-dump is advice only for a folder that holds a dump (manifest.json)."""
        other = self.path("other-files")
        os.makedirs(other)
        with open(os.path.join(other, "notes.txt"), "w") as fh:
            fh.write("mine")
        env = _env(**{KEY_ENV: "sk-test"})
        for argv in (["scan", "--fetch-claude", other, "--model", "off", "--out", self.path("other-report")],
                     ["fetch-claude", "--out", other]):
            with self.subTest(command=argv[0]), mock.patch.dict(os.environ, env, clear=True):
                code, err = _main(*argv)
                self.assertEqual(code, 2)
                self.assertIn(f"error: {other} is not empty. Give a new folder.", err.splitlines())
                self.assertNotIn("--claude-api-dump", err)
        self.assertEqual(os.listdir(other), ["notes.txt"])

    @unittest.skipUnless(os.name == "posix", "POSIX modes")
    def test_empty_fetch_folder_gets_0700(self):
        world = synthetic.make_world(seed=15, size=3)
        dump = self.path("empty-dump")
        os.makedirs(dump)
        os.chmod(dump, 0o755)
        with synthetic.MockClaudeApi(world) as api:
            proc = _cli("scan", "--fetch-claude", dump, "--model", "off", "--out", self.path("empty-report"),
                        env=_env(**{KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url}))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(os.stat(dump).st_mode & 0o777, 0o700)

    def test_fetch_limits_must_be_1_or_more(self):
        world = synthetic.make_world(seed=16, size=2)
        with synthetic.MockClaudeApi(world) as api:
            env = _env(**{KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url})
            for option in ("--since-days", "--max-chats"):
                for value in ("0", "-1"):
                    with self.subTest(option=option, value=value):
                        proc = _cli("scan", "--fetch-claude", self.path("lim-dump"), option, value, "--model", "off",
                                    "--out", self.path("lim-report"), env=env)
                        self.assertEqual(proc.returncode, 2)
                        self.assertIn(f"error: {option} must be 1 or more.", proc.stderr)
                        cmd = _cli("fetch-claude", "--out", self.path("lim-dump"), option, value, env=env)
                        self.assertEqual(cmd.returncode, 2)
            # More days than since 1970-01-01: a usage error (exit 2 for both commands), not an OverflowError.
            most = (datetime.date.today() - datetime.date(1970, 1, 1)).days
            for value in (str(most + 2), "99999999999"):
                with self.subTest(option="--since-days", value=value):
                    want = "error: --since-days must be at most the days since 1970-01-01 ("
                    proc = _cli("scan", "--fetch-claude", self.path("lim-dump"), "--since-days", value, "--model",
                                "off", "--out", self.path("lim-report"), env=env)
                    self.assertEqual(proc.returncode, 2, proc.stderr)
                    self.assertIn(want, proc.stderr)
                    cmd = _cli("fetch-claude", "--out", self.path("lim-dump"), "--since-days", value, env=env)
                    self.assertEqual(cmd.returncode, 2, cmd.stderr)
                    self.assertIn(want, cmd.stderr)
            requests = api.requests
        self.assertEqual(requests, 0)
        self.assertFalse(os.path.exists(self.path("lim-dump")))

    def test_cheap_checks_run_before_the_fetch(self):
        """A model that cannot load, or a report folder that cannot be written, stops before the first request."""
        world = synthetic.make_world(seed=17, size=2)
        locked = self.path("locked")
        os.makedirs(locked)
        os.chmod(locked, 0o500)
        self.addCleanup(os.chmod, locked, 0o700)
        cases = [
            (["--model", "on"], self.path("pre-report"), "error: the local model is not installed."),
            ([], self.path("pre-report"), "error: the local model is not installed."),  # the default: on
            (["--model-dir", self.path("no-such-model")], self.path("pre-report"),
             f"error: the local model folder {self.path('no-such-model')} is not a folder."),
            (["--model", "off"], os.path.join(locked, "report"), "error: cannot write to the report folder"),
        ]
        if os.name != "posix" or os.geteuid() == 0:
            cases = cases[:-1]  # root writes into any folder
        with synthetic.MockClaudeApi(world) as api, \
                mock.patch.dict(os.environ, {KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url}), \
                mock.patch.object(classifier, "installed", lambda model_dir: model_dir is not None), \
                mock.patch.object(classifier, "PINNED_MANIFEST", ("1.0.0rc1", "0" * 64)), \
                mock.patch.object(classifier, "load", side_effect=AssertionError("the model loaded")):
            for extra, out, message in cases:
                with self.subTest(extra=extra):
                    code, err = _main("scan", "--fetch-claude", self.path("pre-dump"), *extra, "--out", out)
                    self.assertEqual(code, 2, err)
                    self.assertIn(message, err)
            requests = api.requests
        self.assertEqual(requests, 0)
        self.assertFalse(os.path.exists(self.path("pre-dump")))

    def _error_line(self, err: str) -> str:
        return next(line for line in err.splitlines() if line.startswith("error:"))

    def test_model_dir_without_manifest_stops_before_the_fetch(self):
        """An empty --model-dir stops before the first request, with the line the later load prints."""
        world = synthetic.make_world(seed=23, size=2)
        empty = self.path("empty-model")
        os.makedirs(empty, exist_ok=True)
        export = synthetic.write_claude_export(world, self.path("md-export.zip"))
        with synthetic.MockClaudeApi(world) as api, \
                mock.patch.dict(os.environ, {KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url}), \
                mock.patch.object(classifier, "PINNED_MANIFEST", ("1.0.0rc1", "0" * 64)), \
                mock.patch.object(classifier, "numpy_error", lambda: None), \
                mock.patch.object(classifier, "_import_numpy", lambda: (None, True)):
            code, err = _main("scan", "--fetch-claude", self.path("md-dump"), "--model-dir", empty,
                              "--out", self.path("md-report"))
            requests = api.requests
            later, later_err = _main("scan", "--claude-export", export, "--model-dir", empty,
                                     "--out", self.path("md-report"))
        self.assertEqual(requests, 0)
        self.assertEqual((code, later), (2, 2), err + later_err)
        line = self._error_line(err)
        self.assertIn("MANIFEST.json is missing from the local model folder", line)
        self.assertEqual(line, self._error_line(later_err))
        self.assertFalse(os.path.exists(self.path("md-dump")))

    def test_missing_numpy_stops_before_the_fetch(self):
        """No numpy (python -S: no site-packages) stops before the first request, with the line of the load."""
        world = synthetic.make_world(seed=29, size=2)
        model = self.path("np-model")
        os.makedirs(model, exist_ok=True)
        export = synthetic.write_claude_export(world, self.path("np-export.zip"))
        with synthetic.MockClaudeApi(world) as api:
            env = _env(**{KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url})
            runs = []
            for source in (["--fetch-claude", self.path("np-dump")], ["--claude-export", export]):
                for model_args in (["--model-dir", model], ["--model", "on"]):
                    runs.append(subprocess.run(
                        [sys.executable, "-S", "-c",
                         "import sys, types, agenscan.__main__ as m; "   # an installed agenscan_model
                         f"sys.modules['agenscan_model'] = types.SimpleNamespace(MODEL_DIR={model!r}); "
                         "sys.exit(m.main(sys.argv[1:]))",
                         "scan", *source, *model_args, "--out", self.path("np-report")],
                        cwd=ROOT, env=env, capture_output=True, text=True, timeout=120))
            requests = api.requests
        self.assertEqual(requests, 0)
        for proc in runs:
            self.assertEqual(proc.returncode, 2, proc.stderr)
        lines = [self._error_line(proc.stderr) for proc in runs]
        self.assertIn("error: the local model cannot start: numpy: cannot import numpy (ModuleNotFoundError: "
                      "No module named 'numpy'); the local model needs numpy. Install numpy (", lines[0])
        self.assertEqual(lines[0], lines[2])    # --model-dir: before the fetch == at the load
        self.assertEqual(lines[1], lines[3])    # --model on (agenscan_model installed): the same
        self.assertFalse(os.path.exists(self.path("np-dump")))

    def test_missing_input_paths_stop_before_the_fetch(self):
        """Every other input path must exist before the first request: a typo does not cost a long fetch."""
        world = synthetic.make_world(seed=19, size=2)
        missing = self.path("no-such-input")
        with synthetic.MockClaudeApi(world) as api, \
                mock.patch.dict(os.environ, {KEY_ENV: world.api_key, "AGEN_SCAN_API_BASE": api.base_url}):
            for flag in ("--claude-export", "--chatgpt-export", "--device-bundles", "--claude-api-dump"):
                with self.subTest(flag=flag):
                    code, err = _main("scan", "--fetch-claude", self.path("miss-dump"), flag, missing,
                                      "--model", "off", "--out", self.path("miss-report"))
                    self.assertEqual(code, 2, err)
                    self.assertIn(f"error: {flag} {missing} does not exist.", err)
            requests = api.requests
        self.assertEqual(requests, 0)
        self.assertFalse(os.path.exists(self.path("miss-dump")))
        self.assertFalse(os.path.exists(self.path("miss-report")))

    def test_interrupt_during_the_fetch(self):
        world = synthetic.make_world(seed=18, size=2)
        dump = self.path("int-dump")
        with mock.patch.dict(os.environ, {KEY_ENV: world.api_key}), \
                mock.patch("agenscan.claude_api.fetch", side_effect=KeyboardInterrupt):
            code, err = _main("scan", "--fetch-claude", dump, "--model", "off", "--out", self.path("int-report"))
            self.assertEqual(code, 130)
            self.assertIn(f"interrupted: no report was written. {dump} holds a partial fetch. "
                          "Fetch again into a new folder.", err)
            self.assertNotIn("the report is not complete", err)
            self.assertFalse(os.path.exists(self.path("int-report")))
            code, err = _main("fetch-claude", "--out", dump)
            self.assertEqual(code, 130)
            self.assertIn(f"interrupted: {dump} holds a partial fetch. Fetch again into a new folder.", err)

    def test_fetch_claude_needs_the_key(self):
        out = self.path("nokey-report")
        proc = _cli("scan", "--fetch-claude", self.path("nokey-dump"), "--model", "off", "--out", out)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(f"error: set {KEY_ENV}. The key is read from the environment only.", proc.stderr)
        self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
