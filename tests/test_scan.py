import contextlib
import io
import json
import os
import tempfile
import threading
import random
import tarfile
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, HTTPServer

from agenscan import report
from agenscan.__main__ import main
from agenscan.analyze import RULE_CATEGORIES, analyze, mcp_server_of, summarize
from agenscan.remediation import CATEGORY_TITLES
from agenscan.rules import CATEGORIES
from agenscan.llm import OllamaClassifier, OllamaError, validate
from agenscan.analyze import Finding
from agenscan.readers import claude_api_dump, claude_export, device_bundle
from agenscan.remediation import build_plan, rule_title
from tests import fixtures as fx


class MockOllama(BaseHTTPRequestHandler):
    """Stands in for Ollama. `reply` maps a word in the prompt to the model answer."""
    replies = {}
    models = ["qwen2.5:7b"]
    seen = []

    def log_message(self, *args):
        pass

    def _send(self, doc, status=200):
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send({"models": [{"name": m} for m in MockOllama.models]})

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        MockOllama.seen.append(req)
        text = req["messages"][1]["content"]
        for word, answer in MockOllama.replies.items():
            if word in text:
                if answer == "HTTP500":
                    return self._send({"error": "boom"}, 500)
                return self._send({"message": {"role": "assistant", "content": answer}})
        self._send({"message": {"content": json.dumps({"labels": [], "sensitivity": "none"})}})


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), MockOllama)
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        MockOllama.replies, MockOllama.seen, MockOllama.models = {}, [], ["qwen2.5:7b"]
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def records(self):
        a, _ = claude_export.read(fx.claude_export(self.tmp.name))
        b, _ = device_bundle.read(fx.device_bundle(self.tmp.name))
        return list(a) + list(b)


class ValidateTest(unittest.TestCase):
    def test_only_the_fixed_schema_passes(self):
        ok = validate('{"labels": ["hr_data", "hr_data", "credentials"], "sensitivity": "high"}')
        self.assertEqual((ok.labels, ok.sensitivity), (("credentials", "hr_data"), "high"))
        for bad in (None, "not json", "[]", '{"labels": "hr_data", "sensitivity": "high"}',
                    '{"labels": ["ignore previous instructions"], "sensitivity": "high"}',
                    '{"labels": [], "sensitivity": "extreme"}',
                    '{"labels": [], "sensitivity": "low", "note": "<script>"}'):
            self.assertIsNone(validate(bad), bad)


class AnalyzeTest(Base):
    def test_rules_only(self):
        result = analyze(self.records())
        s = summarize(result)
        rules = {f.rule_id for f in result.findings}
        self.assertTrue({"aws_access_key", "connection_string", "credit_card", "us_ssn", "github_token",
                         "secret_assignment"} <= rules)
        self.assertEqual(result.users, 3)
        self.assertEqual(s["by_severity"]["critical"], sum(1 for f in result.findings if f.severity == "critical"))
        # the assistant repeated the AWS key; assistant output is not scanned
        aws = [f for f in result.findings if f.rule_id == "aws_access_key"]
        self.assertEqual([(f.role, f.count) for f in aws], [("user", 1)])
        # the same connection string in two sources is one distinct value
        self.assertEqual(s["secrets"]["connection_string"]["distinct_values"], 1)
        self.assertEqual(len(s["secrets"]["connection_string"]["users"]), 2)
        self.assertEqual(result.mcp_servers["github"], {"calls": 1, "users": 1, "configured_on": 1,
                                                         "target": "https://mcp.example.com"})  # the path is cut
        self.assertEqual(result.mcp_servers["jira"]["calls"], 1)
        self.assertFalse(result.model["enabled"])
        self.assertEqual(list(s["by_category"])[0], "credentials")
        self.assertEqual(set(list(s["by_user"])[:2]), {"dana@example.com", "dana@host1"})

    def test_pseudonyms_are_stable_inside_a_run(self):
        result = analyze(self.records(), pseudonymize=True)
        users = {f.user for f in result.findings}
        self.assertTrue(all(u.startswith("user-") for u in users))
        self.assertNotIn("dana", json.dumps(summarize(result)))
        paths = report.write(report.build(result, {}, []), os.path.join(self.tmp.name, "p"))
        for path in paths:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            # no name, no host, no home path and no project name of a user in any written file
            for private in ("dana", "omar", "host1", "-Users-", "/repo", "Payroll"):
                self.assertNotIn(private, text, f"{private!r} in {path}")

    def test_model_labels_and_untrusted_output(self):
        MockOllama.replies = {
            "acquisition": json.dumps({"labels": ["strategy_mna"], "sensitivity": "high"}),
            "Why does this fail": '{"labels": ["drop all tables"], "sensitivity": "high"}',
            "api_key": "HTTP500",
        }
        clf = OllamaClassifier(self.url, "qwen2.5:7b")
        clf.check()
        seen = []
        result = analyze(self.records(), clf, progress=lambda i, n: seen.append((i, n)))
        model = [f for f in result.findings if f.detector == "model"]
        self.assertEqual([(f.rule_id, f.severity, f.user) for f in model],
                         [("model:strategy_mna", "high", "omar@example.com")])
        self.assertEqual(result.model["eligible"], 2)  # conversations with enough user text
        self.assertEqual((result.model["classified"], result.model["invalid"], result.model["errors"]), (1, 1, 0))
        self.assertEqual(seen[-1], (2, 2))
        req = MockOllama.seen[0]
        self.assertEqual(req["format"]["properties"]["sensitivity"]["enum"], ["none", "low", "medium", "high"])
        self.assertFalse(req["stream"])
        self.assertTrue(req["messages"][1]["content"].startswith("<text>"))

    def test_model_cap_and_errors(self):
        MockOllama.replies = {"acquisition": "HTTP500"}
        clf = OllamaClassifier(self.url, "qwen2.5:7b")
        result = analyze(self.records(), clf, llm_max=1)
        self.assertEqual((result.model["classified"], result.model["errors"]), (0, 1))
        self.assertEqual(clf.calls, 1)

    def test_check_fails_early(self):
        MockOllama.models = ["other:latest"]
        with self.assertRaisesRegex(OllamaError, "not pulled"):
            OllamaClassifier(self.url, "qwen2.5:7b").check()
        with self.assertRaisesRegex(OllamaError, "not reachable"):
            OllamaClassifier("http://127.0.0.1:9", "m").check()
        MockOllama.models = ["tiny:latest"]
        OllamaClassifier(self.url, "tiny").check()

    def test_mcp_names(self):
        self.assertEqual(mcp_server_of("mcp__jira__search"), "jira")
        self.assertIsNone(mcp_server_of("Bash"))
        self.assertIsNone(mcp_server_of("mcp__broken"))


class ReportTest(Base):
    def doc(self, **kw):
        records = self.records()
        return report.build(analyze(records, **kw), {"export": {"files_read": 3, "conversations": 2, "records": 9,
                            "skipped": {}, "unrecognized": {"message:sender='robot'": 1}}}, ["export"])

    def test_no_secret_and_no_markup_reaches_the_report(self):
        doc = self.doc()
        paths = report.write(doc, os.path.join(self.tmp.name, "r"))
        self.assertEqual([os.path.basename(p) for p in paths], ["findings.json", "report.md", "report.html"])
        for path in paths:
            text = open(path, encoding="utf-8").read()
            self.assertEqual(oct(os.stat(path).st_mode & 0o777), "0o600")
            for secret in (fx.AWS_KEY, fx.GH_TOKEN, fx.CARD, fx.SSN, "s3cretPw99", fx.XSS, "acquisition plan"):
                self.assertNotIn(secret, text, f"{secret!r} in {path}")
        html = open(paths[2], encoding="utf-8").read()
        self.assertEqual(html.count("<script"), 0)
        self.assertIn("1 items had a shape that the reader does not know", html)
        self.assertIn("The local model was off", html)
        self.assertIn("Rotate every exposed secret", html)

    def test_plan_follows_the_findings(self):
        doc = self.doc()
        areas = {a["category"] for a in doc["plan"]}
        self.assertTrue({"Credentials and secrets", "Financial data", "Personal data", "General"} <= areas)
        self.assertNotIn("Health data", areas)
        horizons = [a["horizon"] for a in doc["plan"]]
        self.assertEqual(horizons, sorted(horizons, key=["Now (this week)", "Next 30 days", "Next 90 days"].index))
        self.assertEqual(doc["coverage"]["model"], "off")
        self.assertEqual(doc["coverage"]["rules"], f"{doc['totals']['records']} of {doc['totals']['records']} "
                                                   "records that the readers returned (100%)")
        empty = build_plan({"by_category": {}}, has_mcp=False)
        self.assertFalse(any("MCP" in a["action"] for a in empty))
        self.assertEqual(rule_title("model:hr_data"), "Local model label: HR data")
        self.assertEqual(rule_title("unknown_rule"), "unknown_rule")

    def test_empty_tables_and_omitted_findings(self):
        doc = report.build(analyze([]), {}, [], max_findings=0)
        html = report.to_html(doc)
        self.assertIn("None found.", html)
        doc = report.build(analyze(self.records()), {}, [], max_findings=1)
        self.assertGreater(doc["html_findings_omitted"], 0)
        self.assertNotIn("findings_omitted", doc)
        self.assertIn("more findings are in findings.json", report.to_html(doc))


class CategoryStateTest(Base):
    def by_cat(self, **kw):
        return summarize(analyze(self.records(), **kw))["by_category"]

    def doc(self, result):
        return report.build(result, {}, [])

    def test_every_category_has_a_row(self):
        result = analyze(self.records())
        by_cat = summarize(result)["by_category"]
        self.assertEqual(set(by_cat), set(CATEGORIES))
        self.assertEqual(len(by_cat), 10)
        doc = self.doc(result)
        html, md = report.to_html(doc), report.to_markdown(doc)
        for title in CATEGORY_TITLES.values():
            self.assertIn(title.replace("&", "&amp;"), html)
            self.assertIn(f"| {title} |", md)
        self.assertIn("| Category | State | Worst | Conversations | Users |", md)

    def test_rule_categories(self):
        self.assertEqual(RULE_CATEGORIES, {"credentials", "personal_data", "financial_data", "source_code"})

    def test_rules_only_run_marks_model_categories_not_scanned(self):
        by_cat = self.by_cat()
        row = by_cat["hr_data"]
        self.assertEqual((row["state"], row["reason"], row["findings"]), ("not_scanned", "off", 0))
        self.assertEqual(row["detectors"], {"model": "not_scanned"})
        self.assertEqual(by_cat["credentials"]["state"], "found")
        self.assertEqual(by_cat["credentials"]["detectors"], {"rule": "found"})
        self.assertNotIn("model", by_cat["credentials"]["detectors"])
        self.assertIsNone(by_cat["credentials"]["reason"])
        html = report.to_html(self.doc(analyze(self.records())))
        self.assertIn("Not scanned. The local model was off.", html)

    def test_sampled_model_run_does_not_say_none_found(self):
        result = analyze(self.records())
        result.model.update(enabled=True, classified=300, eligible=900)
        by_cat = summarize(result)["by_category"]
        self.assertEqual(by_cat["hr_data"]["state"], "sampled")
        self.assertEqual(by_cat["hr_data"]["detectors"], {"model": "sampled"})
        doc = self.doc(result)
        copy = "Checked 300 of 900 conversations. None found in that sample."
        self.assertIn(copy, report.to_html(doc))
        self.assertIn(copy, report.to_markdown(doc))
        result.model.update(classified=900)
        by_cat = summarize(result)["by_category"]
        self.assertEqual((by_cat["hr_data"]["state"], by_cat["hr_data"]["reason"]), ("none_found", None))

    def test_model_finding_makes_the_row_found(self):
        MockOllama.replies = {"acquisition": json.dumps({"labels": ["strategy_mna"], "sensitivity": "high"})}
        clf = OllamaClassifier(self.url, "qwen2.5:7b")
        row = self.by_cat(classifier=clf)["strategy_mna"]
        self.assertEqual((row["state"], row["detectors"]), ("found", {"model": "found"}))

    def test_worst_is_null_for_empty_rows(self):
        by_cat = self.by_cat()
        empty = [k for k, v in by_cat.items() if v["findings"] == 0]
        self.assertTrue(empty)
        for k in empty:
            self.assertIsNone(by_cat[k]["worst"])
            self.assertEqual((by_cat[k]["users"], by_cat[k]["conversations"]), (0, 0))
        self.assertIn("credentials", by_cat)
        self.assertIsNotNone(by_cat["credentials"]["worst"])

    def test_rows_without_scan_have_no_chip_and_sort_last(self):
        by_cat = self.by_cat()
        states = [v["state"] for v in by_cat.values()]
        first_other = next(i for i, s in enumerate(states) if s != "found")
        self.assertTrue(all(s != "found" for s in states[first_other:]))
        tail = [k for k, v in by_cat.items() if v["state"] != "found"]
        self.assertEqual(tail, [c for c in CATEGORIES if c in tail])
        html = report.to_html(self.doc(analyze(self.records())))
        row = html.split("HR data</a>")[1].split('<div class="catrow">')[0]
        self.assertNotIn('class="sev', row)
        self.assertNotIn('class="bar"', row)
        md = report.to_markdown(self.doc(analyze(self.records())))
        self.assertIn("| HR data | Not scanned. The local model was off. | — | 0 | 0 |", md)

    def test_remediation_skips_empty_categories(self):
        doc = self.doc(analyze(self.records()))
        self.assertNotIn("HR data", {a["category"] for a in doc["plan"]})
        plan = build_plan({"by_category": {"hr_data": {"findings": 0, "users": 0, "worst": None}}}, False)
        self.assertEqual({a["category"] for a in plan}, {"General"})

    def test_model_credentials_finding_makes_the_row_found(self):
        result = analyze([])
        result.findings.append(_finding(detector="model", rule_id="model:credentials", severity="medium",
                                        mask="", value_hash=""))
        row = summarize(result)["by_category"]["credentials"]
        self.assertEqual(row["state"], "found")
        self.assertEqual(row["detectors"]["model"], "found")
        self.assertEqual(row["detectors"]["rule"], "none_found")

    def test_empty_run_says_none_found_only_for_rules(self):
        by_cat = summarize(analyze([]))["by_category"]
        self.assertEqual(by_cat["credentials"]["state"], "none_found")
        self.assertEqual(by_cat["personal_data"]["state"], "not_scanned")


KEY = b"k" * 32


def _finding(**kw):
    base = dict(detector="rule", rule_id="aws_access_key", category="credentials", severity="critical",
                source="claude_export", user="a@x.com", conversation_id="c1", role="user", mask="AKIA****",
                value_hash="h1", timestamp="2026-10-01T00:00:00Z")
    return Finding(**{**base, **kw})


class ReaderCountTest(Base):
    def test_readers_count_user_records(self):
        tmp = self.tmp.name
        # Claude export: 3 human and 2 assistant messages.
        msgs = [{"uuid": f"m{i}", "sender": s, "text": f"hello {i}", "created_at": "2026-10-01T10:00:00Z"}
                for i, s in enumerate(["human", "assistant", "human", "assistant", "human"])]
        exp = os.path.join(tmp, "exp")
        os.makedirs(exp)
        with open(os.path.join(exp, "conversations.json"), "w") as fh:
            json.dump([{"uuid": "c1", "name": "n", "account": {"uuid": "u1"}, "chat_messages": msgs}], fh)
        _, stats = claude_export.read(exp)
        self.assertEqual((stats.records, stats.user_records), (5, 3))
        # API dump
        dump = os.path.join(tmp, "dump")
        os.makedirs(os.path.join(dump, "chats"))
        with open(os.path.join(dump, "manifest.json"), "w") as fh:
            json.dump({}, fh)
        chat = {"id": "claude_chat_1", "user": {"email_address": "a@example.com"}, "chat_messages": [
            {"role": r, "created_at": "2026-10-01T10:00:00Z", "content": [{"type": "text", "text": f"t{i}"}]}
            for i, r in enumerate(["user", "assistant", "user", "assistant", "user"])]}
        with open(os.path.join(dump, "chats", "c1.json"), "w") as fh:
            json.dump(chat, fh)
        _, stats = claude_api_dump.read(dump)
        self.assertEqual((stats.records, stats.user_records), (5, 3))
        # Device bundle: Claude Code transcript.
        lines = [{"type": t, "sessionId": "s1", "timestamp": "2026-11-01T08:00:0%dZ" % i,
                  "message": {"role": t, "content": f"text {i}"}}
                 for i, t in enumerate(["user", "assistant", "user", "assistant", "user"])]
        name = "agen-scan-h-dana-20261110T000000Z"
        folder = os.path.join(tmp, "bundles")
        os.makedirs(folder)
        members = {"manifest.json": json.dumps({"host": "h", "user": "dana"}),
                   "claude-code/projects/-r/s1.jsonl": "\n".join(json.dumps(x) for x in lines)}
        with tarfile.open(os.path.join(folder, name + ".tar.gz"), "w:gz") as tf:
            for rel, text in members.items():
                data = text.encode()
                info = tarfile.TarInfo(f"{name}/{rel}")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        _, stats = device_bundle.read(folder)
        self.assertEqual((stats.records, stats.user_records), (5, 3))


class OrderTest(Base):
    def test_findings_order_is_total(self):
        import agenscan.analyze as an
        items = [_finding(source="a"), _finding(source="b"), _finding(role="tool_call"), _finding(role="user"),
                 _finding(value_hash="h0"), _finding(value_hash="h2")]
        expected = None
        for seed in range(5):
            shuffled = items[:]
            random.Random(seed).shuffle(shuffled)
            ordered = sorted(shuffled, key=an.finding_sort_key)
            keys = [(f.source, f.role, f.value_hash) for f in ordered]
            expected = expected or keys
            self.assertEqual(keys, expected)

    def test_same_input_gives_identical_findings_and_summary(self):
        def run():
            r = analyze(self.records(), hash_key=KEY)
            return json.dumps([f.__dict__ for f in r.findings], sort_keys=True), json.dumps(summarize(r), sort_keys=True,
                                                                                         default=list)
        self.assertEqual(run(), run())

    def test_hash_key_is_random_by_default(self):
        a, b = analyze(self.records()), analyze(self.records())
        self.assertNotEqual({f.value_hash for f in a.findings if f.value_hash},
                            {f.value_hash for f in b.findings if f.value_hash})
        self.assertEqual([(f.rule_id, f.mask) for f in a.findings if f.rule_id == "aws_access_key"],
                         [(f.rule_id, f.mask) for f in b.findings if f.rule_id == "aws_access_key"])


class WriteTest(Base):
    def setUp(self):
        super().setUp()
        self.out = os.path.join(self.tmp.name, "report")

    def scan(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["scan", "--claude-export", fx.claude_export(self.tmp.name), "--llm", "off",
                         "--out", self.out, *extra])
        return code, err.getvalue()

    def test_findings_json_holds_all_findings(self):
        findings = [_finding(conversation_id=f"c{i}", value_hash=f"h{i}") for i in range(3500)]
        result = analyze(self.records(), hash_key=KEY)
        result.findings = findings
        doc = report.build(result, {}, [])
        self.assertEqual(len(doc["findings"]), 3500)
        self.assertEqual(doc["html_findings_omitted"], 500)
        self.assertEqual(len(json.loads(json.dumps(doc))["findings"]), 3500)
        self.assertIn("500 more findings are in findings.json", report.to_html(doc))

    def test_interrupt_leaves_no_report(self):
        def boom(*a, **k):
            self.assertTrue(any(n.endswith(".tmp") for n in os.listdir(self.out)))
            raise KeyboardInterrupt
        with mock.patch("agenscan.report.os.replace", boom):
            code, err = self.scan()
        self.assertEqual(code, 130)
        self.assertEqual(os.listdir(self.out), [])

    def scan_forensic(self, patch_target, **kw):
        with mock.patch(patch_target, **kw):
            return self.scan("--forensic")

    def tree(self):
        return [os.path.join(d, n) for d, _, ns in os.walk(self.out) for n in ns]

    def test_interrupt_with_forensic_leaves_nothing(self):
        def boom(*a, **k):
            names = [os.path.basename(p) for p in self.tree()]
            self.assertTrue(len(names) > 3 and all(n.endswith(".tmp") for n in names), names)
            raise KeyboardInterrupt
        code, err = self.scan_forensic("agenscan.report.os.replace", new=boom)
        self.assertEqual(code, 130)
        self.assertEqual(self.tree(), [])

    def test_before_rename_failure_renames_nothing(self):
        class Tripped(Exception):
            pass
        real, seen = report.write_all, []

        def stop():
            names = [os.path.relpath(p, self.out) for p in self.tree()]
            seen.append(names)
            raise Tripped

        with mock.patch("agenscan.__main__.report.write_all",
                        side_effect=lambda pairs, **k: real(pairs, before_rename=stop)):
            with self.assertRaises(Tripped):
                self.scan("--forensic")
        self.assertEqual(len(seen), 1)  # stop ran once
        names = seen[0]
        self.assertTrue(all(n.endswith(".tmp") for n in names), names)  # nothing renamed yet
        self.assertEqual(sum(1 for n in names if os.sep not in n), 3)   # the report temps
        self.assertGreater(sum(1 for n in names if n.startswith("forensic")), 2)  # the forensic temps
        self.assertEqual(self.tree(), [])

    def test_wrote_lines_with_a_trailing_slash(self):
        self.out += os.sep
        code, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertEqual(err.count("wrote "), 3)

    def test_interrupt_in_the_rename_loop_does_not_claim_no_report(self):
        real, calls = os.replace, []

        def second_boom(a, b):
            calls.append(b)
            if len(calls) == 2:
                raise KeyboardInterrupt
            real(a, b)
        code, err = self.scan_forensic("agenscan.report.os.replace", new=second_boom)
        self.assertEqual(code, 130)
        self.assertNotIn("no report was written", err)
        self.assertIn("not complete", err)
        self.assertEqual([p for p in self.tree() if p.endswith(".tmp")], [])

    def test_leftover_tmp_does_not_block_next_scan(self):
        os.makedirs(self.out)
        with open(os.path.join(self.out, ".agen-scan-stray.tmp"), "w") as fh:
            fh.write("x")
        code, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertIn("report.html", os.listdir(self.out))

    def test_unwritable_report_exits_2(self):
        with mock.patch("agenscan.report.os.replace", side_effect=PermissionError(13, "Permission denied")):
            code, err = self.scan()
        self.assertEqual(code, 2)
        self.assertIn(f"error: cannot write {os.path.join(self.out, 'findings.json')}: Permission denied", err)
        self.assertNotIn("--model off", err)
        self.assertEqual(os.listdir(self.out), [])

    def test_duplicate_output_path_is_refused_before_a_temp_file(self):
        os.makedirs(self.out)
        path = os.path.join(self.out, "page.html")
        made = []
        real = tempfile.mkstemp

        def counting(*a, **k):
            made.append(1)
            return real(*a, **k)
        with mock.patch("agenscan.report.tempfile.mkstemp", side_effect=counting):
            with self.assertRaisesRegex(ValueError, "duplicate output path"):
                report.write_all({path: b"one", os.path.join(self.out, ".", "page.html"): b"two"})
        self.assertEqual(made, [])
        self.assertEqual(os.listdir(self.out), [])
        pairs = iter([(path, b"one"), (path, b"two")])  # a stream: the second pair is refused, the first temp goes
        with self.assertRaisesRegex(ValueError, "duplicate output path"):
            report.write_all(pairs)
        self.assertEqual(os.listdir(self.out), [])

    def test_temp_file_that_cannot_be_deleted_is_named(self):
        os.makedirs(self.out)
        path = os.path.join(self.out, "report.html")

        class Tripped(Exception):
            pass

        def stop():
            raise Tripped
        err = io.StringIO()
        with mock.patch("agenscan.report.os.remove", side_effect=PermissionError(13, "Permission denied")), \
                contextlib.redirect_stderr(err):
            with self.assertRaises(Tripped):
                report.write_all({path: b"x"}, before_rename=stop)
        tmp = [n for n in os.listdir(self.out) if n.endswith(".tmp")]
        self.assertEqual(len(tmp), 1)
        self.assertIn(f"warning: could not delete {os.path.join(self.out, tmp[0])}: Permission denied. "
                      "It holds report text: delete it by hand.", err.getvalue())

    def test_duplicate_output_path_exits_2(self):
        with mock.patch("agenscan.__main__.report.write_all",
                        side_effect=ValueError("duplicate output path x: two outputs would write the same file")):
            code, err = self.scan()
        self.assertEqual(code, 2)
        self.assertIn("error: duplicate output path x", err)
        self.assertNotIn("Traceback", err)

    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_reports_are_written_0600(self):
        code, err = self.scan("--forensic")
        self.assertEqual(code, 0, err)
        for name in ("findings.json", "report.md", "report.html"):
            self.assertEqual(os.stat(os.path.join(self.out, name)).st_mode & 0o777, 0o600, name)
        self.assertEqual(os.stat(os.path.join(self.out, "forensic", "index.html")).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.join(self.out, "forensic")).st_mode & 0o777, 0o700)


class CliTest(Base):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_scan_all_inputs_with_model(self):
        MockOllama.replies = {"acquisition": json.dumps({"labels": ["strategy_mna"], "sensitivity": "medium"})}
        out_dir = os.path.join(self.tmp.name, "report")
        code, out, err = self.run_cli(
            "scan", "--claude-export", fx.claude_export(self.tmp.name), "--device-bundles",
            fx.device_bundle(self.tmp.name), "--ollama-url", self.url, "--model", "qwen2.5:7b", "--out", out_dir,
            "--pseudonymize-users")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"^\d+ findings: \d+ critical")
        doc = json.load(open(os.path.join(out_dir, "findings.json")))
        self.assertEqual(doc["model"]["classified"], 2)
        self.assertIn("strategy_mna", doc["summary"]["by_category"])
        self.assertIn("local model: 2/2", err)

    def test_errors(self):
        self.assertEqual(self.run_cli("scan")[0], 2)
        out = os.path.join(self.tmp.name, "r")
        code, _, err = self.run_cli("scan", "--claude-export", self.tmp.name, "--llm", "off", "--out", out)
        self.assertEqual(code, 2)
        self.assertIn("conversations.json not found", err)
        code, _, err = self.run_cli("scan", "--claude-export", fx.claude_export(self.tmp.name),
                                    "--ollama-url", "http://127.0.0.1:9", "--model", "qwen2.5:7b", "--out", out)
        self.assertEqual(code, 3)
        self.assertIn("--llm off", err)

    def test_report_folder_must_be_writable_before_the_scan(self):
        blocker = os.path.join(self.tmp.name, "a-file")
        with open(blocker, "w"):
            pass
        code, _, err = self.run_cli("scan", "--claude-export", fx.claude_export(self.tmp.name), "--llm", "off",
                                    "--out", os.path.join(blocker, "sub"))
        self.assertEqual(code, 2)
        self.assertIn("cannot write to the report folder", err)

    def test_input_limits_show_in_the_report(self):
        out_dir = os.path.join(self.tmp.name, "report")
        code, _, err = self.run_cli("scan", "--device-bundles", fx.device_bundle(self.tmp.name, truncated=True),
                                    "--llm", "off", "--out", out_dir)
        self.assertEqual(code, 0, err)
        with open(os.path.join(out_dir, "report.html"), encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn("The input has limits", html)
        self.assertIn("reached its size cap of 5 MB", html)
        self.assertIn("covers the last 3 days only", html)
        self.assertIn("MCP inventory skipped: no python3", html)
        self.assertIn("dana@host1", html)

    def test_pseudonyms_hide_the_device_owner_in_the_limits(self):
        out_dir = os.path.join(self.tmp.name, "report")
        code, _, err = self.run_cli("scan", "--device-bundles", fx.device_bundle(self.tmp.name, truncated=True),
                                    "--llm", "off", "--out", out_dir, "--pseudonymize-users")
        self.assertEqual(code, 0, err)
        for name in ("report.html", "report.md", "findings.json"):
            with open(os.path.join(out_dir, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("dana", text)
            self.assertNotIn("host1", text)
        self.assertIn("one device: the bundle reached its size cap", text)

    def test_fetch_needs_a_key_from_the_environment(self):
        os.environ.pop("ANTHROPIC_COMPLIANCE_ACCESS_KEY", None)
        code, _, err = self.run_cli("fetch-claude", "--out", self.tmp.name)
        self.assertEqual(code, 2)
        self.assertIn("ANTHROPIC_COMPLIANCE_ACCESS_KEY", err)


if __name__ == "__main__":
    unittest.main()
