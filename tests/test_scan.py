import contextlib
import html
import importlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import random
import tarfile
import types
import unittest
from pathlib import Path
from unittest import mock

import agenscan
from agenscan import classifier, report
from agenscan.__main__ import main
from agenscan.analyze import RULE_CATEGORIES, analyze, mcp_server_of, summarize
from agenscan.remediation import CATEGORY_TITLES
from agenscan import analyze as analyze_mod
from agenscan.records import TOOL_CALL, TOOL_RESULT, USER, Record
from agenscan.rules import CATEGORIES
from agenscan.analyze import Finding
from agenscan.readers import claude_api_dump, claude_export, device_bundle
from agenscan.remediation import build_plan, rule_title
from tests import fixtures as fx
from tests import model_fixture as mfx
from tests.needs import requires_numpy

ROOT = Path(__file__).resolve().parent.parent


LOWER_PRIORITY = classifier.lower_priority  # the real one: setUp patches it out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def records(self):
        a, _ = claude_export.read(fx.claude_export(self.tmp.name))
        b, _ = device_bundle.read(fx.device_bundle(self.tmp.name))
        return list(a) + list(b)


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
        self.assertEqual(doc["coverage"]["model"], "Not scanned. The local model was off (--model off).")
        self.assertEqual(doc["coverage"]["rules"], f"{doc['totals']['records']} of {doc['totals']['records']} "
                                                   "records that the readers returned (100%)")
        empty = build_plan({"by_category": {}}, has_mcp=False)
        self.assertFalse(any("MCP" in a["action"] for a in empty))
        self.assertEqual(rule_title("model:hr_data"), "Local model label: HR data")
        self.assertEqual(rule_title("unknown_rule"), "unknown_rule")

    def test_every_count_drills_down_to_its_findings(self):
        doc = self.doc()
        page = report.to_html(doc)
        ids = re.findall(r' id="([^"]*)"', page)
        self.assertEqual(len(ids), len(set(ids)), "duplicate ids")
        missing = {link for link in re.findall(r'href="#([^"]*)"', page) if link not in set(ids)}
        self.assertEqual(missing, set(), "links with no target")

        def block(anchor):
            m = re.search(rf'<details open class="dd" id="{re.escape(anchor)}">(.*?)</details>', page, re.S)
            self.assertIsNotNone(m, anchor)
            return m.group(1)

        findings = doc["findings"]
        # severity tile -> severity block -> detector, user and conversation
        self.assertIn('<a class="tile" href="#sev-critical">', page)
        crit = block("sev-critical")
        for f in (f for f in findings if f["severity"] == "critical"):
            self.assertIn(f'href="#rule-{f["rule_id"]}"', crit)
            self.assertIn(html.escape(f["user"]), crit)
        # category row -> category block; month row -> month block
        cat = next(iter({f["category"] for f in findings}))
        self.assertIn(f'href="#cat-{cat}"', page)
        self.assertIn(f'id="cat-{cat}"', page)
        month = next(f["timestamp"][:7] for f in findings if f["timestamp"])
        self.assertIn(f'href="#mo-{month}"', page)
        detectors = block(f"mo-{month}").split("By user")[0]
        rows = re.findall(r'<tr><td>.*?</td><td>.*?</td><td class="n">(\d+)</td>', detectors)  # the Findings column
        self.assertTrue(rows)
        self.assertEqual(sum(1 for f in findings if f["timestamp"][:7] == month), sum(int(n) for n in rows))
        # user -> user block with each conversation of the user
        user = next(iter(doc["summary"]["by_user"]))
        self.assertIn('href="#u-1"', page)
        u1 = block("u-1")
        self.assertIn(html.escape(user), page)
        self.assertIn('href="#cv-', u1)
        # conversation -> every finding of the conversation, masked
        conv = {(f["source"], f["conversation_id"]) for f in findings}
        self.assertEqual(len(re.findall(r'id="cv-\d+"', page)), len(conv))
        cv1 = block("cv-1")
        first = findings[0]
        in_conv = [f for f in findings if (f["source"], f["conversation_id"]) == (first["source"], first["conversation_id"])]
        self.assertEqual(cv1.count("<tr>") - 1, len(in_conv))
        self.assertIn(html.escape(first["conversation_id"]), cv1)
        # connector -> connector block with its tools, users and the findings of its own tool data
        in_tools = [f for f in findings if f["connector"]]
        self.assertTrue(in_tools)
        self.assertLessEqual({f["connector"] for f in in_tools}, set(doc["connectors"]))
        for i, (name, v) in enumerate(doc["connectors"].items(), 1):
            c = block(f"conn-{i}")
            for tool in v["tools"]:
                self.assertIn(html.escape(tool), c)
            mine = [f for f in in_tools if f["connector"] == name]
            if mine:
                self.assertEqual(len(re.findall(r'href="#cv-', c)),
                                 len({(f["source"], f["conversation_id"]) for f in mine}))
            else:
                self.assertIn("No finding in its tool data.", c)
        # every block leads back to its section
        self.assertIn('<p class="up"><a href="#conversations">', cv1)

    def test_an_unnamed_tool_result_belongs_to_its_call(self):
        # fixtures: a Claude Code result names only tool_use_id "t1"; its call is Bash with a connection string
        doc = self.doc()
        ssn = [f for f in doc["findings"] if f["rule_id"] == "us_ssn" and f["source"] == "claude_code"]
        self.assertEqual([(f["tool_name"], f["connector"]) for f in ssn],
                         [("Bash", analyze_mod.BUILT_IN_OF_SOURCE.get("claude_code", analyze_mod.BUILT_IN))])

    def test_one_value_in_two_connectors_is_two_findings(self):
        recs = [Record("claude_code", "u@x", "c1", TOOL_CALL, "{}", tool_name="mcp__github__get", tool_use_id="a"),
                Record("claude_code", "u@x", "c1", TOOL_CALL, "{}", tool_name="mcp__jira__get", tool_use_id="b"),
                Record("claude_code", "u@x", "c1", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_use_id="a"),
                Record("claude_code", "u@x", "c1", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_use_id="b")]
        doc = report.build(analyze(recs), {}, [])
        self.assertEqual(sorted(f["connector"] for f in doc["findings"] if f["rule_id"] == "github_token"),
                         ["github", "jira"])
        page = report.to_html(doc)
        for i, name in enumerate(doc["connectors"], 1):
            self.assertNotIn("No finding in its tool data.", re.search(rf'id="conn-{i}">(.*?)</details>', page, re.S).group(1))

    def test_a_connector_with_only_omitted_findings_says_so(self):
        recs = [Record("claude_code", "u@x", "c1", TOOL_CALL, "{}", tool_name="mcp__github__get", tool_use_id="a"),
                Record("claude_code", "u@x", "c1", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_use_id="a")]
        page = report.to_html(report.build(analyze(recs), {}, [], max_findings=0))
        self.assertIn("1 findings in its tool data are only in findings.json.", page)
        self.assertNotIn("No finding in its tool data.", page)

    def test_a_drill_down_table_stops_at_rows(self):
        findings = [_finding(conversation_id="c1", value_hash=f"h{i}") for i in range(report.ROWS + 5)]
        result = analyze(self.records(), hash_key=KEY)
        result.findings = findings
        page = report.to_html(report.build(result, {}, []))
        cv1 = re.search(r'id="cv-1">(.*?)</details>', page, re.S).group(1)
        self.assertEqual(cv1.count("<tr>") - 1, report.ROWS)
        self.assertIn("5 more findings are in findings.json.", cv1)
        result.findings = [_finding(conversation_id=f"c{i}", user=f"u{i}@x", value_hash=f"h{i}")
                           for i in range(report.ROWS + 3)]
        sev = re.search(r'id="sev-critical">(.*?)</details>',
                        report.to_html(report.build(result, {}, [])), re.S).group(1)
        self.assertIn("3 more users are in findings.json.", sev)
        self.assertIn("3 more conversations are in findings.json.", sev)

    def test_codex_output_belongs_to_its_call(self):
        records = [r for r in self.records() if r.source == "codex" and r.tool_use_id]
        self.assertEqual([(r.role, r.tool_use_id) for r in records], [(TOOL_CALL, "k1"), (TOOL_RESULT, "k1")])
        recs = [Record("codex", "u@x", "s", TOOL_CALL, "{}", tool_name="shell", tool_use_id="k1"),
                Record("codex", "u@x", "s", TOOL_RESULT, f"out {fx.GH_TOKEN}", tool_use_id="k1")]
        f = analyze(recs).findings[0]
        self.assertEqual((f.tool_name, f.connector), ("shell", "Codex built-in tools"))

    def test_a_named_result_takes_the_connector_of_its_call(self):
        recs = [Record("claude_api", "u@x", "c", TOOL_CALL, "{}", tool_name="search_tickets", connector="Jira",
                       tool_use_id="x"),
                Record("claude_api", "u@x", "c", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_name="search_tickets",
                       tool_use_id="x")]
        f = analyze(recs).findings[0]
        self.assertEqual(f.connector, "Jira")
        page = report.to_html(report.build(analyze(recs), {}, []))
        self.assertNotIn("No finding in its tool data.", page)

    def test_codex_mcp_namespace_names_the_connector(self):
        extra = [{"type": "response_item", "payload": {"type": "function_call", "name": "search",
                                                       "namespace": "mcp__jira", "call_id": "k2", "arguments": "{}"}},
                 {"type": "response_item", "payload": {"type": "function_call", "name": "lookup",
                                                       "namespace": "crm", "call_id": "k3", "arguments": "{}"}},
                 {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "k2",
                                                       "output": f"t {fx.GH_TOKEN}"}}]
        records = list(device_bundle.read(fx.device_bundle(self.tmp.name, extra_codex=extra))[0])
        self.assertEqual([r.tool_name for r in records if r.source == "codex" and r.role == TOOL_CALL],
                         ["shell", "mcp__jira__search", "lookup"])
        found = [f for f in analyze(records).findings if f.source == "codex" and f.role == TOOL_RESULT]
        self.assertEqual([(f.tool_name, f.connector) for f in found], [("mcp__jira__search", "jira")])

    def test_a_result_that_names_its_connector_gets_a_block(self):
        for recs in (
                [Record("claude_api", "u@x", "c", TOOL_CALL, "{}", tool_name="search", tool_use_id="x"),
                 Record("claude_api", "u@x", "c", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_name="search",
                        connector="Jira", tool_use_id="x")],
                [Record("claude_api", "u@x", "c", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_name="search",
                        connector="Jira", tool_use_id="gone")]):
            doc = report.build(analyze(recs), {}, [])
            self.assertEqual([f["connector"] for f in doc["findings"]], ["Jira"])
            self.assertIn("Jira", doc["connectors"])
            page = report.to_html(doc)
            i = list(doc["connectors"]).index("Jira") + 1
            jira = re.search(rf'id="conn-{i}"><summary>(.*?)</summary>(.*?)</details>', page, re.S)
            self.assertEqual(jira.group(1), "Jira · 1 calls")  # the call and its findings share one connector
            self.assertIn('href="#cv-1"', jira.group(2))
            self.assertEqual(list(doc["connectors"]), ["Jira"])  # the call left the built-in bucket
            # integration_name alone, with no server and no prefix, is a product tool (the rule of the calls)
            self.assertFalse(doc["connectors"]["Jira"]["external"])
        recs = [Record("claude_api", "u@x", "c", TOOL_CALL, "{}", tool_name="search", tool_use_id="x"),
                Record("claude_api", "u@x", "c", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_name="search",
                       connector="Jira", server_url="https://mcp.jira.example/sse", tool_use_id="x")]
        self.assertTrue(analyze(recs).connectors["Jira"]["external"])

    def test_a_moved_call_takes_its_user_dates_and_findings_along(self):
        C, R = TOOL_CALL, TOOL_RESULT
        recs = [Record("claude_api", "b@x", "c2", C, "{}", tool_name="web_search", tool_use_id="y",
                       timestamp="2026-10-05T00:00:00Z"),
                Record("claude_api", "a@x", "c1", C, f"{{\"q\": \"{fx.GH_TOKEN}\"}}", tool_name="search",
                       tool_use_id="x", timestamp="2026-10-01T00:00:00Z"),
                Record("claude_api", "a@x", "c1", R, "ok", tool_name="search", connector="Jira", tool_use_id="x")]
        result = analyze(recs)
        built_in = result.connectors[analyze_mod.BUILT_IN]
        self.assertEqual((built_in["calls"], built_in["users"], built_in["first"]), (1, ["b@x"], "2026-10-05T00:00:00Z"))
        self.assertEqual((result.connectors["Jira"]["calls"], result.connectors["Jira"]["users"]), (1, ["a@x"]))
        self.assertEqual([f.connector for f in result.findings if f.rule_id == "github_token"], ["Jira"])

    def test_each_missing_call_is_one_use(self):
        R = TOOL_RESULT
        recs = [Record("claude_api", "a@x", "c1", TOOL_CALL, "{}", tool_name="get", connector="Jira", tool_use_id="k"),
                Record("claude_api", "b@x", "c2", R, "x", tool_name="get", connector="Jira", tool_use_id="m1"),
                Record("claude_api", "c@x", "c3", R, "x", tool_name="find", connector="Jira", tool_use_id="m2")]
        jira = analyze(recs).connectors["Jira"]
        self.assertEqual((jira["calls"], jira["users"], jira["tools"]), (3, ["a@x", "b@x", "c@x"], {"get": 2, "find": 1}))

    def test_one_server_is_one_connector(self):
        recs = [Record("claude_api", "a@x", "c", TOOL_CALL, "{}", tool_name="search", server_url="https://mcp.jira.example",
                       tool_use_id="x"),
                Record("claude_api", "a@x", "c", TOOL_RESULT, "ok", tool_name="search", connector="Jira", tool_use_id="x"),
                Record("claude_api", "a@x", "c", TOOL_CALL, "{}", tool_name="search", connector="Jira",
                       server_url="https://mcp.jira.example", tool_use_id="z")]
        result = analyze(recs)
        self.assertEqual(list(result.connectors), ["Jira"])
        self.assertEqual(result.connectors["Jira"]["calls"], 2)

    def test_a_split_finding_keeps_its_own_tool_and_date(self):
        C, R = TOOL_CALL, TOOL_RESULT
        recs = [Record("claude_code", "u@x", "c1", C, "{}", tool_name="mcp__github__get", tool_use_id="a"),
                Record("claude_code", "u@x", "c1", R, f"t {fx.GH_TOKEN}", tool_use_id="a",
                       timestamp="2026-09-01T00:00:00Z"),
                Record("claude_code", "u@x", "c1", C, "{}", tool_name="mcp__jira__get", tool_use_id="b"),
                Record("claude_code", "u@x", "c1", R, f"t {fx.GH_TOKEN}", tool_use_id="b",
                       timestamp="2026-10-01T00:00:00Z")]
        got = sorted((f.connector, f.tool_name, f.timestamp[:7]) for f in analyze(recs).findings)
        self.assertEqual(got, [("github", "mcp__github__get", "2026-09"), ("jira", "mcp__jira__get", "2026-10")])

    def test_a_call_with_no_id_is_counted_at_once(self):
        recs = [Record("codex", "u@x", "s", TOOL_CALL, f"{{\"k\": \"{fx.GH_TOKEN}\"}}", tool_name="shell")
                for _ in range(3)]
        result = analyze(recs)
        self.assertEqual(result.connectors["Codex built-in tools"]["calls"], 3)
        self.assertEqual([f.connector for f in result.findings], ["Codex built-in tools"])

    def test_a_matched_result_named_by_its_server_prefix(self):
        recs = [Record("claude_api", "u@x", "c", TOOL_CALL, "{}", tool_name="search", tool_use_id="x"),
                Record("claude_api", "u@x", "c", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_name="mcp__mcp.jira.example__search",
                       server_url="https://mcp.jira.example", tool_use_id="x")]
        result = analyze(recs)
        self.assertEqual(list(result.connectors), ["mcp.jira.example"])
        self.assertTrue(result.connectors["mcp.jira.example"]["external"])
        self.assertEqual([f.connector for f in result.findings], ["mcp.jira.example"])

    def test_a_built_in_result_with_no_id_joins_its_bucket(self):
        recs = [Record("chatgpt_export", "u@x", "c", TOOL_CALL, "print(1)", tool_name="python"),
                Record("chatgpt_export", "u@x", "c", TOOL_RESULT, f"out {fx.GH_TOKEN}", tool_name="python")]
        result = analyze(recs)
        self.assertEqual(result.connectors["ChatGPT built-in tools"]["calls"], 1)  # no second call
        self.assertEqual([f.connector for f in result.findings], ["ChatGPT built-in tools"])
        self.assertNotIn("No finding in its tool data.", report.to_html(report.build(result, {}, [])))

    def test_a_call_and_result_with_no_ids_count_once(self):
        records, _ = claude_export.read(fx.claude_export(self.tmp.name))
        result = analyze(records)
        self.assertEqual((result.connectors["jira"]["calls"], result.connectors["jira"]["tools"]), (1, {"mcp__jira__search": 1}))
        recs = [Record("chatgpt_export", "u@x", "c", TOOL_CALL, "{}", tool_name="crm:lookup"),
                Record("chatgpt_export", "u@x", "c", TOOL_RESULT, f"t {fx.GH_TOKEN}", tool_name="crm:lookup")]
        result = analyze(recs)
        self.assertEqual(result.connectors["crm"]["calls"], 1)
        self.assertEqual([f.connector for f in result.findings], ["crm"])

    def test_built_in_results_with_no_call_get_a_block(self):
        recs = [Record("chatgpt_export", "u@x", "c", TOOL_RESULT, f"out {fx.SSN}", tool_name="python"),
                Record("chatgpt_export", "u@x", "c", TOOL_RESULT, "page", tool_name="browser")]
        result = analyze(recs)
        bucket = result.connectors["ChatGPT built-in tools"]
        self.assertEqual((bucket["calls"], bucket["tools"]), (2, {"python": 1, "browser": 1}))
        self.assertEqual([f.connector for f in result.findings], ["ChatGPT built-in tools"])
        self.assertNotIn("No finding in its tool data.", report.to_html(report.build(result, {}, [])))

    def test_a_result_named_only_by_its_server_url(self):
        recs = [Record("claude_code", "u@x", "s", TOOL_CALL, "{}", tool_name="search", tool_use_id="x"),
                Record("claude_code", "u@x", "s", TOOL_RESULT, f"t {fx.GH_TOKEN}", server_url="https://mcp.acme.example/sse",
                       tool_use_id="x")]
        result = analyze(recs)
        self.assertEqual(list(result.connectors), ["mcp.acme.example"])
        self.assertEqual([f.connector for f in result.findings], ["mcp.acme.example"])

    def test_codex_default_namespace_stays_built_in(self):
        extra = [{"type": "response_item", "payload": {"type": "function_call", "name": "exec", "namespace": "functions",
                                                       "call_id": "k9", "arguments": "{}"}}]
        result = analyze(device_bundle.read(fx.device_bundle(self.tmp.name, extra_codex=extra))[0])
        codex = {k: v for k, v in result.connectors.items() if k.startswith("Codex") or k == "functions"}
        self.assertEqual(list(codex), ["Codex built-in tools"])
        self.assertFalse(codex["Codex built-in tools"]["external"])

    def test_a_user_with_only_omitted_findings_says_so(self):
        page = report.to_html(report.build(analyze(self.records()), {}, [], max_findings=0))
        u1 = re.search(r'id="u-1">(.*?)</details>', page, re.S).group(1)
        self.assertRegex(u1, r"\d+ findings of this user are only in findings.json.")
        self.assertNotIn("None found.", u1)

    def test_drill_down_links_need_a_shown_finding(self):
        doc = report.build(analyze(self.records()), {}, [], max_findings=0)
        page = report.to_html(doc)
        self.assertNotIn('class="tile"', page)
        self.assertNotIn('href="#cat-', page)
        self.assertNotIn('href="#mo-', page)
        self.assertNotIn('id="cv-', page)
        ids = set(re.findall(r' id="([^"]*)"', page))
        self.assertEqual({link for link in re.findall(r'href="#([^"]*)"', page) if link not in ids}, set())

    def test_empty_tables_and_omitted_findings(self):
        doc = report.build(analyze([]), {}, [], max_findings=0)
        html = report.to_html(doc)
        self.assertIn("None found.", html)
        doc = report.build(analyze(self.records()), {}, [], max_findings=1)
        self.assertGreater(doc["html_findings_omitted"], 0)
        self.assertNotIn("findings_omitted", doc)
        self.assertIn("more findings are in findings.json", report.to_html(doc))


    SALES = ("Talk to Agen.co", "Close the gaps", "Agen.co controls it", "Agen.co module", "Browser Shield",
             "Endpoint Shield", "MCP Gateway", "AI Gateway", "Threat Analyser", "Discovery")

    def test_html_is_offline_and_has_no_sales_copy(self):
        html = report.to_html(self.doc())
        # Links and CSS: only https://agen.co leaves the page. A URL can show as data only inside <code>
        # (an MCP target from the input); it is text, not a link.
        self.assertEqual([h for h in re.findall(r'href="([^"]*)"', html) if not h.startswith("#")],
                         ["https://agen.co"])
        self.assertIn("https://mcp.example.com", html)  # the fixture has an MCP target with a URL
        outside_code = re.sub(r"<code>.*?</code>", "", html, flags=re.S)
        self.assertEqual(re.findall(r"https?://[^\s\"'<>)]+", outside_code), ["https://agen.co"])
        for marker in ("<link", "<img", "<svg", "<script", "src=", "@import", "url(", "@font-face"):
            self.assertNotIn(marker, html)
        for words in self.SALES:
            self.assertNotIn(words, html)
        self.assertEqual(html.count("Agen.co"), 2)  # "by Agen.co" in the header and in the footer line
        self.assertIn('<a href="https://agen.co">agen.co</a>', html)
        self.assertNotIn("animation", html)  # no blinking cursor

    def test_html_theme_tokens_and_fonts(self):
        html = report.to_html(self.doc())
        css = html[html.index("<style>"):html.index("</style>")]
        self.assertIn("@media screen and (prefers-color-scheme: dark)", css)
        self.assertIn("@media print", css)
        rules = css[css.index("}", css.index("--sans")):]  # after the first :root block
        rules = re.sub(r":root\{[^}]*\}", "", rules)
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,6}\b|rgba?\(", rules), [])  # every colour is a token
        self.assertIn("font:15px/1.65 var(--mono)", css)

    def test_command_line_shows_input_names_only(self):
        doc = self.doc()
        doc["inputs"] = ["claude_export: claude-export.zip", "chatgpt_export: input 1", "device_bundles: lee/bundles"]
        doc["forensic"] = True
        html = report.to_html(doc)
        cmd = html[html.index('<pre class="cmd"'):html.index("</pre>")]
        self.assertIn("aria-label=\"Command that produced this report, quoted for a POSIX shell, paths not shown: agen-scan scan --claude-export "
                      "claude-export.zip --chatgpt-export &#x27;input 1&#x27; --device-bundles lee/bundles "
                      "--forensic\"", cmd)
        self.assertIn('<span class="flag">--claude-export</span> claude-export.zip', cmd)
        self.assertIn('<p class="cmdnote">Quoted for a POSIX shell (macOS, Linux, WSL).</p>', html)
        self.assertNotIn("Command Prompt", html)
        self.assertNotIn("--out", cmd)
        self.assertIn("[info]</span> input: Claude organization data export (claude-export.zip)", html)
        for inputs in ([], ["export"]):
            doc["inputs"], doc["forensic"] = inputs, False
            html = report.to_html(doc)
            self.assertIn("Command that produced this report, quoted for a POSIX shell, paths not shown: agen-scan scan\"", html)

    def test_command_line_shows_the_options_that_change_the_result(self):
        doc = self.doc()
        doc["inputs"] = ["claude_api: input 1", "chatgpt_export: input 1", "claude_api: input 2"]
        doc["scan_options"] = {"model_off": True, "model_dir": False, "pseudonymize_users": True,
                               "fetch_claude": True, "since_days": 30, "max_chats": None, "no_sessions": True,
                               "fetched_input": "claude_api: input 2"}
        html = report.to_html(doc)
        # an existing dump stays --claude-api-dump; only the fetched folder is --fetch-claude
        self.assertIn("paths not shown: agen-scan scan --claude-api-dump &lt;input 1&gt; --chatgpt-export "
                      "&lt;input 1&gt; --fetch-claude &lt;input 2&gt; --since-days 30 --no-sessions --model off "
                      "--pseudonymize-users\"", html)
        doc["scan_options"] = {"model_dir": True}
        doc["inputs"] = ["claude_api: dump"]
        self.assertIn("paths not shown: agen-scan scan --claude-api-dump dump --model-dir &lt;dir&gt;\"",
                      report.to_html(doc))
        doc["scan_options"] = {"model_on": True, "isolate": True}
        doc["inputs"] = ["claude_export: e.zip"]
        self.assertIn("paths not shown: agen-scan scan --claude-export e.zip --model on --isolate\"",
                      report.to_html(doc))
        doc["scan_options"] = {}
        doc["inputs"] = ["claude_export: -audit.zip"]  # a leading dash: one argument, never an option
        self.assertIn("paths not shown: agen-scan scan --claude-export=-audit.zip\"", report.to_html(doc))

    def test_score_shows_once_and_tables_are_regions(self):
        doc = self.doc()
        html = report.to_html(doc)
        score = f'{doc["risk"]["score"]} <small>/ 100</small>'
        self.assertEqual(html.count(score), 1)
        self.assertNotIn(str(doc["risk"]["score"]), html[html.index("<h1"):html.index("</h1>")])
        level = doc["risk"]["level"]
        self.assertIn(f"<p>Level: {level.capitalize()} <span class=\"tag", html)
        self.assertIn(f"[{level.upper()}]</span></p>", html)
        tables = html.count("<table>")
        self.assertGreater(tables, 5)
        self.assertEqual(html.count('<div class="tw" role="region" tabindex="0" aria-labelledby="cap-'), tables)
        self.assertEqual(html.count("<caption id=\"cap-"), tables)
        self.assertIn('<p class="meter" aria-hidden="true">', html)
        self.assertRegex(html, r'<span class="k-info">\[info\]</span> \d+ connectors give the assistant access')
        for tag in ("[CRITICAL]", "[HIGH]", "[MEDIUM]", "[LOW]"):
            self.assertIn(tag, html)
        # "Do this first" comes right after the score, before the long tables.
        self.assertLess(html.index('id="score"'), html.index('id="actions"'))
        self.assertLess(html.index('id="actions"'), html.index('id="categories"'))
        self.assertIn("Prevent", html.replace("prevent", "Prevent"))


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
        for reason, copy in (("off", "Not scanned. The local model was off (--model off)."),
                             ("not_installed", "Not scanned. Install agenscan[model] for the local model.")):
            doc = self.doc(analyze(self.records(), model_reason=reason))
            self.assertEqual(doc["summary"]["by_category"]["hr_data"]["reason"], reason)
            self.assertIn(copy, report.to_html(doc))
            self.assertIn(f"| HR data | {copy} | — | 0 | 0 |", report.to_markdown(doc))

    def test_model_finding_makes_the_row_found(self):
        row = self.by_cat(classifier=mfx.stub_classifier())["strategy_mna"]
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
        row = re.search(r'<tr><th scope="row">HR data</th>(.*?)</tr>', html).group(1)
        self.assertNotIn('class="tag', row)  # no severity tag: the level cell is a dash
        self.assertIn("<td>—</td>", row)
        self.assertIn("Not scanned. The local model was off (--model off).", row)
        md = report.to_markdown(self.doc(analyze(self.records())))
        self.assertIn("| HR data | Not scanned. The local model was off (--model off). | — | 0 | 0 |", md)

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
        self.assertEqual(by_cat["personal_data"]["state"], "partial")
        self.assertEqual(by_cat["personal_data"]["detectors"], {"rule": "none_found", "model": "not_scanned"})
        self.assertEqual(by_cat["hr_data"]["state"], "not_scanned")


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
            code = main(["scan", "--claude-export", fx.claude_export(self.tmp.name), "--model", "off",
                         "--out", self.out, *extra])
        return code, err.getvalue()

    def test_report_command_names_model_off_and_pseudonyms(self):
        code, err = self.scan("--pseudonymize-users")
        self.assertEqual(code, 0, err)
        with open(os.path.join(self.out, "findings.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["scan_options"], {
                "model_off": True, "model_on": False, "isolate": False, "model_dir": False,
                "pseudonymize_users": True, "fetch_claude": False,
                "no_sessions": False, "since_days": None, "max_chats": None, "fetched_input": None})
        with open(os.path.join(self.out, "report.html"), encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn("agen-scan scan --claude-export &lt;input 1&gt; --model off --pseudonymize-users\"", html)

    def test_findings_json_holds_all_findings(self):
        findings = [_finding(conversation_id=f"c{i}", value_hash=f"h{i}") for i in range(3500)]
        result = analyze(self.records(), hash_key=KEY)
        result.findings = findings
        doc = report.build(result, {}, [], max_findings=3000)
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

    def test_old_forensic_folder_gets_a_warning(self):
        old = os.path.join(self.out, "forensic")
        os.makedirs(old)
        with open(os.path.join(old, "index.html"), "w") as fh:
            fh.write("old")
        warning = (f"warning: {self.out}/forensic is from an earlier run and holds prompt text. "
                   "Delete it before you share this folder.")
        code, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertEqual(err.splitlines().count(warning), 1)
        self.assertTrue(os.path.exists(os.path.join(old, "index.html")))  # not deleted
        shutil.rmtree(old)
        code, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertNotIn("forensic is from an earlier run", err)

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
        class Tripped(BaseException):  # like egress.Blocked: no `except Exception` catches it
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
    def setUp(self):
        super().setUp()
        # Hide only the agenscan_model lookup: --model-dir still counts, and a box with the model stays hermetic.
        for name, new in (("installed", lambda model_dir: model_dir is not None),
                          ("lower_priority", lambda **k: True)):  # os.nice cannot be undone in the test process
            patcher = mock.patch.object(classifier, name, new)
            patcher.start()
            self.addCleanup(patcher.stop)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for name in ("AGEN_SCAN_WRAPPER", "AGEN_SCAN_DEBUG", "AGEN_SCAN_MODEL", "OLLAMA_URL"):
            os.environ.pop(name, None)
        self.out = os.path.join(self.tmp.name, "report")

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_errors(self):
        self.assertEqual(self.run_cli("scan")[0], 2)
        out = os.path.join(self.tmp.name, "r")
        code, _, err = self.run_cli("scan", "--claude-export", self.tmp.name, "--model", "off", "--out", out)
        self.assertEqual(code, 2)
        self.assertIn("conversations.json not found", err)

    def test_report_folder_must_be_writable_before_the_scan(self):
        blocker = os.path.join(self.tmp.name, "a-file")
        with open(blocker, "w"):
            pass
        code, _, err = self.run_cli("scan", "--claude-export", fx.claude_export(self.tmp.name), "--model", "off",
                                    "--out", os.path.join(blocker, "sub"))
        self.assertEqual(code, 2)
        self.assertIn("cannot write to the report folder", err)

    def test_input_limits_show_in_the_report(self):
        out_dir = os.path.join(self.tmp.name, "report")
        code, _, err = self.run_cli("scan", "--device-bundles", fx.device_bundle(self.tmp.name, truncated=True),
                                    "--model", "off", "--out", out_dir)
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
                                    "--model", "off", "--out", out_dir, "--pseudonymize-users")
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


    # --- the local model on the command line (Task 8) ---------------------------------------------------------

    def export(self, *messages, cid="c1", name="exp"):
        """A Claude export folder with one conversation of human messages."""
        folder = os.path.join(self.tmp.name, name)
        os.makedirs(folder, exist_ok=True)
        msgs = [{"uuid": f"m{i}", "sender": "human", "created_at": f"2026-10-01T10:00:{i:02d}Z", "text": text}
                for i, text in enumerate(messages)]
        with open(os.path.join(folder, "conversations.json"), "w", encoding="utf-8") as fh:
            json.dump([{"uuid": cid, "name": "n", "account": {"uuid": "u1"}, "chat_messages": msgs}], fh)
        return folder

    def scan(self, *extra, export=None):
        return self.run_cli("scan", "--claude-export", export or fx.claude_export(self.tmp.name),
                            "--out", self.out, *extra)

    def test_priority_failure_is_noted_once(self):
        with self.stub(), mock.patch.object(classifier, "lower_priority", LOWER_PRIORITY), \
                mock.patch("os.nice", create=True, side_effect=PermissionError(1, "Operation not permitted")):
            code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertEqual(err.count("note: could not lower the process priority (PermissionError)."), 1)
        with self.stub(), mock.patch.object(classifier, "lower_priority", LOWER_PRIORITY), \
                mock.patch("os.nice", create=True, return_value=10):
            code, _, err = self.scan()
        self.assertNotIn("could not lower", err)

    def test_forensic_model_block_shows_the_top_scoring_chunk(self):
        export = self.export(("hello " * 1024) + "salary")
        with self.stub():
            code, _, err = self.scan("--forensic", export=export)
        self.assertEqual(code, 0, err)
        pages = os.listdir(os.path.join(self.out, "forensic", "c"))
        self.assertEqual(len(pages), 1)
        page = self.text(os.path.join("forensic", "c", pages[0]))
        block = page[page.index("<h2>Local model labels</h2>"):page.index("<h2>Findings in this conversation")]
        self.assertIn("chunk 3 of 3", block)
        self.assertIn("salary", block)                       # the chunk text, not only the first 1,500 characters
        self.assertIn("characters not shown", block)         # the usual cap: the start, then a gap

    def doc(self):
        with open(os.path.join(self.out, "findings.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def text(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as fh:
            return fh.read()

    def no_report(self):
        return not any(os.path.exists(os.path.join(self.out, n)) for n in ("findings.json", "report.html", "report.md"))

    def stub(self, clf=None):
        """classifier.load returns the pure-Python fixture model (no numpy)."""
        return mock.patch.object(classifier, "load", return_value=clf or mfx.stub_classifier())

    def model_dir(self):
        folder = os.path.join(self.tmp.name, "model")
        if not os.path.isdir(folder):
            mfx.make_model(folder)
        return folder

    @contextlib.contextmanager
    def installed_model(self, folder):
        """The fixture installed as agenscan_model, and pinned."""
        fake = types.ModuleType("agenscan_model")
        fake.MODEL_DIR = Path(folder)
        fake.__version__ = "9.9.9"
        with mock.patch.dict(sys.modules, {"agenscan_model": fake}), \
                mock.patch.object(classifier, "installed", lambda model_dir: True), mfx.pinned(folder):
            yield fake

    @contextlib.contextmanager
    def broken_numpy(self):
        """A numpy whose import raises RuntimeError, as a failed BLAS or Accelerate check does."""
        root = os.path.join(self.tmp.name, "broken")
        os.makedirs(os.path.join(root, "numpy"), exist_ok=True)
        with open(os.path.join(root, "numpy", "__init__.py"), "w", encoding="utf-8") as fh:
            fh.write("raise RuntimeError('BLAS sanity check failed')\n")
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", [root, *sys.path]):
            for name in [m for m in sys.modules if m == "numpy" or m.startswith("numpy.")]:
                del sys.modules[name]
            importlib.invalidate_caches()
            yield

    NOT_INSTALLED = ('local model not installed: 6 categories not scanned, 3 rules only. '
                     'Install it: see "Local model" in README.md')

    def test_default_without_model_exits_2(self):
        # The model is the default: no silent fall back to the rules only.
        for args in ((), ("--model", "on")):
            with self.subTest(args):
                code, _, err = self.scan(*args)
                self.assertEqual(code, 2)
                self.assertIn('error: the local model is not installed. Install it: see "Local model" in README.md. '
                              'Or use --model off (the rules only: 6 categories not scanned).', err)
                self.assertTrue(self.no_report())

    def test_model_without_numpy_exits_2(self):
        with self.installed_model(self.model_dir()), mock.patch.dict(sys.modules, {"numpy": None}):
            code, _, err = self.scan()
        self.assertEqual(code, 2)
        self.assertIn("error: the local model cannot start: numpy: ", err)
        self.assertIn('Install numpy (see "Local model" in README.md), or use --model off.', err)
        self.assertTrue(self.no_report())
        with self.installed_model(self.model_dir()), self.broken_numpy():
            code, _, err = self.scan()
        self.assertEqual(code, 2, err)
        self.assertIn("error: the local model cannot start: numpy: cannot import numpy (RuntimeError: BLAS sanity "
                      "check failed)", err)
        self.assertIn("--model off", err)

    def test_model_dir_without_numpy_exits_2(self):
        with mfx.pinned(self.model_dir()), mock.patch.dict(sys.modules, {"numpy": None}):
            code, _, err = self.scan("--model-dir", self.model_dir())
        self.assertEqual(code, 2)
        self.assertIn("error: the local model cannot start: numpy: ", err)
        self.assertTrue(self.no_report())

    def test_model_off_with_model_dir_exits_2(self):
        with mock.patch.object(classifier, "load", side_effect=AssertionError("load")):
            code, _, err = self.scan("--model", "off", "--model-dir", self.model_dir())
        self.assertEqual(code, 2)
        self.assertIn("error: --model-dir needs the local model. Remove --model off.", err)
        self.assertTrue(self.no_report())

    def test_model_dir_alone_turns_model_on(self):
        with self.stub() as load:
            code, _, err = self.scan("--model-dir", self.model_dir())
        self.assertEqual(code, 0, err)
        load.assert_called_once_with(self.model_dir())
        model = self.doc()["model"]
        self.assertTrue(model["enabled"])
        self.assertTrue(model["model_dir_used"])
        self.assertIsNone(model["reason"])

    def test_no_covered_label_skips_scoring(self):
        clf = mfx.stub_classifier(covered=set())
        with self.stub(clf), mock.patch.object(clf, "chunks", side_effect=AssertionError("scored")):
            code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertIn("local model: no category passed the quality check in this version; scoring skipped.\n", err)
        model = self.doc()["model"]
        self.assertEqual((model["user_records"], model["scored"], model["empty"], model["errors"], model["skipped"]),
                         (2, 0, 0, 0, 2))
        self.assertEqual(self.doc()["coverage"]["model"],
                         "Local model potion-8M, agenscan-model 0.0.0rc0 (synthetic check): 2 user messages not "
                         "scored, because no category is covered in this version. The local model does not read "
                         "files, project documents or tool results.")
        self.assertIn("2 user messages not scored, because no category is covered", self.text("report.html"))
        by_cat = self.doc()["summary"]["by_category"]
        self.assertEqual(by_cat["hr_data"]["state"], "not_covered")
        self.assertFalse([f for f in self.doc()["findings"] if f["detector"] == "model"])

    def failing(self, exc):
        class Failing(mfx.StubClassifier):
            def score(self, chunks):
                raise exc
        return mfx.stub_classifier(cls=Failing)

    def test_nothing_scored_exits_2(self):
        with self.stub(self.failing(ValueError("bad"))):
            code, _, err = self.scan()
        self.assertEqual(code, 2)
        self.assertIn("error: the local model could not score any message (ValueError). Use --model off.", err)
        self.assertTrue(self.no_report())

    def test_all_empty_input_still_reports(self):
        with self.stub():
            code, _, err = self.scan(export=self.export("\U0001F600\U0001F600", "\U0001F680"))
        self.assertEqual(code, 0, err)
        model = self.doc()["model"]
        self.assertEqual((model["user_records"], model["scored"], model["empty"], model["errors"]), (2, 0, 2, 0))

    def test_memory_error_exits_2(self):
        with mock.patch("agenscan.readers.claude_export.read", side_effect=MemoryError):
            code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 2)
        self.assertRegex(err, r"error: out of memory while reading the export \([\d,]+ MB\)\. "
                              r"Use a machine with more RAM\.\n")
        self.assertTrue(self.no_report())

    def test_memory_error_with_an_unreadable_input_says_at_least(self):
        with mock.patch("agenscan.readers.claude_export.read", side_effect=MemoryError), \
                mock.patch("agenscan.__main__.os.path.getsize", side_effect=PermissionError(13, "Permission denied")):
            code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 2)
        self.assertRegex(err, r"error: out of memory while reading the export \(at least [\d,]+ MB \(some files "
                              r"could not be read\)\)\. Use a machine with more RAM\.\n")

    def test_memory_error_names_stage(self):
        with mock.patch("agenscan.readers.claude_export.read", side_effect=MemoryError):
            code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 2)
        self.assertIn("out of memory while reading the export (", err)
        self.assertNotIn("--model off", err)
        with self.stub(self.failing(MemoryError())):
            code, _, err = self.scan()
        self.assertEqual(code, 2)
        self.assertRegex(err, r"error: out of memory while scoring \([\d,]+ MB\)\. Use a machine with more RAM\. "
                              r"Or use --model off\.\n")
        # Loading the model: the model step, so --model off helps.
        with mock.patch.object(classifier, "load", side_effect=MemoryError):
            code, _, err = self.scan()
        self.assertEqual(code, 2)
        self.assertRegex(err, r"error: out of memory while loading the local model \([\d,]+ MB\)\. .* "
                              r"Or use --model off\.\n")
        # With --model off: the rules pass and the write step name themselves, without --model off.
        for target, stage in (("agenscan.__main__.analyze", "scanning with the rules"),
                              ("agenscan.__main__.report.build", "writing the report")):
            with mock.patch(target, side_effect=MemoryError):
                code, _, err = self.scan("--model", "off")
            self.assertEqual(code, 2)
            self.assertIn(f"error: out of memory while {stage} (", err)
            self.assertNotIn("Or use --model off", err)
        # The model loaded, then the write step runs out of memory: the model is not working there.
        with self.stub(), mock.patch("agenscan.__main__.report.build", side_effect=MemoryError):
            code, _, err = self.scan()
        self.assertIn("error: out of memory while writing the report (", err)
        self.assertNotIn("Or use --model off", err)

    def test_unexpected_error_exits_1(self):
        with mock.patch("agenscan.__main__.report.build", side_effect=RuntimeError("boom")):
            code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 1)
        self.assertIn("error: RuntimeError in agenscan.__main__. This is a bug: report it with the output of "
                      "agen-scan --version.\n", err)
        # Run as `python -m agenscan` (the wrapper and Docker path): the module is still agenscan.__main__.
        proc = subprocess.run([sys.executable, "-c",
                               "import runpy, sys\n"
                               "from agenscan import report\n"
                               "def boom(*a, **k): raise RuntimeError('boom')\n"
                               "report.build = boom\n"
                               "sys.argv = ['agenscan', 'scan', '--model', 'off', '--out', sys.argv[1], "
                               "'--claude-export', sys.argv[2]]\n"
                               "runpy.run_module('agenscan', run_name='__main__', alter_sys=True)\n",
                               os.path.join(self.tmp.name, "sub"), fx.claude_export(self.tmp.name)],
                              cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("error: RuntimeError in agenscan.__main__.", proc.stderr)
        self.assertRegex(err, r"\n  \S*__main__\.py:\d+\n")
        self.assertTrue(self.no_report())
        with self.stub(), mock.patch("agenscan.__main__.report.build", side_effect=RuntimeError("boom")):
            code, _, err = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("agen-scan --version. Use --model off to scan with the rules only.\n", err)

    def test_unexpected_error_hides_message(self):
        with mock.patch("agenscan.__main__.report.build", side_effect=RuntimeError("secret-text")):
            code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 1)
        self.assertNotIn("secret-text", err)
        os.environ["AGEN_SCAN_DEBUG"] = "1"
        with mock.patch("agenscan.__main__.report.build", side_effect=RuntimeError("secret-text")):
            code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 1)
        self.assertIn("secret-text", err)
        self.assertIn("Traceback", err)

    def test_every_model_error_names_off_switch(self):
        folder = self.model_dir()
        no_numpy = lambda: mock.patch.dict(sys.modules, {"numpy": None})
        changed = classifier.ClassifierError(f"{folder}/model.safetensors: model.safetensors was changed")

        @contextlib.contextmanager
        def both(*managers):
            with contextlib.ExitStack() as stack:
                for m in managers:
                    stack.enter_context(m)
                yield
        rows = [
            ("not installed, --model on", ["--model", "on"], lambda: contextlib.nullcontext()),
            ("numpy missing", [], lambda: both(self.installed_model(folder), no_numpy())),
            ("numpy missing, --model-dir", ["--model-dir", folder], lambda: both(mfx.pinned(folder), no_numpy())),
            ("numpy broken (RuntimeError)", ["--model-dir", folder],
             lambda: both(mfx.pinned(folder), self.broken_numpy())),
            ("hash or pin", ["--model-dir", folder],
             lambda: mock.patch.object(classifier, "load", side_effect=changed)),
            ("nothing scored", [], lambda: self.stub(self.failing(ValueError("bad")))),
            ("out of memory while scoring", [], lambda: self.stub(self.failing(MemoryError()))),
            ("no model in release, --model on", ["--model", "on"],
             lambda: mock.patch.object(classifier, "PINNED_MANIFEST", None)),
            ("no model in release, --model-dir", ["--model-dir", folder],
             lambda: mock.patch.object(classifier, "PINNED_MANIFEST", None)),
        ]
        for name, args, patches in rows:
            with self.subTest(name):
                shutil.rmtree(self.out, ignore_errors=True)
                with patches():
                    code, _, err = self.scan(*args)
                self.assertEqual(code, 2, err)
                self.assertIn("--model off", err)
                rerun = [a for i, a in enumerate(args)
                         if a not in ("--model", "on", "--model-dir") and not (i and args[i - 1] == "--model-dir")]
                with patches():
                    code, _, err = self.scan(*rerun, "--model", "off")
                self.assertEqual(code, 0, err)
                self.assertTrue(os.path.isfile(os.path.join(self.out, "report.html")))

    def test_model_off_bypasses_broken_model(self):
        folder = self.model_dir()
        with open(os.path.join(folder, "model.safetensors"), "r+b") as fh:
            first = fh.read(1)
            fh.seek(0)
            fh.write(bytes([first[0] ^ 1]))
        fake = types.ModuleType("agenscan_model")
        fake.MODEL_DIR = Path(folder)
        with mock.patch.dict(sys.modules, {"agenscan_model": fake}), mfx.pinned(folder), \
                mock.patch.object(classifier, "load", side_effect=AssertionError("load")), \
                mock.patch.object(classifier, "installed", side_effect=AssertionError("installed")), \
                mock.patch("importlib.util.find_spec", side_effect=AssertionError("find_spec")):
            code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 0, err)
        doc = self.doc()
        self.assertEqual(doc["model"]["reason"], "off")
        for name, row in doc["summary"]["by_category"].items():
            if "model" in row["detectors"]:
                self.assertEqual(row["reason"], "off", name)
        # The same in a new process with the broken model importable: numpy is never imported.
        site = os.path.join(self.tmp.name, "site", "agenscan_model")
        os.makedirs(site)
        with open(os.path.join(site, "__init__.py"), "w", encoding="utf-8") as fh:
            fh.write(f"from pathlib import Path\nMODEL_DIR = Path({folder!r})\n")
        out = os.path.join(self.tmp.name, "sub")
        cmd = mfx.stub_main_cmd(folder, ["scan", "--claude-export", fx.claude_export(self.tmp.name),
                                         "--model", "off", "--out", out],
                                after="print('numpy loaded' if 'numpy' in sys.modules else 'numpy not loaded')")
        env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ROOT), os.path.dirname(site)]))
        proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("numpy not loaded", proc.stdout)

    def test_removed_flags_give_migration_message(self):
        for args, flag in ((["--llm", "off"], "--llm"), (["--llm=ollama"], "--llm"),
                           (["--ollama-url", "http://127.0.0.1:11434"], "--ollama-url"),
                           (["--llm-max", "3"], "--llm-max"), (["--model", "qwen2.5:7b"], "--model qwen2.5:7b"),
                           (["--model=qwen2.5:7b"], "--model qwen2.5:7b")):
            with self.subTest(args):
                code, _, err = self.scan(*args)
                self.assertEqual(code, 2)
                self.assertEqual(err, f"error: {flag} was removed in 1.0. Use --model on or --model off.\n")

    def test_old_env_vars_warn(self):
        os.environ.update(AGEN_SCAN_MODEL="qwen2.5:7b", OLLAMA_URL="http://127.0.0.1:11434")
        code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 0, err)
        for name in ("AGEN_SCAN_MODEL", "OLLAMA_URL"):
            self.assertIn(f"warning: {name} is no longer used (Ollama was removed in 1.0).\n", err)

    def version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        return out.getvalue()

    def test_version_shows_model_and_hash(self):
        folder = self.model_dir()
        core = f"agen-scan {agenscan.__version__}\n"
        self.assertEqual(self.version(), core)
        version, sha = mfx.pin_of(folder)
        with self.installed_model(folder) as fake, \
                mock.patch("builtins.__import__", side_effect=self.no_numpy_import()):
            self.assertEqual(fake.__version__, "9.9.9")
            self.assertEqual(self.version(), core + f"agenscan-model {version} (manifest {sha[:12]})\n")
        with self.installed_model(folder):
            with open(os.path.join(folder, "MANIFEST.json"), "ab") as fh:
                fh.write(b" ")
            lines = self.version().splitlines()
        self.assertEqual(lines[0], core.strip())
        self.assertTrue(lines[1].startswith("agenscan-model: "), lines)
        self.assertIn("MANIFEST.json", lines[1])

    def no_numpy_import(self):
        real = __import__

        def guarded(name, *a, **k):
            if name == "numpy" or name.startswith("numpy."):
                raise AssertionError("numpy imported")
            return real(name, *a, **k)
        return guarded

    def test_install_hint_dev_points_to_readme(self):
        with mock.patch.object(agenscan, "__version__", "1.0.0.dev0"):
            code, _, err = self.scan()
        self.assertEqual(code, 2, err)
        self.assertIn('Install it: see "Local model" in README.md', err)
        self.assertNotIn("pipx", err)

    def test_install_hint_uses_core_version(self):
        with mock.patch.object(agenscan, "__version__", "1.0.1"), \
                mock.patch.object(classifier, "PINNED_MANIFEST", ("1.0.0", "ab" * 32)):
            code, _, err = self.scan()
            self.assertEqual(code, 2, err)
            self.assertIn("pipx install --force 'agenscan[model]==1.0.1'", err)
            self.assertIn("uvx --from 'agenscan[model]==1.0.1' agen-scan", err)
            self.assertNotIn("==1.0.0'", err)
            changed = classifier.ClassifierError("/m/MANIFEST.json: MANIFEST.json has SHA-256 x, expected y")
            with mock.patch.object(classifier, "load", side_effect=changed):
                code, _, err = self.scan("--model", "on")
        self.assertEqual(code, 2)
        self.assertIn("error: /m/MANIFEST.json: MANIFEST.json has SHA-256 x, expected y. Reinstall with "
                      "pipx install --force 'agenscan[model]==1.0.1'", err)
        self.assertIn("(expected agenscan-model 1.0.0), check --model-dir, or use --model off.", err)

    def test_wrapper_hint(self):
        os.environ["AGEN_SCAN_WRAPPER"] = "1"
        code, _, err = self.scan()
        self.assertEqual(code, 2, err)
        hint = err.split("Install it with: ", 1)[1].splitlines()[0]
        self.assertIn("venv", hint)
        self.assertIn("AGEN_SCAN_PYTHON", hint)
        self.assertIn("-e packaging/agenscan-model", hint)  # before 1.0.0: the model package of the clone
        self.assertNotIn("pipx", hint)
        with mock.patch.object(agenscan, "__version__", "1.0.1"), \
                mock.patch.object(classifier, "PINNED_MANIFEST", ("1.0.0", "ab" * 32)):
            code, _, err = self.scan()
        self.assertIn("agenscan-model==1.0.0", err)
        self.assertNotIn("pipx", err)
        with open(ROOT / "agen-scan", encoding="utf-8") as fh:
            self.assertIn("export AGEN_SCAN_WRAPPER=1\n", fh.read())

    def test_core_only_release_notice(self):
        folder = self.model_dir()
        real_open = open

        def guarded_open(path, *a, **k):
            if str(path).startswith(folder):
                raise AssertionError(f"opened {path}")
            return real_open(path, *a, **k)
        with mock.patch.object(classifier, "PINNED_MANIFEST", None), \
                mock.patch.object(classifier, "load", side_effect=AssertionError("load")), \
                mock.patch("builtins.open", guarded_open):
            code, _, err = self.scan()
            self.assertEqual(code, 0, err)
            self.assertIn("this release has no local model: 6 categories not scanned, 3 rules only.\n", err)
            for text in (err, self.text("report.html"), self.text("report.md")):
                for word in ("Install", "pipx", "agenscan[model]", "README"):
                    self.assertNotIn(word, text)
            doc = self.doc()
            self.assertEqual(doc["summary"]["by_category"]["hr_data"]["reason"], "no_model_in_release")
            self.assertIn("Not scanned. This release has no local model.", self.text("report.html"))
            for args in (["--model", "on"], ["--model-dir", folder]):
                shutil.rmtree(self.out)
                code, _, err = self.scan(*args)
                self.assertEqual(code, 2)
                self.assertIn("error: this release has no local model. Use --model off.\n", err)
                self.assertTrue(self.no_report())

    def test_stderr_line_after_load(self):
        os.environ.update(dict.fromkeys(classifier.THREAD_VARS, "1"))
        with self.stub():
            code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        lines = [l for l in err.splitlines() if l.startswith("local model: agenscan-model")]
        self.assertEqual(len(lines), 1, err)
        self.assertRegex(lines[0], r"^local model: agenscan-model 0\.0\.0rc0 \(manifest [0-9a-f]{12}\) from "
                                   r"/stub/model; threads 1 \(trusted\); blas \S+$")

    def test_progress_copy(self):
        with self.stub(), mock.patch("agenscan.__main__.PROGRESS_EVERY", 2):
            code, _, err = self.scan(export=self.export("salary", "hello", "board", "code", "client"))
        self.assertEqual(code, 0, err)
        lines = [l for l in err.splitlines() if " user messages, about " in l]
        self.assertEqual(len(lines), 2, err)
        self.assertRegex(lines[0], r"^local model: 2 of 5 user messages, about \d+ min left$")
        self.assertRegex(lines[1], r"^local model: 4 of 5 user messages, about \d+ min left$")

    def test_many_errors_warn(self):
        class Boom(mfx.StubClassifier):
            def chunks(self, text):
                if "boom" in text:
                    raise KeyError("prompt text")
                return super().chunks(text)
        with self.stub(mfx.stub_classifier(cls=Boom)):
            code, _, err = self.scan(export=self.export("salary", "boom one", "boom two"))
        self.assertEqual(code, 0, err)
        self.assertIn("warning: the local model could not score 2 of 3 user messages (first error: KeyError).\n",
                      err)
        self.assertNotIn("prompt text", err)
        self.assertEqual(self.doc()["model"]["error_types"], {"KeyError": 2})
        with self.stub():
            code, _, err = self.scan(export=self.export("salary", "hello", name="ok"))
        self.assertNotIn("could not score", err)

    def test_credentials_row_has_no_model_detector(self):
        for name, args, patches in (("off", ["--model", "off"], contextlib.nullcontext),
                                    ("fixture model", [], self.stub)):
            with self.subTest(name), patches():
                code, _, err = self.scan(*args)
                self.assertEqual(code, 0, err)
                self.assertEqual(list(self.doc()["summary"]["by_category"]["credentials"]["detectors"]), ["rule"])

    def test_model_block_keys(self):
        keys = {"enabled", "agenscan", "agenscan_model", "manifest_sha256", "gate_set", "model_dir_used", "reason",
                "labels", "user_records", "scored", "empty", "errors", "skipped", "error_types", "cut", "chunks",
                "tokens_per_record", "chunks_per_conversation", "seconds", "threads", "threads_trusted", "python",
                "numpy", "blas", "platform", "peak_rss_mb"}
        with self.stub(), mock.patch.dict(sys.modules, {"resource": None}):
            code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        doc = self.doc()
        self.assertEqual(doc["schema_version"], 2)
        model = doc["model"]
        self.assertEqual(set(model), keys)
        self.assertIsNone(model["peak_rss_mb"])
        self.assertEqual((model["agenscan"], model["agenscan_model"], model["gate_set"]),
                         (agenscan.__version__, "0.0.0rc0", "synthetic"))
        self.assertEqual(model["manifest_sha256"], "ab" * 32)
        self.assertEqual(list(model["labels"]), list(CATEGORIES))
        self.assertIsNone(model["labels"]["customer_data"]["threshold"])
        self.assertEqual(model["labels"]["hr_data"]["threshold"], 0.5)
        self.assertEqual(model["labels"]["hr_data"]["gate"], "covered")
        self.assertEqual(set(model["tokens_per_record"]), {"p50", "p95"})
        self.assertEqual(set(model["chunks_per_conversation"]), {"p50", "p95"})
        self.assertEqual(set(model["seconds"]), {"read", "rules", "model"})
        self.assertEqual(set(model["threads"]), set(classifier.THREAD_VARS))
        self.assertEqual(model["user_records"], model["scored"] + model["empty"] + model["errors"] + model["skipped"])
        self.assertEqual(model["skipped"], 0)
        self.assertTrue(model["platform"].startswith(sys.platform + "-"))
        shutil.rmtree(self.out)
        code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 0, err)
        model = self.doc()["model"]
        self.assertEqual(set(model), keys)
        self.assertIsNone(model["blas"])
        self.assertIsNone(model["numpy"])
        self.assertEqual((model["enabled"], model["reason"]), (False, "off"))
        self.assertEqual(model["skipped"], model["user_records"])  # the model did not read them

    def test_model_strings_are_escaped(self):
        clf = mfx.stub_classifier(version="<img src=x onerror=alert(1)>", gate_set="<b>set</b>")
        with self.stub(clf):
            code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        html = self.text("report.html")
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("<b>set</b>", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)

    def test_quality_check_names_the_gate_set(self):
        for gate_set, words, other in (("hand-labelled", "checked on a hand-labelled set.", "synthetic set"),
                                       ("synthetic", "checked on a synthetic set (not checked by people).",
                                        "hand-labelled set")):
            with self.subTest(gate_set=gate_set), self.stub(mfx.stub_classifier(gate_set=gate_set)):
                if os.path.exists(self.out):
                    shutil.rmtree(self.out)
                code, _, err = self.scan()
                self.assertEqual(code, 0, err)
                html = self.text("report.html")
                self.assertIn(f"Each label was {words}", html)
                self.assertNotIn(other, html)

    def test_report_states_after_swap(self):
        with self.stub():
            code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        rows = self.doc()["summary"]["by_category"]
        want = {
            "credentials": ("found", {"rule": "found"}, None),
            "source_code": ("none_found", {"rule": "none_found", "model": "none_found"}, None),
            "customer_data": ("not_covered", {"model": "not_covered"}, None),
            "personal_data": ("found", {"rule": "found", "model": "none_found"}, None),
            "financial_data": ("found", {"rule": "found", "model": "none_found"}, None),
            "legal_contracts": ("none_found", {"model": "none_found"}, None),
            "hr_data": ("none_found", {"model": "none_found"}, None),
            "health_data": ("none_found", {"model": "none_found"}, None),
            "strategy_mna": ("found", {"model": "found"}, None),
            "security_internals": ("none_found", {"model": "none_found"}, None),
        }
        self.assertEqual({k: (v["state"], v["detectors"], v["reason"]) for k, v in rows.items()}, want)
        html, md = self.text("report.html"), self.text("report.md")
        recall = ("None found in user messages. The local model finds about 8 in 10 such conversations "
                  "(checked on 10).")
        for copy in (recall, "1 conversation (local model)", "1 conversation (rules)",
                     "Not covered in this version (the local model did not pass the quality check)."):
            self.assertIn(copy, html)
            self.assertIn(copy, md)
        self.assertIn(f"| HR data | {recall} | — | 0 | 0 |", md)
        self.assertIn("| Credentials and secrets | 2 conversations (rules) |", md)
        # --model off: partial rows and the off copy.
        shutil.rmtree(self.out)
        code, _, err = self.scan("--model", "off")
        rows = self.doc()["summary"]["by_category"]
        self.assertEqual((rows["source_code"]["state"], rows["source_code"]["detectors"], rows["source_code"]["reason"]),
                         ("partial", {"rule": "none_found", "model": "not_scanned"}, "off"))
        self.assertEqual((rows["hr_data"]["state"], rows["hr_data"]["reason"]), ("not_scanned", "off"))
        self.assertEqual(rows["personal_data"]["reason"], "off")  # found by the rules, model not scanned
        html, md = self.text("report.html"), self.text("report.md")
        for copy in ("None found by the rules (code blocks). Local model: not scanned.",
                     "Not scanned. The local model was off (--model off)."):
            self.assertIn(copy, html)
            self.assertIn(copy, md)
        # A partial row names the model value: not covered.
        shutil.rmtree(self.out)
        with self.stub(mfx.stub_classifier(covered={"hr_data"})):
            self.scan()
        self.assertIn("None found by the rules (code blocks). Local model: not covered.", self.text("report.md"))
        self.assertEqual(self.doc()["summary"]["by_category"]["source_code"]["state"], "partial")

    def test_coverage_line_and_limits(self):
        export = self.export("salary review", "\U0001F600\U0001F600", ("hello " * 7000)[:40_000])
        with self.stub():
            code, _, err = self.scan(export=export)
        self.assertEqual(code, 0, err)
        model = self.doc()["model"]
        self.assertEqual((model["user_records"], model["scored"], model["empty"], model["errors"], model["cut"]),
                         (3, 2, 1, 0, 1))
        line = ("Local model potion-8M, agenscan-model 0.0.0rc0 (synthetic check): 3 user messages: 2 scored, "
                "1 with no readable text, 0 errors; 1 cut (over 8 chunks or 32,768 characters). The local model "
                "does not read files, project documents or tool results.")
        self.assertEqual(self.doc()["coverage"]["model"], line)
        self.assertIn(line, self.text("report.html"))
        self.assertIn(line, self.text("report.md"))
        self.assertIn("<li>1 user message was cut for the local model (over 8 chunks or 32,768 characters). "
                      "The local model did not read the text after the cut.</li>", self.text("report.html"))

    SCOPE_LINE = "Score from rules and connectors. Local model findings are listed, not scored."

    def md_row(self, title):
        return next(l for l in self.text("report.md").splitlines() if l.startswith(f"| {title} |"))

    def test_hero_scope_line(self):
        with self.stub():
            code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        html, md = self.text("report.html"), self.text("report.md")
        self.assertIn(f"{self.SCOPE_LINE} 1 of 10 categories not checked.", html)
        # The caveat sits in the risk score block, at full contrast, before the score parts.
        block = html[html.index('class="score-block"'):html.index("Risk score drivers</caption>")]
        self.assertIn(f'<p class="note">{self.SCOPE_LINE} 1 of 10 categories not checked.</p>', block)
        self.assertEqual(html.count(self.SCOPE_LINE), 1)
        head = md[:md.index("## Risk by category")]
        self.assertIn(f"{self.SCOPE_LINE} 1 of 10 categories not checked.", head)

    def test_hero_counts_unchecked_categories(self):
        code, _, err = self.scan("--model", "off")
        self.assertEqual(code, 0, err)
        # 6 model-only rows are not_scanned; partial rows (rules checked) and credentials do not count.
        self.assertIn(f"{self.SCOPE_LINE} 6 of 10 categories not checked.", self.text("report.html"))
        self.assertIn(f"{self.SCOPE_LINE} 6 of 10 categories not checked.", self.text("report.md"))
        shutil.rmtree(self.out)
        with self.stub():
            self.scan()
        self.assertIn("1 of 10 categories not checked.", self.text("report.md"))  # customer_data
        shutil.rmtree(self.out)
        with self.stub(mfx.stub_classifier(covered=set())):
            code, _, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertIn("local model: no category passed the quality check in this version; scoring skipped.", err)
        self.assertIn("6 of 10 categories not checked.", self.text("report.html"))
        self.assertIn("6 of 10 categories not checked.", self.text("report.md"))
        shutil.rmtree(self.out)
        # Every category checked: no count in the line.
        every = {c for c in CATEGORIES if c != "credentials"}
        with self.stub(mfx.stub_classifier(covered=every)):
            self.scan()
        self.assertIn(f"{self.SCOPE_LINE}\n", self.text("report.md"))
        self.assertNotIn("categories not checked", self.text("report.md"))

    def test_mixed_category_copy(self):
        sentence = "None found by the rules (SSN, Israeli ID, email lists). Local model: not scanned."
        code, _, err = self.scan("--model", "off", export=self.export("hello there"))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.doc()["summary"]["by_category"]["personal_data"]["state"], "partial")
        self.assertIn(sentence, self.text("report.html"))
        self.assertIn(f"| Personal data | {sentence} |", self.text("report.md"))

    def test_partial_copy_names_category_rules(self):
        self.scan("--model", "off", export=self.export("hello there"))
        md = self.text("report.md")
        for title, rules in (("Personal data", "SSN, Israeli ID, email lists"),
                             ("Financial data", "payment card number, IBAN"), ("Source code", "code blocks")):
            self.assertIn(f"| {title} | None found by the rules ({rules}). Local model: not scanned. |", md)
        shutil.rmtree(self.out)
        with self.stub(mfx.stub_classifier(covered={"hr_data"})):
            self.scan(export=self.export("hello there"))
        self.assertIn("| Financial data | None found by the rules (payment card number, IBAN). "
                      "Local model: not covered. |", self.text("report.md"))

    def test_none_found_with_model_names_recall(self):
        with self.stub():
            self.scan(export=self.export("hello there"))
        want = ("None found in user messages. The local model finds about 8 in 10 such conversations "
                "(checked on 10).")
        self.assertIn(f"| HR data | {want} |", self.text("report.md"))
        self.assertIn(want, self.text("report.html"))
        self.assertIn("| Credentials and secrets | None found. |", self.text("report.md"))  # rules only

    def test_found_row_names_a_model_that_did_not_scan(self):
        with self.stub(mfx.stub_classifier(covered={"strategy_mna"})):
            self.scan()
        md = self.text("report.md")
        self.assertIn("| Personal data | 1 conversation (rules). Local model: not covered. |", md)
        shutil.rmtree(self.out)
        self.scan("--model", "off")
        self.assertIn("| Personal data | 1 conversation (rules). Local model: not scanned. |", self.text("report.md"))

    def test_errors_never_show_plain_none_found(self):
        class Boom(mfx.StubClassifier):
            def chunks(self, text):
                if "boom" in text:
                    raise KeyError("x")
                return super().chunks(text)
        for n, words in ((1, "(1 message could not be scored)"), (2, "(2 messages could not be scored)")):
            with self.subTest(n), self.stub(mfx.stub_classifier(cls=Boom)):
                shutil.rmtree(self.out, ignore_errors=True)
                messages = ["hello there"] + ["boom"] * n
                code, _, err = self.scan(export=self.export(*messages))
                self.assertEqual(code, 0, err)
                doc, md, html = self.doc(), self.text("report.md"), self.text("report.html")
                self.assertEqual(doc["model"]["errors"], n)
                checked = [k for k, v in doc["summary"]["by_category"].items()
                           if v["detectors"].get("model") in ("found", "none_found")]
                self.assertEqual(len(checked), 8)
                for k in checked:
                    row = self.md_row(CATEGORY_TITLES[k])
                    self.assertIn(words, row)
                    self.assertNotIn("| None found. |", row)
                self.assertEqual(html.count(words), 8)

    def test_coverage_view_shows_gate_table(self):
        with self.stub():
            self.scan()
        html = self.text("report.html")
        view = html[html.index('id="coverage"'):]
        for head in ("Precision", "Recall", "Positives (n_pos)", "Flagged (n_flagged)", "Gate"):
            self.assertRegex(view, rf'<th scope="col"( class="n")?>{re.escape(head)}</th>')
        row = re.search(r'<tr><th scope="row">HR data</th>(.*?)</tr>', view).group(1)
        for cell in ("0.90", "0.80", "10"):
            self.assertIn(f'<td class="n">{cell}</td>', row)
        self.assertIn("<td>covered</td>", row)
        self.assertIn("not_covered", re.search(r'<tr><th scope="row">Customer data</th>(.*?)</tr>', view).group(1))
        shutil.rmtree(self.out)
        self.scan("--model", "off")
        self.assertNotIn(">Precision</th>", self.text("report.html"))

    def test_model_finding_shows_threshold(self):
        with self.stub():
            self.scan("--forensic")
        self.assertIn("threshold 0.5; a score, not a probability", self.text("report.html"))
        self.assertIn("local model label, score ", self.text("report.html"))
        self.assertIn("no evidence or mask", self.text("report.html"))
        pages = os.listdir(os.path.join(self.out, "forensic", "c"))
        joined = "".join(self.text(os.path.join("forensic", "c", p)) for p in pages)
        self.assertIn("threshold 0.5; a score, not a probability), no evidence or mask", joined)

    def test_risk_explanation_says_model_is_medium(self):
        with self.stub():
            self.scan()
        sentence = ('Local model findings are medium, so they do not feed the "Sensitive data" or '
                    '"Spread across users" drivers.')
        self.assertIn(html.escape(sentence), self.text("report.html"))
        self.assertIn(sentence, self.text("report.md"))


class ModelAnalyzeTest(Base):
    """analyze() with the pure-Python fixture model (no numpy)."""

    def test_only_user_messages_are_scored(self):
        seen = []

        class Spy(mfx.StubClassifier):
            def chunks(self, text):
                seen.append(text)
                return super().chunks(text)
        records = self.records()
        analyze(records, mfx.stub_classifier(cls=Spy))
        self.assertEqual(seen, [r.text for r in records if r.role == USER])
        self.assertTrue({r.role for r in records} - {USER})  # files, tool calls and results were not scored

    def test_conversation_key_includes_source(self):
        records = [Record("claude_export", "a@example.com", "c1", USER, "acquisition plan"),
                   Record("device", "b@example.com", "c1", USER, "hello")]
        result = analyze(records, mfx.stub_classifier())
        model = [(f.source, f.user, f.rule_id) for f in result.findings if f.detector == "model"]
        self.assertEqual(model, [("claude_export", "a@example.com", "model:strategy_mna")])

    def test_model_findings_are_medium_with_score(self):
        result = analyze(self.records(), mfx.stub_classifier())
        model = [f for f in result.findings if f.detector == "model"]
        self.assertEqual([(f.rule_id, f.severity, f.score) for f in model], [("model:strategy_mna", "medium", 0.9991)])
        self.assertEqual(model[0].top, (0, 0))
        doc = json.loads(json.dumps(report.build(result, {}, [])))
        found = [f for f in doc["findings"] if f["detector"] == "model"]
        self.assertEqual(found[0]["score"], 0.9991)
        self.assertTrue(all("top" not in f for f in doc["findings"]))
        self.assertTrue(all(f["score"] is None for f in doc["findings"] if f["detector"] == "rule"))

    def test_uncovered_label_is_shown(self):
        doc = report.build(analyze(self.records(), mfx.stub_classifier()), {}, [])
        self.assertEqual(doc["summary"]["by_category"]["customer_data"]["state"], "not_covered")
        copy = "Not covered in this version (the local model did not pass the quality check)."
        self.assertIn(copy, report.to_html(doc))
        self.assertIn(f"| Customer data | {copy} |", report.to_markdown(doc))

    def test_disabled_label_row_after_swap(self):
        records = [Record("claude_export", "a@example.com", "c1", USER, "salary of dana")]
        with mock.patch.object(classifier, "DISABLED_LABELS", frozenset({"credentials", "hr_data"})):
            result = analyze(records, mfx.stub_classifier())
            doc = report.build(result, {}, [])
            html, md = report.to_html(doc), report.to_markdown(doc)
        self.assertFalse([f for f in result.findings if f.rule_id == "model:hr_data"])
        row = doc["summary"]["by_category"]["hr_data"]
        self.assertEqual((row["state"], row["detectors"]), ("disabled", {"model": "disabled"}))
        self.assertNotIn("disabled", doc["model"]["labels"]["hr_data"])
        self.assertEqual(doc["model"]["labels"]["hr_data"]["gate"], "covered")
        copy = "Not checked in this version (turned off after release)."
        self.assertIn(copy, html)
        self.assertIn(f"| HR data | {copy} |", md)
        self.assertNotIn("model", doc["summary"]["by_category"]["credentials"]["detectors"])


class NoOllamaTest(unittest.TestCase):
    """Nothing of the Ollama runtime is left (stdlib only)."""

    WORDS = ("ollama", "has no network", "can use the network", "sealed", "no route to the internet")

    def read(self, name):
        with open(ROOT / name, encoding="utf-8") as fh:
            return fh.read()

    def test_no_ollama_runtime_left(self):
        self.assertFalse((ROOT / "agenscan" / "llm.py").exists())
        files = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "agenscan").rglob("*.py"))
        for name in files + ["agen-scan", "Dockerfile", ".dockerignore", "docker-compose.yml"]:
            text = self.read(name)
            if name == "agenscan/__main__.py":  # the migration strings name the removed options
                for allowed in ('"--ollama-url"', '"OLLAMA_URL"', "(Ollama was removed in 1.0)"):
                    text = text.replace(allowed, "")
            self.assertNotIn("ollama", text.lower(), name)
        compose = self.read("docker-compose.yml")
        services = self.services(compose)
        self.assertNotIn("ollama", services)
        self.assertNotIn("pull", services)
        self.assertIn("network_mode: none", services["scan"])
        readme = self.read("README.md")
        upgrade = re.search(r"^## Upgrade from 0\.1\n.*?(?=^## )", readme, re.M | re.S)
        self.assertIsNotNone(upgrade)
        rest = readme.replace(upgrade.group(0), "")
        rest = re.sub(r"^> \*\*Status:.*$", "", rest, flags=re.M)
        rest = rest.replace("--ollama-url", "").replace("OLLAMA_URL", "")
        for word in self.WORDS:
            self.assertNotIn(word, rest.lower(), word)

    @staticmethod
    def services(compose: str) -> dict:
        """{service name: its block} from the `services:` map (two-space indent)."""
        out, name, block = {}, None, []
        in_services = False
        for line in compose.splitlines():
            if not line.startswith(" ") and line.strip():
                in_services = line.startswith("services:")
                name = None
                continue
            if in_services and re.match(r"^  [A-Za-z0-9_-]+:\s*$", line):
                name = line.strip()[:-1]
                out[name] = ""
                continue
            if in_services and name:
                out[name] += line + "\n"
        return out


@unittest.skipIf(os.name == "nt", "POSIX shell wrapper")
class WrapperTest(unittest.TestCase):
    def test_wrapper_refuses_old_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "calls.log")
            stub = os.path.join(tmp, "python3.9")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n"
                         f'echo "$*" >> "{log}"\n'
                         'if [ "${1:-}" = "--version" ]; then echo "Python 3.9.6"; exit 0; fi\n'
                         "exit 1\n")
            os.chmod(stub, 0o755)
            manifest = os.path.join(tmp, "manifest.json")
            with open(manifest, "w", encoding="utf-8") as fh:
                fh.write("{}")
            env = dict(os.environ, AGEN_SCAN_PYTHON=stub, AGEN_SCAN_INPUT=os.path.join(tmp, "input"),
                       AGEN_SCAN_REPORT=os.path.join(tmp, "report"))
            proc = subprocess.run([str(ROOT / "agen-scan"), manifest], env=env, capture_output=True, text=True,
                                  timeout=60)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertEqual(proc.stderr, "error: agen-scan needs Python 3.11 or later (found Python 3.9.6). "
                                          "Set AGEN_SCAN_PYTHON to a newer python3.\n")
            self.assertFalse(os.path.exists(os.path.join(tmp, "input")))
            self.assertFalse(os.path.exists(os.path.join(tmp, "report")))
            with open(log, encoding="utf-8") as fh:
                calls = fh.read()
            self.assertNotIn("-m agenscan", calls)

    def test_wrapper_runs_agenscan_with_safe_path(self):
        # -P: the folder the user runs ./agen-scan from is not put on sys.path, so a planted agenscan/ or
        # numpy/ there is not imported. Every line that starts agenscan uses it.
        with open(ROOT / "agen-scan", encoding="utf-8") as fh:
            starts = [line for line in fh if "-m agenscan" in line and not line.lstrip().startswith("#")]
        self.assertGreaterEqual(len(starts), 2)
        for line in starts:
            self.assertIn('"$PY" -P -m agenscan ', line)
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "calls.log")
            stub = os.path.join(tmp, "python3.12")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write(f'#!/bin/sh\necho "$*" >> "{log}"\nexit 0\n')
            os.chmod(stub, 0o755)
            manifest = os.path.join(tmp, "manifest.json")
            env = dict(os.environ, AGEN_SCAN_PYTHON=stub, AGEN_SCAN_INPUT=os.path.join(tmp, "input"),
                       AGEN_SCAN_REPORT=os.path.join(tmp, "report"))
            proc = subprocess.run([str(ROOT / "agen-scan"), manifest, "--model", "off"], env=env,
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(log, encoding="utf-8") as fh:
                calls = [line for line in fh.read().splitlines() if "agenscan" in line]
        self.assertEqual([c.split()[:4] for c in calls], [["-P", "-m", "agenscan", "fetch-export"],
                                                          ["-P", "-m", "agenscan", "scan"]])


@requires_numpy
class ModelScanTest(Base):
    """Scans with the fixture model through the real loader (numpy)."""

    def setUp(self):
        super().setUp()
        self.model = os.path.join(self.tmp.name, "model")
        mfx.make_model(self.model)
        self.out = os.path.join(self.tmp.name, "report")
        for name, new in (("installed", lambda model_dir: model_dir is not None), ("lower_priority", lambda **k: True)):
            patcher = mock.patch.object(classifier, name, new)
            patcher.start()
            self.addCleanup(patcher.stop)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)

    def scan(self, export, *extra):
        out, err = io.StringIO(), io.StringIO()
        with mfx.pinned(self.model), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["scan", "--claude-export", export, "--model-dir", self.model, "--out", self.out, *extra])
        return code, err.getvalue()

    def doc(self):
        with open(os.path.join(self.out, "findings.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_scan_with_fixture_model(self):
        code, err = self.scan(fx.claude_export(self.tmp.name))
        self.assertEqual(code, 0, err)
        rules = {f["rule_id"] for f in self.doc()["findings"]}
        self.assertIn("model:strategy_mna", rules)
        self.assertIn("aws_access_key", rules)
        self.assertRegex(err, r"local model: agenscan-model 0\.0\.0rc0 \(manifest [0-9a-f]{12}\) from \S+; "
                              r"threads 1 \((trusted|not trusted)\); blas ")
        model = self.doc()["model"]
        self.assertTrue(model["enabled"])
        self.assertTrue(model["model_dir_used"])
        self.assertEqual(model["threads"], dict.fromkeys(classifier.THREAD_VARS, "1"))

    def test_default_with_model_installed_scans(self):
        """D1: no --model and no --model-dir, the model installed as agenscan_model: the model runs."""
        fake = types.ModuleType("agenscan_model")
        fake.MODEL_DIR = Path(self.model)
        # Not patch.dict(sys.modules): it would drop numpy on exit if the scan imported it first.
        saved = sys.modules.get("agenscan_model")
        sys.modules["agenscan_model"] = fake
        self.addCleanup(lambda: sys.modules.__setitem__("agenscan_model", saved) if saved is not None
                        else sys.modules.pop("agenscan_model", None))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(classifier, "installed", lambda model_dir: True), mfx.pinned(self.model), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["scan", "--claude-export", fx.claude_export(self.tmp.name), "--out", self.out])
        self.assertEqual(code, 0, err.getvalue())
        doc = self.doc()
        model = doc["model"]
        self.assertEqual((model["enabled"], model["model_dir_used"], model["reason"]), (True, False, None))
        self.assertIn(f"from {self.model};", err.getvalue())
        self.assertIn("model:strategy_mna", {f["rule_id"] for f in doc["findings"]})

    def test_short_user_message_is_scored(self):
        folder = os.path.join(self.tmp.name, "exp")
        os.makedirs(folder)
        with open(os.path.join(folder, "conversations.json"), "w", encoding="utf-8") as fh:
            json.dump([{"uuid": "c1", "name": "n", "account": {"uuid": "u1"}, "chat_messages": [
                {"uuid": "m1", "sender": "human", "created_at": "2026-10-01T10:00:00Z", "text": "salary now"}]}], fh)
        code, err = self.scan(folder)
        self.assertEqual(code, 0, err)
        model = [f for f in self.doc()["findings"] if f["detector"] == "model"]
        self.assertEqual([(f["rule_id"], f["severity"], f["score"]) for f in model],
                         [("model:hr_data", "medium", 0.9991)])

    def test_forensic_shows_top_chunk(self):
        folder = os.path.join(self.tmp.name, "exp")
        os.makedirs(folder)
        with open(os.path.join(folder, "conversations.json"), "w", encoding="utf-8") as fh:
            json.dump([{"uuid": "c1", "name": "n", "account": {"uuid": "u1"}, "chat_messages": [
                {"uuid": "m1", "sender": "human", "created_at": "2026-10-01T10:00:00Z", "text": "hello hello"},
                {"uuid": "m2", "sender": "human", "created_at": "2026-10-01T10:00:01Z",
                 "text": "salary review for the team"}]}], fh)
        code, err = self.scan(folder, "--forensic")
        self.assertEqual(code, 0, err)
        page = os.path.join(self.out, "forensic", "c", "claude_export-c1.html")
        with open(page, encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn("Top-scoring chunk", html)
        shown = html[html.index("Top-scoring chunk"):html.index("<h2>Conversation</h2>")]
        self.assertIn("salary review for the team", shown)
        self.assertNotIn("hello hello", shown)
        self.assertIn("chunk 1 of 1", shown)
        self.assertIn('href="#r1"', shown)
        self.assertIn("threshold 0.5; a score, not a probability", html)
        with open(os.path.join(self.out, "findings.json"), encoding="utf-8") as fh:
            self.assertNotIn("salary review", fh.read())

    def test_model_dir_with_bad_hash_exits_2(self):
        path = os.path.join(self.model, "model.safetensors")
        with open(path, "r+b") as fh:
            first = fh.read(1)
            fh.seek(0)
            fh.write(bytes([first[0] ^ 1]))
        code, err = self.scan(fx.claude_export(self.tmp.name))
        self.assertEqual(code, 2)
        self.assertIn("model.safetensors was changed", err)
        self.assertIn(self.model, err)
        self.assertIn("(expected agenscan-model 0.0.0rc0), check --model-dir, or use --model off.", err)
        self.assertFalse(os.path.exists(os.path.join(self.out, "findings.json")))

class OpenReportTests(unittest.TestCase):
    """After a scan, report.html opens only in an interactive terminal, only on exit 0, never with --no-open."""

    def _args(self, out, no_open=False):
        import argparse
        return argparse.Namespace(out=out, no_open=no_open)

    def _run(self, out, code=0, tty=True, no_open=False, platform="darwin", env=None, exit_status=0, which=None):
        from unittest import mock
        import agenscan.__main__ as cli
        with contextlib.redirect_stderr(io.StringIO()) as err, \
                mock.patch.object(cli.sys, "platform", platform), \
                mock.patch.dict(os.environ, env or {}, clear=True), \
                mock.patch.object(cli.shutil, "which", return_value=which), \
                mock.patch.object(cli.sys.stdout, "isatty", return_value=tty), \
                mock.patch.object(cli.sys.stderr, "isatty", return_value=tty), \
                mock.patch.object(cli.subprocess, "Popen") as popen:
            if isinstance(exit_status, BaseException):
                popen.return_value.wait.side_effect = exit_status
            else:
                popen.return_value.wait.return_value = exit_status
            cli._open_report(self._args(out, no_open), code)
        self.err = err.getvalue()
        return popen

    def test_opens_on_success_in_a_terminal(self):
        with tempfile.TemporaryDirectory() as out:
            open(os.path.join(out, "report.html"), "w").close()
            path = os.path.join(os.path.abspath(out), "report.html")
            popen = self._run(out)
            popen.assert_called_once()
            self.assertEqual(popen.call_args[0][0], ["open", path])
            self.assertEqual(self.err, f"opened {path}\n")
            # Linux with a desktop and xdg-open
            popen = self._run(out, platform="linux", env={"DISPLAY": ":0"}, which="/usr/bin/xdg-open")
            self.assertEqual(popen.call_args[0][0], ["/usr/bin/xdg-open", path])
            self.assertIn("opened", self.err)
            self.assertTrue(popen.call_args[1]["start_new_session"])  # Ctrl-C does not stop the browser
            # still running after the wait, or Ctrl-C during it: not checked, a note, no traceback
            for status in (subprocess.TimeoutExpired("open", 5), KeyboardInterrupt()):
                self._run(out, exit_status=status)
                self.assertEqual(self.err, f"note: the report may still be opening. If not, open {path} in a browser.\n")

    def _run_windows(self, out, startfile_error=None, **kw):
        import agenscan.__main__ as cli
        calls = []

        def startfile(path):
            calls.append(path)
            if startfile_error:
                raise startfile_error
        with mock.patch.object(cli.os, "startfile", startfile, create=True):
            popen = self._run(out, platform="win32", **kw)
        self.assertFalse(popen.called)  # Windows never starts a process
        return calls

    def test_windows_opens_with_startfile(self):
        with tempfile.TemporaryDirectory() as out:
            open(os.path.join(out, "report.html"), "w").close()
            path = os.path.join(os.path.abspath(out), "report.html")
            self.assertEqual(self._run_windows(out), [path])
            self.assertEqual(self.err, f"opened {path}\n")
            self.assertEqual(self._run_windows(out, startfile_error=OSError("no handler")), [path])
            self.assertEqual(self.err, f"note: cannot open the report. Open {path} in a browser.\n")
            self.assertEqual(self._run_windows(out, no_open=True), [])
            self.assertEqual(self._run_windows(out, env={"CI": "1"}), [])

    def test_ctrl_c_while_the_opener_starts_is_a_note(self):
        import agenscan.__main__ as cli
        with tempfile.TemporaryDirectory() as out:
            open(os.path.join(out, "report.html"), "w").close()
            path = os.path.join(os.path.abspath(out), "report.html")
            with contextlib.redirect_stderr(io.StringIO()) as err, \
                    mock.patch.object(cli, "_launch_report", side_effect=KeyboardInterrupt):
                cli._open_report(self._args(out), 0)  # no exception
            self.assertEqual(err.getvalue(),
                             f"note: the report may still be opening. If not, open {path} in a browser.\n")

    def test_a_failed_open_is_a_note(self):
        with tempfile.TemporaryDirectory() as out:
            open(os.path.join(out, "report.html"), "w").close()
            self._run(out, exit_status=1)
            self.assertIn("note: cannot open the report. Open ", self.err)
            self.assertNotIn("opened", self.err)

    def test_never_opens_when_not_wanted(self):
        with tempfile.TemporaryDirectory() as out:
            open(os.path.join(out, "report.html"), "w").close()
            self.assertFalse(self._run(out, code=2).called)            # the scan failed
            self.assertFalse(self._run(out, tty=False).called)         # a pipe, docker run without -t
            self.assertFalse(self._run(out, env={"CI": "true"}).called)  # CI, also with a terminal
            self.assertFalse(self._run(out, no_open=True).called)      # --no-open
            self.assertFalse(self._run(out, platform="linux").called)  # no desktop: no DISPLAY
            self.assertFalse(self._run(out, platform="linux", env={"DISPLAY": ":0"}).called)  # no xdg-open
        with tempfile.TemporaryDirectory() as out:
            self.assertFalse(self._run(out).called)                    # no report.html

    def test_main_opens_the_report_outside_the_isolated_child(self):
        from unittest import mock
        import agenscan.__main__ as cli
        argv = ["scan", "--claude-export", "x", "--model", "off", "--out", "o"]
        with mock.patch.object(cli, "_scan_command", return_value=0), \
                mock.patch.object(cli, "_open_report") as opened:
            self.assertEqual(cli.main(argv), 0)
        opened.assert_called_once()
        self.assertEqual(opened.call_args[0][1], 0)
        # --isolate: the parent opens it after the child, the child never does
        with mock.patch.object(cli, "_is_isolated_child", return_value=False), \
                mock.patch.object(cli, "_run_isolated", return_value=0), \
                mock.patch.object(cli, "_open_report") as opened:
            self.assertEqual(cli.main([*argv, "--isolate"]), 0)
        opened.assert_called_once()
        with mock.patch.object(cli, "_is_isolated_child", return_value=True), \
                mock.patch.object(cli, "_isolated_ok", return_value=True), \
                mock.patch.object(cli, "_scan_command", return_value=0), \
                mock.patch.object(cli, "_open_report") as opened:
            self.assertEqual(cli.main([*argv, "--isolate"]), 0)
        opened.assert_not_called()

    def test_isolated_child_gets_the_parent_fetch(self):
        import agenscan.__main__ as cli
        fetched = {"dump": "/d", "since_days": 7, "max_chats": None, "no_sessions": False}
        with mock.patch.object(cli.subprocess, "Popen") as popen:
            popen.return_value.wait.return_value = 0
            self.assertEqual(cli._run_isolated(["scan"], [], fetched), 0)
        self.assertEqual(json.loads(popen.call_args[1]["env"][cli.FETCHED_ENV]), fetched)
        with mock.patch.object(cli.subprocess, "Popen") as popen:
            popen.return_value.wait.return_value = 0
            cli._run_isolated(["scan"], [])
        self.assertNotIn(cli.FETCHED_ENV, popen.call_args[1]["env"])
        # the variable counts only in a real isolated child, and one set in the shell never reaches it
        with mock.patch.dict(os.environ, {cli.FETCHED_ENV: json.dumps(fetched)}):
            self.assertEqual(cli._parent_fetch(), {})
            with mock.patch.object(cli.subprocess, "Popen") as popen:
                popen.return_value.wait.return_value = 0
                cli._run_isolated(["scan"], [])
            self.assertNotIn(cli.FETCHED_ENV, popen.call_args[1]["env"])

    def test_old_no_prefix_still_means_no_sessions(self):
        import agenscan.__main__ as cli
        args = cli._parser().parse_args(["scan", "--fetch-claude", "d", "--no"])
        self.assertTrue(args.no_sessions)
        self.assertFalse(args.no_open)


if __name__ == "__main__":
    unittest.main()
