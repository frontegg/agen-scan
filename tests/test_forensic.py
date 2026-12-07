import contextlib
import io
import os
import tempfile
import unittest

from agenscan import forensic, report
from agenscan.__main__ import main
from agenscan.analyze import analyze, connector_of, file_id, short_tool, urls_in
from agenscan.records import ASSISTANT, TOOL_CALL, TOOL_RESULT, USER, Record
from tests import fixtures as fx
from tests import model_fixture as mfx

KEY = "AKIA" + "QWERTYUIOPASDFGH"          # the shape of an AWS key ID; not a real key
EVIL = "<script>alert(1)</script>"


def _records():
    base = dict(source="claude_export", user="dana@example.com", conversation_id="c-1", title=f"Deploy {EVIL}")
    return [
        Record(role=USER, text=f"use this key {KEY} please {EVIL}", timestamp="2026-01-02T10:00:00Z", **base),
        Record(role=ASSISTANT, text="ok", timestamp="2026-01-02T10:00:05Z", **base),
        Record(role=TOOL_CALL, tool_name="web_fetch", text='{"url": "https://example.org/a/b?q=1"}',
               timestamp="2026-01-02T10:00:06Z", **base),
        Record(role=TOOL_CALL, tool_name="Work apps:call-tool", connector="Work apps", inner_tool="send_message",
               server_url="https://gw.example.net/mcp", text='{"toolName": "send_message"}',
               timestamp="2026-01-02T10:00:07Z", **base),
        Record(role=TOOL_RESULT, tool_name="web_fetch", text="x" * 20000 + f" {KEY} " + "y" * 20000,
               timestamp="2026-01-02T10:00:08Z", **base),
        Record(role=USER, text="no finding here", timestamp="2026-01-03T10:00:00Z", source="claude_export",
               user="lee@example.com", conversation_id="c-2", title="Plain"),
    ]


class ForensicTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = os.path.join(self.tmp.name, "forensic")

    def read(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as fh:
            return fh.read()

    def build(self):
        recs = _records()
        counts: dict = {}
        report.write_all(forensic.build(recs, analyze(iter(recs)).findings, self.out, counts))
        return counts

    def test_file_ids_do_not_collide(self):
        self.assertEqual(file_id("claude_export", "c-1"), "claude_export-c-1")  # a clean id stays as it is
        self.assertNotEqual(file_id("claude_export", "a/b"), file_id("claude_export", "a_b"))
        self.assertRegex(file_id("claude_export", "a/b"), r"^claude_export-a_b-[0-9a-f]{8}$")
        long_a, long_b = "x" * 200 + "a", "x" * 200 + "b"
        self.assertNotEqual(file_id("claude_export", long_a), file_id("claude_export", long_b))
        self.assertLessEqual(len(file_id("claude_export", long_a)), 129)
        # a clean id that looks like a changed one gets its own suffix
        changed = file_id("claude_export", "a/b")
        look_alike = changed[len("claude_export-"):]
        self.assertNotEqual(file_id("claude_export", look_alike), changed)
        uuid = "0b4e7c2a-9f1d-4e3b-8a6c-1d2e3f4a5b6c"
        self.assertEqual(file_id("claude_export", uuid), "claude_export-" + uuid)

    def test_a_finding_links_to_the_record_with_the_match_marked(self):
        counts = self.build()
        self.assertEqual((counts["pages"], counts["findings"], counts["calls"]), (2, 2, 2))
        index = self.read("index.html")
        self.assertIn('href="c/claude_export-c-1.html#r0"', index)
        self.assertIn("dana@example.com", index)
        self.assertNotIn(KEY, index)                       # the index shows the mask only
        page = self.read("c/claude_export-c-1.html")
        block = page[page.index('id="r0"'):page.index('id="r1"')]
        self.assertIn(f"<mark title=\"AWS access key ID\">{KEY}</mark>", block)

    def test_untrusted_text_is_escaped_and_no_script_runs(self):
        self.build()
        for name in ("index.html", "connectors.html", "c/claude_export-c-1.html"):
            page = self.read(name)
            self.assertNotIn("<script", page)
            self.assertIn("default-src &#x27;none&#x27;", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", self.read("c/claude_export-c-1.html"))

    def test_a_long_block_shows_the_start_and_the_match(self):
        self.build()
        page = self.read("c/claude_export-c-1.html")
        block = page[page.index('id="r4"'):]
        self.assertIn("characters not shown", block)
        self.assertIn(f">{KEY}</mark>", block)
        self.assertLess(len(block), 12000)

    def test_connectors_page_shows_user_time_tool_and_url(self):
        self.build()
        page = self.read("connectors.html")
        for text in ("Work apps", "gw.example.net", "send_message", "dana@example.com", "2026-01-02 10:00:06",
                     "https://example.org/a/b?q=1", "example.org", 'href="c/claude_export-c-1.html#r2"'):
            self.assertIn(text, page)

    def test_files_are_private(self):
        self.build()
        self.assertEqual(os.stat(self.out).st_mode & 0o777, 0o700)
        for name in ("index.html", "connectors.html", "c/claude_export-c-1.html"):
            self.assertEqual(os.stat(os.path.join(self.out, name)).st_mode & 0o777, 0o600)

    def test_helpers(self):
        call = _records()[3]
        self.assertEqual((connector_of(call), short_tool(call)), ("Work apps", "call-tool > send_message"))
        self.assertEqual(connector_of(Record("s", "u", "c", TOOL_CALL, tool_name="mcp__jira__get")), "jira")
        self.assertEqual(connector_of(Record("s", "u", "c", TOOL_CALL, tool_name="bash")), "Claude built-in tools")
        self.assertEqual(connector_of(Record("chatgpt_export", "u", "c", TOOL_CALL, tool_name="python")),
                         "ChatGPT built-in tools")
        self.assertEqual(connector_of(Record("codex", "u", "c", TOOL_CALL, tool_name="shell")),
                         "Codex built-in tools")
        self.assertEqual(urls_in('a https://a.example/x, "https://b.example/y" https://a.example/x'),
                         ["https://a.example/x", "https://b.example/y"])

    def test_built_in_tools_of_each_product_stay_apart(self):
        recs = [Record("chatgpt_export", "dana", "g1", TOOL_CALL, tool_name="python", timestamp="2026-01-02T10:00:00Z"),
                Record("chatgpt_export", "dana", "g1", TOOL_CALL, tool_name="browser", timestamp="2026-01-02T10:01:00Z")]
        only_chatgpt = analyze(iter(recs))
        self.assertEqual(set(only_chatgpt.connectors), {"ChatGPT built-in tools"})
        self.assertEqual(only_chatgpt.connectors["ChatGPT built-in tools"]["calls"], 2)
        claude = Record("claude_export", "lee", "c9", TOOL_CALL, tool_name="web_search",
                        timestamp="2026-01-02T10:02:00Z")
        mixed = analyze(iter(recs + [claude]))
        self.assertEqual(mixed.connectors["ChatGPT built-in tools"]["calls"], 2)
        self.assertEqual(mixed.connectors["Claude built-in tools"]["calls"], 1)
        html = report.to_html(report.build(only_chatgpt, {}, ["x"]))
        self.assertNotIn("Claude built-in tools", html)

    def test_main_report_shows_connectors_and_hosts_without_the_url_path(self):
        doc = report.build(analyze(iter(_records())), {}, ["x"])
        html = report.to_html(doc)
        self.assertIn("Work apps", html)
        self.assertIn("example.org", html)
        self.assertNotIn("/a/b", html)
        self.assertNotIn(KEY, html)
        self.assertNotIn("forensic/index.html", html)

    def test_command_line(self):
        out = os.path.join(self.tmp.name, "r")
        export = fx.claude_export(self.tmp.name)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["scan", "--claude-export", export, "--model", "off", "--forensic",
                                   "--pseudonymize-users", "--out", out]), 2)
            self.assertEqual(main(["scan", "--claude-export", export, "--model", "off", "--forensic", "--out", out]), 0)
        self.assertTrue(os.path.isfile(os.path.join(out, "forensic", "index.html")))
        with open(os.path.join(out, "report.html"), encoding="utf-8") as fh:
            self.assertIn("forensic/index.html", fh.read())



class ModelBlockTest(unittest.TestCase):
    """The forensic model block with the pure-Python fixture model (no numpy)."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = os.path.join(tmp.name, "forensic")
        self.recs = [Record("claude_export", "a@example.com", "c1", USER, ("hello " * 1024) + "salary")]

    def page(self, clf):
        result = analyze(iter(self.recs), mfx.stub_classifier())
        pairs = dict(forensic.build(self.recs, result.findings, self.out, {}, clf))
        (page,) = [v for k, v in pairs.items() if os.sep + "c" + os.sep in k]
        return page.decode("utf-8")

    def test_chunk_span_follows_the_tokens(self):
        clf = mfx.stub_classifier()
        text = self.recs[0].text
        self.assertEqual(clf.chunk_span(text, 0), (0, text.index("hello", 6 * 511) + 5))
        self.assertEqual(clf.chunk_span(text, 2), (text.index("salary"), len(text)))
        self.assertIsNone(clf.chunk_span(text, 3))

    def test_chunk_span_uses_the_tokens_of_chunks(self):
        # \f is a control character: the normalizer removes it, so "hello\fhello" is one word for chunks().
        clf = mfx.stub_classifier()
        text = ("hello\fhello " * 512) + ("hello " * 1024) + "salary"
        chunks, _ = clf.chunks(text)
        top = next(i for i, ids in enumerate(chunks) if clf._tokenizer.vocab["salary"] in ids)
        start, end = clf.chunk_span(text, top)
        self.assertIn("salary", text[start:end])
        for index in range(len(chunks)):    # the span of each chunk gives back the ids of that chunk
            start, end = clf.chunk_span(text, index)
            self.assertEqual(clf.chunks(text[start:end])[0], [chunks[index]], index)

    def test_memory_error_is_not_caught(self):
        class Boom(mfx.StubClassifier):
            def chunks(self, text):
                raise MemoryError
        with self.assertRaises(MemoryError):
            self.page(mfx.stub_classifier(cls=Boom))

    def test_other_errors_still_give_the_page(self):
        class Bad(mfx.StubClassifier):
            def chunks(self, text):
                raise ValueError("bad text")
        page = self.page(mfx.stub_classifier(cls=Bad))
        block = page[page.index("<h2>Local model labels</h2>"):page.index("<h2>Findings in this conversation")]
        self.assertIn("Top-scoring chunk: chunk 3 of record", block)  # no total, and the start of the message

    def test_the_block_shows_the_top_scoring_chunk(self):
        page = self.page(mfx.stub_classifier())
        block = page[page.index("<h2>Local model labels</h2>"):page.index("<h2>Findings in this conversation")]
        self.assertIn("chunk 3 of 3", block)
        self.assertIn("salary", block)


if __name__ == "__main__":
    unittest.main()
