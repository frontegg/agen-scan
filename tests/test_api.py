import contextlib
import errno
import io
import json
import os
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from agenscan import __main__ as cli
from agenscan import claude_api
from agenscan.readers import claude_api_dump
from agenscan.records import InputError
from tests import fixtures as fx


class MockApi(BaseHTTPRequestHandler):
    """A small stand-in for the Compliance API, built from the public docs."""
    calls = []
    fail_once = {"429": True, "500": True}
    sessions_available = True

    def log_message(self, *args):
        pass

    def _send(self, status, doc, headers=None):
        body = json.dumps(doc).encode()
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        MockApi.calls.append((url.path, q, self.headers.get("x-api-key"), self.headers.get("anthropic-version")))
        if self.headers.get("x-api-key") != "test-key":
            return self._send(401, {"error": {"type": "authentication_error", "message": "bad key"}})
        p = url.path
        if p == "/v1/compliance/organizations":
            return self._send(200, {"data": [{"uuid": "org1", "name": "Acme"}], "has_more": False, "next_page": None})
        if p == "/v1/compliance/organizations/org1/users":
            if "page" not in q:
                return self._send(200, {"data": [{"id": "user_1", "email": "dana@example.com"}],
                                        "has_more": True, "next_page": "p2"})
            return self._send(200, {"data": [{"id": "user_2", "email": "omar@example.com"}],
                                    "has_more": False, "next_page": None})
        if p == "/v1/compliance/apps/chats":
            if MockApi.fail_once["429"]:
                MockApi.fail_once["429"] = False
                return self._send(429, {"error": {"type": "rate_limit_error", "message": "slow"}},
                                  {"retry-after": "7"})
            if "after_id" not in q:
                return self._send(200, {"data": [
                    {"id": "claude_chat_1", "user": {"id": "user_1", "email_address": "dana@example.com"},
                     "project_id": "proj1", "deleted_at": None},
                    {"id": "claude_chat_gone", "user": {"id": "user_1"}, "deleted_at": "2026-10-01T00:00:00Z"}],
                    "has_more": True, "first_id": "a", "last_id": "cursor1"})
            return self._send(200, {"data": [{"id": "claude_chat_2", "user": {"id": "user_2"}, "deleted_at": None}],
                                    "has_more": False, "first_id": "b", "last_id": "cursor2"})
        if p == "/v1/compliance/apps/chats/claude_chat_1/messages":
            if MockApi.fail_once["500"]:
                MockApi.fail_once["500"] = False
                return self._send(500, {"error": {"type": "api_error", "message": "oops"}}, {"x-should-retry": "true"})
            if "after_id" not in q:
                return self._send(200, {"id": "claude_chat_1", "user": {"id": "user_1",
                                        "email_address": "dana@example.com"}, "project_id": "proj1",
                                        "chat_messages": [{"id": "m1", "role": "user", "created_at": "t1", "content": [
                                            {"type": "text", "text": f"key {fx.AWS_KEY}", "truncated": False}],
                                            "files": [{"id": "claude_file_1", "filename": "plan.pdf"}]}],
                                        "has_more": True, "last_id": "mc1"})
            return self._send(200, {"id": "claude_chat_1", "chat_messages": [
                {"id": "m2", "role": "assistant", "created_at": "t2", "content": [
                    {"type": "tool_use", "id": "x", "name": "search_tickets", "input": "{\"q\":\"a\"}",
                     "integration_name": "Jira", "mcp_server_url": "https://mcp.example.com"},
                    {"type": "tool_result", "tool_use_id": "x", "name": "search_tickets", "is_error": False,
                     "content": [{"type": "text", "text": f"ssn {fx.SSN}"}], "integration_name": "Jira",
                     "mcp_server_url": "https://mcp.example.com"}]}],
                "has_more": False, "last_id": "mc2"})
        if p == "/v1/compliance/apps/chats/claude_chat_2/messages":
            return self._send(200, {"id": "claude_chat_2", "user": {"id": "user_2"}, "chat_messages": [
                {"id": "m3", "role": "user", "created_at": "t3", "content": [{"type": "text", "text": "hello"}]}],
                "has_more": False})
        if p == "/v1/compliance/apps/sessions/local":
            if not MockApi.sessions_available:
                return self._send(404, {"error": {"type": "not_found_error",
                                                  "message": "Local sessions are not available."}})
            return self._send(200, {"data": [{"id": "clls_1", "user": {"id": "user_2", "email_address": None},
                                              "product_surface": "claude_code"}], "next_page": None})
        if p == "/v1/compliance/apps/sessions/local/clls_1/messages":
            if "page" not in q:
                return self._send(200, {"session": {"id": "clls_1"}, "data": [
                    {"id": "s0", "role": "user", "provenance": {"type": "synthetic_marker"},
                     "content": [{"type": "text", "text": "[system prompt content not shown]"}]},
                    {"id": "s1", "role": "user", "provenance": None, "created_at": "t4",
                     "content": [{"type": "text", "text": f"connect to {fx.CONN}"}]}], "next_page": "sp2"})
            return self._send(200, {"session": {"id": "clls_1"}, "data": [
                {"id": "s2", "role": "assistant", "content": [
                    {"type": "tool_use", "id": "t", "name": "mcp__github__get_file", "input": "{}"}]}],
                "next_page": None})
        return self._send(404, {"error": {"type": "not_found_error", "message": "no route"}})


class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), MockApi)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        MockApi.calls = []
        MockApi.fail_once = {"429": True, "500": True}
        MockApi.sessions_available = True
        self.sleeps = []

    def client(self, key="test-key"):
        return claude_api.Client(key, self.base, sleep=self.sleeps.append)

    def test_fetch_then_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "dump")
            manifest = claude_api.fetch(self.client(), out, log=lambda m: None)
            self.assertEqual((manifest["chats"], manifest["chats_deleted"], manifest["sessions"]), (2, 1, 1))
            self.assertEqual(self.sleeps, [7.0, 1])  # retry-after honored, then backoff on the 500
            self.assertEqual(oct(os.stat(os.path.join(out, "chats", "claude_chat_1.json")).st_mode & 0o777), "0o600")
            self.assertTrue(all(c[2] == "test-key" and c[3] == "2026-10-21" for c in MockApi.calls))
            chat_calls = [c for c in MockApi.calls if c[0] == "/v1/compliance/apps/chats"]
            self.assertEqual(chat_calls[-1][1].get("after_id"), "cursor1")
            self.assertEqual(chat_calls[0][1].get("order_by"), "created_at")
            records, stats = claude_api_dump.read(out)
            records = list(records)
        self.assertEqual(stats.conversations, 3)
        self.assertEqual({r.user for r in records}, {"dana@example.com", "omar@example.com"})
        tools = sorted({r.tool_name for r in records if r.tool_name})
        self.assertEqual(tools, ["mcp__Jira__search_tickets", "mcp__github__get_file"])
        self.assertEqual({r.source for r in records}, {"claude_api", "claude_code"})
        self.assertEqual(stats.skipped["session_message:synthetic_marker"], 1)
        self.assertIn("plan.pdf", [r.file_name for r in records])

    def test_since_and_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = claude_api.fetch(self.client(), tmp, since_days=30, max_chats=1, sessions=False,
                                        log=lambda m: None)
        self.assertEqual(manifest["chats"], 1)
        self.assertEqual(manifest["sessions"], 0)
        self.assertIn("stopped at --max-chats 1", manifest["notes"])
        first = [c for c in MockApi.calls if c[0] == "/v1/compliance/apps/chats"][0][1]
        self.assertRegex(first["created_at.gte"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_max_chats_equal_to_all_chats_is_not_a_limit(self):
        # The mock org has 2 chats that are not deleted: a limit of 2 reads all of them, so no note.
        for limit in (2, 3):
            with self.subTest(limit=limit), tempfile.TemporaryDirectory() as tmp:
                manifest = claude_api.fetch(self.client(), tmp, max_chats=limit, sessions=False, log=lambda m: None)
                self.assertEqual(manifest["chats"], 2)
                self.assertFalse(any("max-chats" in n for n in manifest["notes"]), manifest["notes"])

    def test_sessions_not_available_is_a_note(self):
        MockApi.sessions_available = False
        with tempfile.TemporaryDirectory() as tmp:
            manifest = claude_api.fetch(self.client(), tmp, log=lambda m: None)
            _, stats = claude_api_dump.read(tmp)
        self.assertEqual(manifest["sessions"], 0)
        self.assertTrue(any("local sessions not read" in n for n in manifest["notes"]))
        self.assertEqual(stats.warnings, [f"fetch-claude: {n}" for n in manifest["notes"]])  # the report shows them

    def test_bad_key_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(claude_api.ApiError, "HTTP 401: bad key"):
                claude_api.Client("wrong", self.base).get("/v1/compliance/apps/chats")
            manifest = claude_api.fetch(claude_api.Client("test-key", self.base, sleep=lambda s: None), tmp,
                                        max_chats=0, sessions=False, log=lambda m: None)
            self.assertEqual(manifest["chats"], 0)

    def test_https_is_required_off_localhost(self):
        with self.assertRaises(ValueError):
            claude_api.Client("k", "http://api.example.com")
        claude_api.Client("k", "https://api.anthropic.com")

    def test_retries_end(self):
        c = claude_api.Client("test-key", "http://127.0.0.1:9", max_retries=1, timeout=1, sleep=self.sleeps.append)
        with self.assertRaises(claude_api.ApiError):
            c.get("/v1/compliance/apps/chats")
        self.assertEqual(len(self.sleeps), 1)

    def test_write_error_is_exit_2_without_traceback(self):
        def full(path, doc):
            raise OSError(errno.ENOSPC, "No space left on device", path)
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "dump")
            err = io.StringIO()
            with mock.patch.dict(os.environ, {claude_api.KEY_ENV: "test-key"}), \
                    mock.patch.object(claude_api, "_write", full), \
                    contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(["fetch-claude", "--out", out, "--base-url", self.base])
        self.assertEqual(code, 2)
        self.assertRegex(err.getvalue(), r"(?m)^error: cannot write " + re.escape(out) + r"\S*: No space left on device$")
        self.assertNotIn("Traceback", err.getvalue())

    def test_redirect_is_not_followed(self):
        """A 3xx would send the key to another host: it is an error, and the second listener gets no request."""
        hits = []

        class Other(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                hits.append(self.headers.get("x-api-key"))
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"data": [], "next_page": null}')

        class Redirect(Other):
            def do_GET(self):
                self.send_response(302)
                self.send_header("location", f"http://127.0.0.1:{other.server_port}{self.path}")
                self.send_header("content-length", "0")
                self.end_headers()

        other = HTTPServer(("127.0.0.1", 0), Other)
        first = HTTPServer(("127.0.0.1", 0), Redirect)
        for server in (other, first):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        client = claude_api.Client("test-key", f"http://127.0.0.1:{first.server_port}", sleep=self.sleeps.append)
        with self.assertRaisesRegex(claude_api.ApiError, r"^HTTP 302: .*Redirects are not followed"):
            client.get("/v1/compliance/organizations")
        self.assertEqual(hits, [])
        self.assertEqual(self.sleeps, [])  # no retry
        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            env = {claude_api.KEY_ENV: "test-key", "AGEN_SCAN_API_BASE": f"http://127.0.0.1:{first.server_port}"}
            with mock.patch.dict(os.environ, env), contextlib.redirect_stderr(err), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = cli.main(["scan", "--fetch-claude", os.path.join(tmp, "dump"), "--model", "off",
                                 "--out", os.path.join(tmp, "report")])
        self.assertEqual(code, 2)
        self.assertIn("error: HTTP 302: the API sent a redirect. Redirects are not followed", err.getvalue())
        self.assertEqual(hits, [])

    def test_dump_reader_rejects_other_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(InputError):
                claude_api_dump.read(tmp)
            open(os.path.join(tmp, "manifest.json"), "w").write("{}")
            os.makedirs(os.path.join(tmp, "chats"))
            open(os.path.join(tmp, "chats", "x.json"), "w").write('{"id": "c", "chat_messages": "nope"}')
            with self.assertRaisesRegex(InputError, "0 records parsed"):
                claude_api_dump.read(tmp)


class Scripted(BaseHTTPRequestHandler):
    """Answers each request with the next (status, headers, body) of `script`, and records the query."""
    script: list = []
    seen: list = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        Scripted.seen.append({k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()})
        status, headers, doc = Scripted.script.pop(0)
        body = json.dumps(doc).encode()
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _page(last, more):
    return 200, {}, {"data": [{"id": last}], "has_more": more, "last_id": last}


def _fail(status, message, **headers):
    return status, {"request-id": f"req_{status}", **headers}, {
        "type": "error", "error": {"type": "api_error", "message": message}}


class RetryTest(unittest.TestCase):
    """Retry and error rules of the Compliance API (design §12, Anthropic compliance errors page)."""

    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Scripted)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def run_script(self, script, call):
        Scripted.script, Scripted.seen = list(script), []
        with mock.patch("time.sleep") as sleep:
            client = claude_api.Client("test-key", self.base)
            try:
                result, error = call(client), None
            except claude_api.ApiError as exc:
                result, error = None, exc
        self.assertEqual(Scripted.script, [], "every scripted answer is used")
        return result, error, [c.args[0] for c in sleep.call_args_list], Scripted.seen

    def test_retry_rules(self):
        pages = lambda c: [p["last_id"] for p in c.cursor_pages("/v1/compliance/apps/chats", {"limit": 2})]
        # 429 with retry-after: wait that long, then ask for the same page (the cursor is kept).
        result, error, sleeps, seen = self.run_script(
            [_page("a", True), _fail(429, "slow down", **{"retry-after": "3"}), _page("b", False)], pages)
        self.assertEqual((result, error, sleeps), (["a", "b"], None, [3.0]))
        self.assertEqual([q.get("after_id") for q in seen], [None, "a", "a"])
        # 429 without retry-after: the back-off.
        result, _, sleeps, _ = self.run_script([_fail(429, "slow down"), _page("a", False)], pages)
        self.assertEqual((result, sleeps), (["a"], [1]))
        # retry-after over 120 s: at most 120 s (README).
        result, _, sleeps, _ = self.run_script(
            [_fail(429, "slow down", **{"retry-after": "900"}), _page("a", False)], pages)
        self.assertEqual((result, sleeps), (["a"], [120]))
        # 500 without x-should-retry: no retry.
        _, error, sleeps, seen = self.run_script([_fail(500, "internal")], pages)
        self.assertEqual((error.status, sleeps, len(seen)), (500, [], 1))
        # 500 with x-should-retry: true: retried.
        result, _, sleeps, _ = self.run_script(
            [_fail(500, "internal", **{"x-should-retry": "true"}), _page("a", False)], pages)
        self.assertEqual((result, sleeps), (["a"], [1]))
        # 502, 503, 504, 529: back off from 1 s, doubling.
        result, _, sleeps, _ = self.run_script(
            [_fail(503, "busy"), _fail(529, "overloaded"), _fail(502, "gw"), _fail(504, "gw"), _page("a", False)],
            pages)
        self.assertEqual((result, sleeps), (["a"], [1, 2, 4, 8]))
        # 403: no retry; the error line shows error.message and request-id.
        _, error, sleeps, seen = self.run_script([_fail(403, "missing scope read:compliance_user_data")], pages)
        self.assertEqual((sleeps, len(seen)), ([], 1))
        self.assertEqual(str(error), "HTTP 403: missing scope read:compliance_user_data (request-id req_403)")

    def test_backoff_stops_at_60_seconds(self):
        client_call = lambda c: c.get("/v1/compliance/apps/chats")
        script = [_fail(503, "busy")] * 7 + [_page("a", False)]
        Scripted.script, Scripted.seen = list(script), []
        with mock.patch("time.sleep") as sleep:
            client = claude_api.Client("test-key", self.base, max_retries=7)
            client_call(client)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [1, 2, 4, 8, 16, 32, 60])


if __name__ == "__main__":
    unittest.main()
