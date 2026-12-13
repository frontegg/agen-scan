"""The egress guard (design §4.6): network and process calls during a scan are blocked, exit 4.

No test opens a connection that leaves this machine: sockets go to loopback listeners, and the
blocked calls stop before the system call. Runs with and without numpy; the model tests use the fixture.
"""
import contextlib
import io
import json
import multiprocessing
import os
import socket
import subprocess
import sys
import sysconfig
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from agenscan import classifier, egress, report
from agenscan.__main__ import main
from agenscan.readers import claude_export
from agenscan.records import InputError
from tests import fixtures as fx
from tests import model_fixture as mfx
from tests.needs import HAVE_NUMPY, requires_numpy

ROOT = Path(__file__).resolve().parent.parent
EVENTS = (  # design §4.6, in its order, then _winapi.CreateProcess (multiprocessing on Windows)
    "socket.connect", "socket.sendto", "socket.sendmsg", "socket.bind", "socket.getaddrinfo",
    "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo", "subprocess.Popen", "os.system",
    "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "os.startfile", "_winapi.CreateProcess",
)
FORBIDDEN = ("socket", "ssl", "http.client", "urllib.request", "urllib3", "requests", "httpx", "huggingface_hub",
             "email.utils", "importlib.metadata", "multiprocessing", "concurrent.futures.process")
EXIT_4 = "was blocked during the scan. This is a bug: report it with this line."
MODEL_OFF = "Use --model off to scan with the rules only."
RUN_MODEL = HAVE_NUMPY or os.environ.get("AGENSCAN_REQUIRE_MODEL") == "1"


def lookup():
    """A blocked call in this test module: a DNS lookup of localhost."""
    socket.getaddrinfo("localhost", 80)


def child_connect(addr):
    """The target of a spawned child. It runs only if the guard failed to stop the spawn."""
    with socket.socket() as sock:
        sock.connect(tuple(addr))
        sock.sendall(b"child")


def start_spawn_child(addr):
    """multiprocessing "spawn": on POSIX it starts the child with _posixsubprocess.fork_exec (no audit event)."""
    multiprocessing.get_context("spawn").Process(target=child_connect, args=(addr,)).start()


class EgressTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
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
        self.model = None

    # helpers

    def listener(self, kind=socket.SOCK_STREAM):
        """A loopback socket bound outside the guard; nonblocking, so a missing peer raises BlockingIOError."""
        srv = socket.socket(socket.AF_INET, kind)
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        if kind == socket.SOCK_STREAM:
            srv.listen(8)  # macOS and Windows refuse a second pending connect at backlog 1
        srv.setblocking(False)
        return srv

    def client(self, kind=socket.SOCK_STREAM):
        sock = socket.socket(socket.AF_INET, kind)
        self.addCleanup(sock.close)
        return sock

    def fixture_model(self):
        if self.model is None:
            self.model = os.path.join(self.tmp.name, "model")
            mfx.make_model(self.model)
        return self.model

    def scan(self, *extra, model=False):
        args = ["scan", "--claude-export", fx.claude_export(self.tmp.name), "--out", self.out, *extra]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.ExitStack() as stack:
            if model:
                args += ["--model-dir", self.fixture_model()]
                stack.enter_context(mfx.pinned(self.model))
            else:
                args += ["--model", "off"]
            stack.enter_context(contextlib.redirect_stdout(out))
            stack.enter_context(contextlib.redirect_stderr(err))
            code = main(args)
        return code, err.getvalue()

    def reader(self, swallow=False):
        """claude_export.read with a blocked call first; `swallow` catches and drops it."""
        real = claude_export.read

        def read(path):
            if swallow:
                try:
                    lookup()
                except BaseException:
                    pass
            else:
                lookup()
            return real(path)
        return mock.patch.object(claude_export, "read", read)

    def tree(self):
        return sorted(os.path.relpath(os.path.join(d, n), self.out) for d, _, ns in os.walk(self.out) for n in ns)

    # the hook

    def test_socket_connect_is_blocked(self):
        srv = self.listener()
        for name in ("connect", "connect_ex"):
            with self.subTest(name), egress.guard():
                with self.assertRaises(egress.Blocked) as cm:
                    getattr(self.client(), name)(srv.getsockname())
                self.assertEqual(cm.exception.event, "socket.connect")
                self.assertEqual(egress.tripped[0], "socket.connect")
        with self.assertRaises(BlockingIOError):  # blocked before the system call: nothing reached the listener
            srv.accept()

    def test_udp_sendto_is_blocked(self):
        srv = self.listener(socket.SOCK_DGRAM)
        with egress.guard(), self.assertRaises(egress.Blocked) as cm:
            self.client(socket.SOCK_DGRAM).sendto(b"x", srv.getsockname())
        self.assertEqual(cm.exception.event, "socket.sendto")
        with self.assertRaises(BlockingIOError):
            srv.recvfrom(16)

    def test_dns_lookup_is_blocked(self):
        calls = (("socket.getaddrinfo", lambda: socket.getaddrinfo("localhost", 80)),
                 ("socket.gethostbyname", lambda: socket.gethostbyname("localhost")),
                 ("socket.gethostbyname", lambda: socket.gethostbyname_ex("localhost")),
                 ("socket.gethostbyaddr", lambda: socket.gethostbyaddr("127.0.0.1")),
                 ("socket.getnameinfo", lambda: socket.getnameinfo(("127.0.0.1", 80), 0)))
        for event, call in calls:
            with self.subTest(event), egress.guard(), self.assertRaises(egress.Blocked) as cm:
                call()
            self.assertEqual(cm.exception.event, event)

    def test_subprocess_and_spawn_are_blocked(self):
        calls = {"subprocess.Popen": lambda: subprocess.Popen([sys.executable, "-c", "pass"]),
                 "os.system": lambda: os.system(f'"{sys.executable}" -c pass')}
        if os.name != "nt":
            def fork():
                pid = os.fork()
                if pid == 0:  # only if the guard failed
                    os._exit(0)
                os.waitpid(pid, 0)

            def forkpty():
                pid, fd = os.forkpty()
                if pid == 0:
                    os._exit(0)
                os.close(fd)
                os.waitpid(pid, 0)
            calls.update({"os.fork": fork, "os.forkpty": forkpty,
                          "os.posix_spawn": lambda: os.posix_spawn(sys.executable, [sys.executable, "-c", "pass"],
                                                                   dict(os.environ))})
        for event, call in calls.items():
            with self.subTest(event), egress.guard(), self.assertRaises(egress.Blocked) as cm:
                call()
            self.assertEqual(cm.exception.event, event)

    def test_block_from_stdlib_names_caller(self):
        with egress.guard(), self.assertRaises(egress.Blocked) as cm:
            urllib.request.urlopen("http://127.0.0.1:9/", timeout=1)
        self.assertIn(cm.exception.event, ("socket.getaddrinfo", "socket.connect"))
        self.assertEqual(cm.exception.module, __name__)  # not urllib.request, http.client or socket

    def test_platform_info_under_guard(self):
        with egress.guard():
            info = classifier.platform_info()
            classifier.peak_rss_mb()
        self.assertIsNone(egress.tripped)
        self.assertTrue(info["platform"].startswith(sys.platform + "-"))

    def test_tripped_before_rename_leaves_no_report(self):
        os.makedirs(self.out)
        pairs = [(os.path.join(self.out, name), b"x") for name in ("findings.json", "report.html")]
        with egress.guard():
            try:
                lookup()
            except BaseException:
                pass
            with self.assertRaises(egress.Blocked) as cm:
                report.write_all(pairs, before_rename=egress.check)
        self.assertEqual(cm.exception.event, "socket.getaddrinfo")
        self.assertEqual(os.listdir(self.out), [])

    def test_guard_ends_after_the_block(self):
        with egress.guard():
            self.assertTrue(egress.active())
        self.assertFalse(egress.active())
        with self.assertRaises(egress.Blocked):
            with egress.guard():
                sys.audit("os.system", b"x")
        self.assertFalse(egress.active())
        for event in EVENTS:  # the hook is still there, and it does nothing
            sys.audit(event, None)
        srv = self.listener()
        socket.create_connection(srv.getsockname(), timeout=5).close()  # loopback only
        if os.name != "nt":
            import _posixsubprocess
            real = _posixsubprocess.fork_exec
            with egress.guard():
                with egress.guard():  # nested: only the outermost exit puts fork_exec back
                    pass
                self.assertIs(_posixsubprocess.fork_exec, egress._fork_exec_stub)
            self.assertIs(_posixsubprocess.fork_exec, real)
        subprocess.run([sys.executable, "-c", "pass"], check=True, timeout=60)  # processes work again

    def test_every_blocked_event_raises(self):
        self.assertEqual(egress.BLOCKED_EVENTS, EVENTS)
        self.assertFalse(issubclass(egress.Blocked, Exception))
        for event in EVENTS:
            with self.subTest(event), egress.guard(), self.assertRaises(egress.Blocked) as cm:
                sys.audit(event, "x")  # the event only: no real call is made
            self.assertEqual((cm.exception.event, cm.exception.module), (event, __name__))
            self.assertEqual(egress.tripped, (event, __name__, False))

    def test_first_trip_is_kept(self):
        with egress.guard():
            for event in ("os.system", "socket.connect"):
                try:
                    sys.audit(event, None)
                except egress.Blocked as exc:
                    last = exc
            self.assertEqual(last.event, "socket.connect")  # each call still raises its own Blocked
            self.assertEqual(egress.tripped, ("os.system", __name__, False))
            with self.assertRaises(egress.Blocked) as cm:
                egress.check()
        self.assertEqual(cm.exception.event, "os.system")

    @unittest.skipIf(os.name == "nt", "POSIX fork_exec; Windows CreateProcess is in the event table")
    def test_spawn_child_is_blocked(self):
        srv = self.listener()
        with egress.guard(), self.assertRaises(egress.Blocked) as cm:
            start_spawn_child(srv.getsockname())
        self.assertEqual((cm.exception.event, cm.exception.module), (egress.FORK_EXEC, __name__))
        real = claude_export.read
        with mock.patch.object(claude_export, "read", lambda path: (start_spawn_child(srv.getsockname()),
                                                                     real(path))[1]):
            code, err = self.scan()
        self.assertEqual(code, 4, err)
        self.assertIn(f"error: {egress.FORK_EXEC} from {__name__} {EXIT_4}\n", err)
        self.assertEqual(self.tree(), [])
        with self.assertRaises(BlockingIOError):  # no child reached the listener
            srv.accept()

    def test_vetoed_hook_fails_closed(self):
        """Another hook refuses sys.addaudithook: the guard does not start and the scan stops (exit 2).
        In a new process: an audit hook cannot be removed."""
        export = fx.claude_export(self.tmp.name)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("AGEN_SCAN_", "PYTHON"))}
        env["PYTHONPATH"] = str(ROOT)
        # CPython drops any Exception from a hook on sys.addaudithook and does not add the new hook.
        # A hook that raises on the self-test event stops the guard too.
        for event, reason in (("sys.addaudithook", "refused it"), (egress.SELFTEST, "stopped it (ValueError)")):
            with self.subTest(event):
                out = os.path.join(self.tmp.name, "veto-" + event)
                code = ("import sys\n"
                        "def veto(event, args):\n"
                        f"    if event == {event!r}:\n"
                        "        raise ValueError('no more hooks')\n"
                        "sys.addaudithook(veto)\n"
                        "from agenscan import egress\n"
                        "from agenscan.__main__ import main\n"
                        "try:\n"
                        "    with egress.guard():\n"
                        "        sys.audit('os.system', b'x')\n"
                        "    print('guard: open')\n"
                        "except egress.GuardError:\n"
                        "    print('guard: GuardError, installed', egress._installed)\n"
                        f"sys.exit(main(['scan', '--claude-export', {export!r}, '--model', 'off', '--out', {out!r}]))\n")
                proc = subprocess.run([sys.executable, "-c", code], cwd=self.tmp.name, env=env, capture_output=True,
                                      text=True, timeout=120)
                self.assertIn("guard: GuardError, installed False", proc.stdout)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn(f"error: the egress guard cannot start: another audit hook in this Python {reason}. "
                              "The scan did not read the input.", proc.stderr)
                self.assertNotIn("read claude_export", proc.stderr)
                self.assertEqual([n for _, _, ns in os.walk(out) for n in ns], [])

    def test_blocked_module_name_rules(self):
        stdlib = sysconfig.get_paths()["stdlib"]
        purelib = os.path.join(stdlib, "site-packages-agenscan-test")  # site-packages inside stdlib (Windows)
        std_code = {"__name__": "fakestd"}
        exec(compile("import sys\n"
                     "def call(out=None):\n"
                     "    try:\n"
                     "        sys.audit('socket.connect', None)\n"
                     "    except BaseException as exc:\n"
                     "        if out is None:\n"
                     "            raise\n"
                     "        out.append(exc)\n", os.path.join(stdlib, "fakestd_agenscan.py"), "exec"), std_code)
        site_code = {"__name__": "fakepkg.mod", "std_call": std_code["call"]}
        exec(compile("def call():\n    std_call()\n", os.path.join(purelib, "fakepkg", "mod.py"), "exec"), site_code)
        paths = {"stdlib": stdlib, "purelib": purelib, "platlib": purelib}
        with mock.patch("sysconfig.get_paths", return_value=paths), egress.guard():
            with self.assertRaises(egress.Blocked) as cm:
                site_code["call"]()
            self.assertEqual(cm.exception.module, "fakepkg.mod")  # under purelib: named, though inside stdlib
            seen = []
            thread = threading.Thread(target=std_code["call"], args=(seen,))  # stdlib frames only
            thread.start()
            thread.join()
        self.assertEqual([e.module for e in seen], ["<unknown>"])

    # the scan

    def test_blocked_call_exits_4_with_message(self):
        with self.reader():
            code, err = self.scan()
        self.assertEqual(code, 4, err)
        self.assertIn(f"error: socket.getaddrinfo from {__name__} {EXIT_4}\n", err)
        self.assertNotIn("--model off", err)
        self.assertEqual(self.tree(), [])

    @requires_numpy
    def test_blocked_call_inside_scoring_exits_4(self):
        srv = self.listener()

        def score(clf, chunks):
            with socket.socket() as sock:  # no create_connection(): it would do a DNS lookup first
                sock.connect(srv.getsockname())
        with mock.patch.object(classifier.Classifier, "score", score):
            code, err = self.scan(model=True)
        self.assertEqual(code, 4, err)
        self.assertIn(f"error: socket.connect from {__name__} {EXIT_4} {MODEL_OFF}\n", err)
        self.assertEqual(self.tree(), [])
        with self.assertRaises(BlockingIOError):
            srv.accept()

    def test_swallowed_block_still_exits_4(self):
        with self.reader(swallow=True):
            code, err = self.scan("--forensic")
        self.assertEqual(code, 4, err)
        self.assertIn(f"error: socket.getaddrinfo from {__name__} {EXIT_4}", err)
        self.assertNotIn("wrote ", err)
        self.assertEqual(self.tree(), [])  # no report, no temp file

    def test_swallowed_block_wins_over_a_later_error(self):
        """Code drops the Blocked, then the scan stops on another error: still exit 4, the last line."""
        for raised, other in ((InputError("conversations.json not found"), 2), (TypeError("x"), 1)):
            with self.subTest(other=other):
                def read(path):
                    try:
                        lookup()
                    except BaseException:
                        pass
                    raise raised
                with mock.patch.object(claude_export, "read", read):
                    code, err = self.scan()
                self.assertEqual(code, 4, err)
                self.assertTrue(err.endswith(f"error: socket.getaddrinfo from {__name__} {EXIT_4}\n"), err)
                self.assertEqual(self.tree(), [])

    def test_swallowed_block_wins_over_system_exit(self):
        class Stop(BaseException):
            pass
        for raised in (SystemExit(3), Stop()):
            with self.subTest(type(raised).__name__):
                def read(path):
                    try:
                        lookup()
                    except BaseException:
                        pass
                    raise raised
                with mock.patch.object(claude_export, "read", read):
                    code, err = self.scan()
                self.assertEqual(code, 4, err)
                self.assertTrue(err.endswith(f"error: socket.getaddrinfo from {__name__} {EXIT_4}\n"), err)

    def test_unwritable_report_is_not_exit_4(self):
        with mock.patch("agenscan.report.os.replace", side_effect=PermissionError(13, "Permission denied")):
            code, err = self.scan()
        self.assertEqual(code, 2, err)
        self.assertIn(f"error: cannot write {os.path.join(self.out, 'findings.json')}: Permission denied", err)
        self.assertNotIn("blocked", err)
        self.assertIsNone(egress.tripped)
        self.assertEqual(self.tree(), [])

    def test_tripped_does_not_leak_to_next_scan(self):
        with self.reader():
            code, err = self.scan()
        self.assertEqual(code, 4, err)
        self.assertEqual(self.no_input(), 2)  # stops before the guard: not exit 4
        code, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertIn("report.html", self.tree())
        self.assertNotIn("blocked", err)

    def no_input(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = main(["scan", "--out", self.out])
        self.assertNotIn("blocked", err.getvalue())
        return code

    def test_exit_4_copy_depends_on_load(self):
        with self.subTest("rules only"):
            with self.reader():
                code, err = self.scan()
            self.assertEqual(code, 4, err)
            self.assertIn(EXIT_4, err)
            self.assertNotIn("--model off", err)
        with self.subTest("default, model not installed: the scan stops before it reads"):
            def not_installed(model_dir):
                raise classifier.ModelNotInstalled("not installed")
            args = ["scan", "--claude-export", fx.claude_export(self.tmp.name), "--out", self.out]
            with self.reader(), mock.patch.object(classifier, "load", not_installed), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                code = main(args)
            self.assertEqual(code, 2, err.getvalue())
            self.assertIn("error: the local model is not installed", err.getvalue())
            self.assertNotIn(EXIT_4, err.getvalue())
        with self.subTest("inside load(): the numpy import"):
            with mock.patch.object(classifier, "_import_numpy", lookup):
                code, err = self.scan(model=True)
            self.assertEqual(code, 4, err)
            self.assertIn(f"error: socket.getaddrinfo from {__name__} {EXIT_4} {MODEL_OFF}\n", err)
            self.assertNotIn("local model: agenscan-model", err)  # it never loaded
        with self.subTest("after the model loaded"):
            if not RUN_MODEL:
                self.skipTest("numpy is not installed")

            def score(clf, chunks):
                lookup()
            with mock.patch.object(classifier.Classifier, "score", score):
                code, err = self.scan(model=True)
            self.assertEqual(code, 4, err)
            self.assertIn(f"{EXIT_4} {MODEL_OFF}", err)

    def test_rules_only_scan_under_guard(self):
        seen, real_read, real_write = [], claude_export.read, report.write_all

        def read(path):
            seen.append(("read", egress.active()))
            return real_read(path)

        def write_all(pairs, **kw):
            seen.append(("write", egress.active(), kw.get("before_rename") is egress.check))
            return real_write(pairs, **kw)
        with mock.patch.object(claude_export, "read", read), \
                mock.patch("agenscan.__main__.report.write_all", write_all):
            code, err = self.scan()
        self.assertEqual(code, 0, err)
        self.assertEqual(seen, [("read", True), ("write", True, True)])
        self.assertEqual(self.tree(), ["findings.json", "report.html", "report.md"])
        self.assertFalse(egress.active())
        self.assertIsNone(egress.tripped)

    @requires_numpy
    def test_full_model_scan_under_guard(self):
        seen, real = [], classifier.Classifier.score

        def score(clf, chunks):
            seen.append(egress.active())
            return real(clf, chunks)
        with mock.patch.object(classifier.Classifier, "score", score):
            code, err = self.scan(model=True)
        self.assertEqual(code, 0, err)
        self.assertIn("local model: agenscan-model", err)
        self.assertTrue(seen and all(seen), seen)
        with open(os.path.join(self.out, "findings.json"), encoding="utf-8") as fh:
            self.assertIn("model:strategy_mna", {f["rule_id"] for f in json.load(fh)["findings"]})
        self.assertIsNone(egress.tripped)

    @requires_numpy
    def test_scan_import_graph_has_no_network_module(self):
        """A fresh process: the scan imports none of the network modules (numpy and the model included)."""
        folder = self.fixture_model()
        after = (f"bad = [n for n in {FORBIDDEN!r} if n in sys.modules]\n"
                 "print('forbidden:', bad)\n"
                 "from agenscan import egress\n"
                 "print('tripped:', egress.tripped)\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("AGEN_SCAN_", "PYTHON"))}
        env["PYTHONPATH"] = str(ROOT)  # tests/ only: agenscan comes from the clone or the installed wheel
        for mode in (["--model-dir", folder], ["--model", "off"]):
            with self.subTest(mode[0]):
                out = os.path.join(self.tmp.name, "sub" + mode[0])
                cmd = mfx.stub_main_cmd(folder, ["scan", "--claude-export", fx.claude_export(self.tmp.name),
                                                 "--out", out, *mode], after=after)
                proc = subprocess.run(cmd, cwd=self.tmp.name, env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                if mode[0] == "--model-dir":
                    self.assertIn("local model: agenscan-model 0.0.0rc0", proc.stderr)
                self.assertIn("forbidden: []", proc.stdout)
                self.assertIn("tripped: None", proc.stdout)

    def test_fetch_commands_are_not_guarded(self):
        with egress.guard():  # the hook is in this process
            pass
        srv, seen = self.listener(), []

        def connect(*a, **k):
            seen.append(egress.active())
            socket.create_connection(srv.getsockname(), timeout=5).close()  # loopback only
        from agenscan import claude_api, export_fetch
        os.environ[claude_api.KEY_ENV] = "test-key"
        with mock.patch.object(claude_api, "fetch",
                               lambda *a, **k: connect() or {"notes": [], "chats": 0, "sessions": 0, "requests": 0}), \
                mock.patch.object(export_fetch, "fetch", lambda *a, **k: connect() or {"failed": []}), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            codes = [main(["fetch-claude", "--out", os.path.join(self.tmp.name, "dump")]),
                     main(["fetch-export", os.path.join(self.tmp.name, "manifest.json"), "--out", self.out])]
        self.assertEqual(codes, [0, 0])
        self.assertEqual(seen, [False, False])
        self.assertIsNone(egress.tripped)


if __name__ == "__main__":
    unittest.main()
