import contextlib
import io
import os
import sys
import unittest
import subprocess
import tempfile
from unittest import mock

import agenscan
from agenscan import __main__ as cli

HEADER = ("Inter-|   Receive                            |  Transmit\n"
          " face |bytes    packets errs drop fifo frame compressed multicast|bytes packets\n")
LO = "    lo:       0       0    0    0    0     0          0         0        0       0\n"
ETH = "  eth0:     100       1    0    0    0     0          0         0      100       1\n"
ARGV = ["scan", "--claude-export", "x", "--isolate", "--out", "o"]
OK = mock.Mock(returncode=0)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(agenscan.__file__)))


def child(*codes):
    """A Popen mock whose process `wait()` returns, or raises, each item of `codes` in turn."""
    return mock.Mock(return_value=mock.Mock(wait=mock.Mock(side_effect=list(codes))))


def require_isolation(case, prefix=None, run=None) -> list:
    """The isolation prefix after a probe run. A missing tool or a failing probe fails `case` when
    AGEN_SCAN_ISOLATE_SMOKE=1 (CI must prove isolation), and skips it otherwise."""
    tool = (prefix or cli._isolation_prefix)()
    reason = None
    if tool is None:
        reason = f"no isolation tool on {sys.platform}"
    else:
        probe = (run or subprocess.run)([*tool, sys.executable, "-c", "pass"], capture_output=True, text=True)
        if probe.returncode != 0:  # for example, user namespaces are off on this runner
            reason = f"{tool[0]} does not work here: {probe.stderr.strip()[:200]}"
    if reason:
        if os.environ.get("AGEN_SCAN_ISOLATE_SMOKE") == "1":
            case.fail(reason)
        case.skipTest(reason)
    return tool


def run_main(platform, which, run, env=None, popen=None):
    err = io.StringIO()
    clean = {k: v for k, v in os.environ.items() if k not in (cli.ISOLATED_ENV, "PYTHONPATH")}
    with mock.patch.object(sys, "platform", platform), \
            mock.patch("shutil.which", side_effect=lambda n: which.get(n)), \
            mock.patch("subprocess.run", run), \
            mock.patch("subprocess.Popen", popen or child(0)), \
            mock.patch.dict(os.environ, {**clean, **(env or {})}, clear=True), \
            contextlib.redirect_stderr(err):
        return cli.main(list(ARGV)), err.getvalue()


class IsolateTest(unittest.TestCase):
    def test_isolate_command_line_per_platform(self):
        for platform, tool, prefix in (
                ("linux", "unshare", ["unshare", "-rn"]),
                ("darwin", "sandbox-exec", ["sandbox-exec", "-p", cli.MAC_PROFILE])):
            run, popen = mock.Mock(return_value=OK), child(4)
            code, _ = run_main(platform, {tool: "/bin/" + tool}, run, popen=popen)
            self.assertEqual(code, 4)  # the child's exit code passes through
            (probe,), (real,) = run.call_args_list, popen.call_args_list
            self.assertEqual(probe.args[0][:len(prefix)], prefix)
            # -P: the cwd is not on sys.path, so a folder named agenscan there is not imported
            self.assertEqual(real.args[0], [*prefix, sys.executable, "-P", "-m", "agenscan", *ARGV])
            self.assertEqual(real.kwargs["env"][cli.ISOLATED_ENV], str(os.getpid()))
            self.assertEqual(real.kwargs["env"]["PYTHONPATH"], ROOT)
            self.assertNotIn("stdout", real.kwargs)  # output is not captured
        self.assertEqual(cli.MAC_PROFILE, "(version 1)(allow default)(deny network*)")

    def test_child_imports_the_running_package_not_the_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "agenscan"))
            open(os.path.join(tmp, "agenscan", "__init__.py"), "w").close()
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                for before, after in ((None, ROOT), ("/x" + os.pathsep + "/y", ROOT + os.pathsep + "/x" + os.pathsep + "/y")):
                    popen = child(0)
                    env = {} if before is None else {"PYTHONPATH": before}
                    code, _ = run_main("linux", {"unshare": "/bin/unshare"}, mock.Mock(return_value=OK), env, popen)
                    self.assertEqual(code, 0)
                    (real,) = popen.call_args_list
                    self.assertIn("-P", real.args[0])
                    self.assertEqual(real.kwargs["env"]["PYTHONPATH"], after)
                    self.assertNotEqual(os.path.realpath(ROOT), os.path.realpath(tmp))
            finally:
                os.chdir(cwd)

    def test_real_child_ignores_a_decoy_package_in_the_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "agenscan"))
            open(os.path.join(tmp, "agenscan", "__init__.py"), "w").close()
            with open(os.path.join(tmp, "agenscan", "__main__.py"), "w") as fh:
                fh.write("print('decoy')\n")
            env = {**os.environ, "PYTHONPATH": ROOT}
            env.pop(cli.ISOLATED_ENV, None)
            run = [sys.executable, "-m", "agenscan", "--version"]
            plain = subprocess.run(run, cwd=tmp, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(plain.stdout.strip(), "decoy")  # without -P the cwd wins
            safe = subprocess.run([sys.executable, "-P", *run[1:]], cwd=tmp, env=env, capture_output=True,
                                  text=True, timeout=60)
            self.assertEqual(safe.returncode, 0, safe.stderr)
            self.assertIn(agenscan.__version__, safe.stdout)
            self.assertNotIn("decoy", safe.stdout)

    def test_ctrl_c_waits_for_the_child(self):
        popen = child(KeyboardInterrupt, 130)
        code, err = run_main("linux", {"unshare": "/bin/unshare"}, mock.Mock(return_value=OK), popen=popen)
        self.assertEqual(code, 130)
        self.assertEqual(err, "interrupted: the report is not complete. Run the scan again.\n")
        self.assertEqual(popen.return_value.wait.call_count, 2)  # it waited again: the child cleans up its temp files

    def test_second_ctrl_c_stops_the_wait(self):
        popen = child(KeyboardInterrupt, KeyboardInterrupt)
        code, err = run_main("linux", {"unshare": "/bin/unshare"}, mock.Mock(return_value=OK), popen=popen)
        self.assertEqual(code, 130)
        self.assertEqual(err, "interrupted: the report is not complete. Run the scan again.\n")

    def test_child_start_failure_exits_2(self):
        popen = mock.Mock(side_effect=OSError("no such file"))
        code, err = run_main("linux", {"unshare": "/bin/unshare"}, mock.Mock(return_value=OK), popen=popen)
        self.assertEqual((code, err), (2, cli.UNAVAILABLE + "\n"))

    def test_isolate_unavailable_exits_2(self):
        msg = "error: --isolate is not available on this system. Use airplane mode.\n"
        cases = [("win32", {"unshare": "/x"}), ("linux", {}), ("darwin", {})]
        for platform, which in cases:
            run, popen = mock.Mock(), child(0)
            code, err = run_main(platform, which, run, popen=popen)
            self.assertEqual((code, err), (2, msg))
            run.assert_not_called()
            popen.assert_not_called()

    def test_isolate_tool_fails_at_run_time_exits_2(self):
        run, popen = mock.Mock(return_value=mock.Mock(returncode=1)), child(0)  # unshare: user namespaces disabled
        code, err = run_main("linux", {"unshare": "/bin/unshare"}, run, popen=popen)
        self.assertEqual(code, 2)
        self.assertIn("--isolate is not available", err)
        self.assertEqual(run.call_count, 1)
        popen.assert_not_called()  # the scan did not start

    def test_child_does_not_run_again(self):
        run = mock.Mock()
        with mock.patch.object(cli, "_scan", return_value=7) as scan, \
                mock.patch("builtins.open", mock.mock_open(read_data=HEADER + LO)):
            code, _ = run_main("linux", {"unshare": "/bin/unshare"}, run, env={cli.ISOLATED_ENV: str(os.getppid())})
        run.assert_not_called()
        scan.assert_called_once()  # it runs the scan itself, under its own guard
        self.assertEqual(code, 7)

    def test_stale_marker_is_ignored(self):
        for value in ("1", "", "abc", str(os.getpid())):  # own pid is not the parent pid
            run, popen = mock.Mock(return_value=OK), child(0)
            code, _ = run_main("linux", {"unshare": "/bin/unshare"}, run, env={cli.ISOLATED_ENV: value}, popen=popen)
            self.assertEqual(code, 0)
            self.assertEqual((run.call_count, popen.call_count), (1, 1))  # it isolated as normal

    def test_child_with_network_interfaces_exits_2(self):
        run = mock.Mock()
        bad = (mock.mock_open(read_data=HEADER + LO + ETH), mock.Mock(side_effect=OSError("no file")),
               mock.mock_open(read_data=HEADER))  # extra interface, unreadable, no interface
        for opener in bad:
            with mock.patch.object(cli, "_scan") as scan, mock.patch("builtins.open", opener):
                code, err = run_main("linux", {}, run, env={cli.ISOLATED_ENV: str(os.getppid())})
            self.assertEqual((code, err), (2, cli.UNAVAILABLE + "\n"))
            scan.assert_not_called()
        run.assert_not_called()

    def test_site_packages_root_is_not_put_on_pythonpath(self):
        for before in (None, "/x"):
            env = {} if before is None else {"PYTHONPATH": before}
            popen = child(0)
            with mock.patch("site.getsitepackages", return_value=[ROOT + os.sep]), \
                    mock.patch("site.getusersitepackages", return_value="/nowhere"):
                code, _ = run_main("linux", {"unshare": "/bin/unshare"}, mock.Mock(return_value=OK), env, popen)
            self.assertEqual(code, 0)
            (real,) = popen.call_args_list
            self.assertEqual(real.kwargs["env"].get("PYTHONPATH"), before)  # unchanged: site-packages is on sys.path
        popen = child(0)
        with mock.patch("site.getsitepackages", return_value=["/usr/lib/python3/dist-packages"]), \
                mock.patch("site.getusersitepackages", return_value=ROOT):
            run_main("linux", {"unshare": "/bin/unshare"}, mock.Mock(return_value=OK), None, popen)
        self.assertEqual(popen.call_args_list[0].kwargs["env"].get("PYTHONPATH"), None)  # user site counts too
        popen = child(0)
        with mock.patch("site.getsitepackages", return_value=["/usr/lib/python3/dist-packages"]), \
                mock.patch("site.getusersitepackages", return_value="/nowhere"):
            run_main("linux", {"unshare": "/bin/unshare"}, mock.Mock(return_value=OK), {"PYTHONPATH": "/x"}, popen)
        self.assertEqual(popen.call_args_list[0].kwargs["env"]["PYTHONPATH"], ROOT + os.pathsep + "/x")  # a clone

    def test_child_killed_by_signal(self):
        code, _ = run_main("linux", {"unshare": "/bin/unshare"}, mock.Mock(return_value=OK), popen=child(-9))
        self.assertEqual(code, 137)

    def test_ctrl_c_during_probe(self):
        run, popen = mock.Mock(side_effect=KeyboardInterrupt), child(0)
        code, err = run_main("linux", {"unshare": "/bin/unshare"}, run, popen=popen)
        self.assertEqual(code, 130)
        self.assertEqual(err, "interrupted: the report is not complete. Run the scan again.\n")
        self.assertEqual(run.call_count, 1)
        popen.assert_not_called()


class FakeSocket:
    """socket.socket for the macOS probe: `bind` and `connect` raise the given errors (None: they work)."""

    def __init__(self, bind=None, connect=None):
        self.bind_error, self.connect_error, self.made = bind, connect, []

    def __call__(self, *args, **kw):
        test = self
        test.made.append(args)

        class Sock:
            def settimeout(self, t):
                pass

            def bind(self, addr):
                if test.bind_error:
                    raise test.bind_error

            def listen(self, n):
                pass

            def getsockname(self):
                return ("127.0.0.1", 40000)

            def connect(self, addr):
                if test.connect_error:
                    raise test.connect_error

            def close(self):
                pass
        return Sock()


class IsolationProofTest(unittest.TestCase):
    """_isolated_ok() proves isolation itself on every platform: the marker alone is not proof."""

    def ok(self, platform, sock=None):
        with mock.patch.object(sys, "platform", platform), mock.patch("socket.socket", sock or FakeSocket()):
            return cli._isolated_ok()

    def test_macos_needs_the_sandbox_to_refuse_a_loopback_connection(self):
        eperm = PermissionError(1, "Operation not permitted")
        self.assertTrue(self.ok("darwin", FakeSocket(bind=eperm)))
        self.assertTrue(self.ok("darwin", FakeSocket(connect=eperm)))
        self.assertFalse(self.ok("darwin", FakeSocket()))                               # it connected
        self.assertFalse(self.ok("darwin", FakeSocket(connect=ConnectionRefusedError(61, "refused"))))
        self.assertFalse(self.ok("darwin", FakeSocket(connect=TimeoutError())))
        self.assertFalse(self.ok("darwin", FakeSocket(bind=OSError(48, "in use"))))

    def test_other_platforms_are_never_isolated(self):
        for platform in ("win32", "freebsd14", "cygwin"):
            sock = FakeSocket(bind=PermissionError(1, "x"))
            self.assertFalse(self.ok(platform, sock), platform)
            self.assertEqual(sock.made, [])

    def test_hand_set_marker_does_not_skip_the_check(self):
        for platform in ("darwin", "win32"):
            with mock.patch.object(cli, "_scan") as scan, mock.patch("socket.socket", FakeSocket()):
                code, err = run_main(platform, {}, mock.Mock(), env={cli.ISOLATED_ENV: str(os.getppid())})
            self.assertEqual((code, err), (2, cli.UNAVAILABLE + "\n"), platform)
            scan.assert_not_called()

    def test_real_child_with_a_forged_marker_refuses_the_scan(self):
        if sys.platform.startswith("linux"):
            with open("/proc/self/net/dev", encoding="ascii") as f:
                if {l.partition(":")[0].strip() for l in f.read().splitlines()[2:] if l.strip()} == {"lo"}:
                    self.skipTest("this process has no network: the forged marker would be true here")
        with tempfile.TemporaryDirectory() as tmp:
            from tests import fixtures as fx
            out = os.path.join(tmp, "report")
            env = {**os.environ, cli.ISOLATED_ENV: str(os.getpid())}  # the child's parent pid: the marker matches
            r = subprocess.run([sys.executable, "-m", "agenscan", "scan", "--isolate", "--model", "off",
                                "--claude-export", fx.claude_export(tmp), "--out", out],
                               capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn(cli.UNAVAILABLE, r.stderr)
            self.assertFalse(os.path.exists(os.path.join(out, "report.html")))


class SmokeRuleTest(unittest.TestCase):
    """require_isolation: with AGEN_SCAN_ISOLATE_SMOKE=1 a missing tool or a failing probe fails; else it skips."""

    def outcome(self, smoke, prefix, probe_code):
        class Case(unittest.TestCase):
            def test_it(self):
                require_isolation(self, prefix=lambda: prefix,
                                  run=lambda *a, **k: mock.Mock(returncode=probe_code, stderr="no userns"))
        result = unittest.TestResult()
        env = {"AGEN_SCAN_ISOLATE_SMOKE": "1"} if smoke else {}
        with mock.patch.dict(os.environ, env, clear=False):
            if not smoke:
                os.environ.pop("AGEN_SCAN_ISOLATE_SMOKE", None)
            Case("test_it").run(result)
        if result.failures:
            return "fail", result.failures[0][1]
        return ("skip", result.skipped[0][1]) if result.skipped else ("pass", "")

    def test_smoke_fails_without_a_working_tool(self):
        for prefix, probe in ((None, 0), (["unshare", "-rn"], 1)):
            with self.subTest(prefix=prefix):
                kind, reason = self.outcome(True, prefix, probe)
                self.assertEqual(kind, "fail")
                self.assertIn("no isolation tool" if prefix is None else "unshare does not work here", reason)
                self.assertEqual(self.outcome(False, prefix, probe)[0], "skip")
        self.assertEqual(self.outcome(True, ["unshare", "-rn"], 0)[0], "pass")


MANIFEST = {"chats": 3, "sessions": 0, "requests": 5, "notes": []}
# `--fetch` and `--max` are argparse abbreviations of `--fetch-claude` and `--max-chats`.
FETCH_ARGV = ["scan", "--fetch=D", "--since-days", "30", "--isolate", "--no-sessions", "--max", "2",
              "--model", "off", "--out", "o"]


class FetchIsolateTest(unittest.TestCase):
    """`scan --isolate --fetch-claude DIR`: the parent fetches, then the isolated child scans DIR."""

    def run_main(self, which, run_results, fetch_result, argv=FETCH_ARGV, env=None, real_fetch_checks=False):
        """`main(argv)` with the exec mocked. `real_fetch_checks`: the real `_fetch_claude` runs its checks, and
        only `claude_api.fetch` (the download) is mocked; else `_fetch_claude` is mocked."""
        events = []
        self.child_env = None

        def run(cmd, **kwargs):
            events.append(("run", cmd))
            return run_results.pop(0)

        def popen(cmd, **kwargs):
            events.append(("child", cmd))
            self.child_env = kwargs["env"]
            return mock.Mock(wait=mock.Mock(return_value=run_results.pop(0).returncode))

        def fetch(out, since_days, max_chats, sessions, error_code, base_url=None):
            events.append(("fetch", (out, since_days, max_chats, sessions, error_code)))
            return fetch_result

        def download(*args, **kwargs):
            events.append(("fetch", args[1]))
            return fetch_result

        err = io.StringIO()
        clean = {k: v for k, v in os.environ.items() if k != cli.ISOLATED_ENV and k not in cli.FETCH_ENV}
        fetch_patch = (mock.patch("agenscan.claude_api.fetch", side_effect=download) if real_fetch_checks
                       else mock.patch.object(cli, "_fetch_claude", side_effect=fetch))
        with mock.patch.object(sys, "platform", "linux"), \
                mock.patch("shutil.which", side_effect=lambda n: which.get(n)), \
                mock.patch("subprocess.run", side_effect=run), \
                mock.patch("subprocess.Popen", side_effect=popen), fetch_patch, \
                mock.patch.object(cli, "_guarded_scan", side_effect=AssertionError("the parent scanned")), \
                mock.patch.dict(os.environ, {**clean, **(env or {})}, clear=True), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(list(argv))
        return code, err.getvalue(), events

    def test_child_env_has_no_fetch_variables(self):
        """The isolated scan never fetches: the key and the API base URL are not in its environment."""
        env = {"ANTHROPIC_COMPLIANCE_ACCESS_KEY": "sk-test", "AGEN_SCAN_API_BASE": "http://127.0.0.1:9", "KEEP": "1"}
        for argv, fetch in ((FETCH_ARGV, MANIFEST), (ARGV, None)):  # with and without --fetch-claude
            with self.subTest(argv=argv[1]):
                code, err, _ = self.run_main({"unshare": "/bin/unshare"}, [OK, mock.Mock(returncode=0)], fetch,
                                             argv=argv, env=env)
                self.assertEqual(code, 0, err)
                self.assertEqual(self.child_env["KEEP"], "1")
                self.assertEqual(self.child_env[cli.ISOLATED_ENV], str(os.getpid()))
                self.assertFalse(set(cli.FETCH_ENV) & set(self.child_env))

    def test_fetch_env_names_the_key_variable(self):
        from agenscan import claude_api
        self.assertEqual(cli.FETCH_ENV[0], claude_api.KEY_ENV)

    def test_fetch_only_options_match_the_parser(self):
        """A new option in the fetch group must be in FETCH_ONLY_OPTIONS, or the child argv would keep it."""
        group = cli._parser().scan_parser.fetch_group
        found = {opt: action.nargs != 0 for action in group._group_actions for opt in action.option_strings}
        self.assertEqual(found, cli.FETCH_ONLY_OPTIONS)
        self.assertLessEqual(set(cli.FETCH_OPTIONS), set(found))

    def test_checks_stop_before_the_fetch_and_the_child(self):
        """A negative limit, a folder that is not empty and a missing key: exit 2, no download, no child."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            used = os.path.join(tmp, "used")
            os.makedirs(used)
            open(os.path.join(used, "manifest.json"), "w").close()
            new = os.path.join(tmp, "new")
            key = {"ANTHROPIC_COMPLIANCE_ACCESS_KEY": "sk-test"}
            cases = (
                (["--fetch-claude", new, "--since-days", "-5"], key, "error: --since-days must be 1 or more."),
                (["--fetch-claude", used], key, f"error: {used} is not empty."),
                (["--fetch-claude", new], {}, "error: set ANTHROPIC_COMPLIANCE_ACCESS_KEY."),
            )
            for extra, env, message in cases:
                with self.subTest(message=message):
                    argv = ["scan", "--isolate", *extra, "--model", "off", "--out", os.path.join(tmp, "report")]
                    code, err, events = self.run_main({"unshare": "/bin/unshare"}, [OK], MANIFEST, argv=argv,
                                                      env=env, real_fetch_checks=True)
                    self.assertEqual(code, 2, err)
                    self.assertIn(message, err)
                    self.assertEqual([kind for kind, _ in events], ["run"])  # the probe only
            self.assertFalse(os.path.exists(new))

    def test_parent_fetches_then_runs_the_child_with_the_dump(self):
        code, err, events = self.run_main({"unshare": "/bin/unshare"}, [OK, mock.Mock(returncode=0)], MANIFEST)
        self.assertEqual(code, 0, err)
        self.assertEqual([kind for kind, _ in events], ["run", "fetch", "child"])  # probe, fetch, child
        self.assertEqual(events[1][1], ("D", 30, 2, False, 2))
        self.assertEqual(events[2][1], ["unshare", "-rn", sys.executable, "-P", "-m", "agenscan", "scan", "--isolate",
                                        "--model", "off", "--out", "o", "--claude-api-dump=D"])
        self.assertIn("fetched 3 chats into D", err)

    def test_isolation_not_available_fetches_nothing(self):
        code, err, events = self.run_main({}, [], MANIFEST)
        self.assertEqual((code, err, events), (2, cli.UNAVAILABLE + "\n", []))
        code, err, events = self.run_main({"unshare": "/bin/unshare"}, [mock.Mock(returncode=1)], MANIFEST)
        self.assertEqual((code, [kind for kind, _ in events]), (2, ["run"]))  # the probe failed: no fetch
        self.assertIn("--isolate is not available", err)

    def test_fetch_error_runs_no_child(self):
        code, _, events = self.run_main({"unshare": "/bin/unshare"}, [OK], 2)
        self.assertEqual((code, [kind for kind, _ in events]), (2, ["run", "fetch"]))

    def test_child_failure_says_the_dump_stays(self):
        code, err, _ = self.run_main({"unshare": "/bin/unshare"}, [OK, mock.Mock(returncode=4)], MANIFEST)
        self.assertEqual(code, 4)
        self.assertIn("note: D stays and holds the fetched chats. Scan it again with --claude-api-dump D.", err)

    def test_child_argv_keeps_other_options(self):
        parser = cli._parser()
        argv = ["scan", "--claude-export", "a.zip", "--fetch-claude", "D", "--max-chats=4", "--forensic",
                "--since", "9", "--out", "o"]
        self.assertEqual(cli._child_argv(argv, parser.scan_parser, "D"),
                         ["scan", "--claude-export", "a.zip", "--forensic", "--out", "o", "--claude-api-dump=D"])

    def test_child_argv_keeps_a_dump_folder_that_starts_with_a_dash(self):
        parser = cli._parser()
        child = cli._child_argv(["scan", "--fetch-claude=-dump", "--out", "o"], parser.scan_parser, "-dump")
        self.assertEqual(child, ["scan", "--out", "o", "--claude-api-dump=-dump"])
        self.assertEqual(parser.parse_args(child).claude_api_dump, ["-dump"])


@unittest.skipUnless(os.environ.get("AGEN_SCAN_ISOLATE_SMOKE") == "1", "set AGEN_SCAN_ISOLATE_SMOKE=1 to run")
class RealIsolationTest(unittest.TestCase):
    """The real tool, no mocks. CI sets the variable on Linux and macOS."""

    def setUp(self):
        import socket
        import subprocess
        import tempfile
        from tests import fixtures as fx
        self.subprocess = subprocess
        self.prefix = require_isolation(self)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name
        self.export = fx.claude_export(self.tmp)
        self.server = socket.socket()
        self.addCleanup(self.server.close)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)

    def test_scan_runs_isolated(self):
        out = os.path.join(self.tmp, "report")
        env = {k: v for k, v in os.environ.items() if k != cli.ISOLATED_ENV}
        r = self.subprocess.run([sys.executable, "-m", "agenscan", "scan", "--isolate", "--model", "off",
                                 "--claude-export", self.export, "--out", out],
                                capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(os.path.join(out, "report.html")))

    def test_loopback_connect_fails(self):
        port = self.server.getsockname()[1]
        code = ("import socket,sys\ns=socket.socket()\ns.settimeout(5)\n"
                f"try: s.connect(('127.0.0.1',{port}))\nexcept OSError: sys.exit(0)\nsys.exit(1)\n")
        r = self.subprocess.run([*self.prefix, sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, "the connect to a host listener worked under isolation")

    def test_fetch_then_isolated_scan(self):
        """`--isolate --fetch-claude`: the parent fetches from a loopback mock, then the isolated child scans."""
        import json
        import threading
        from collections import Counter
        from tests import synthetic
        world = synthetic.make_world(seed=21, size=12)
        dump, out = os.path.join(self.tmp, "claude-api"), os.path.join(self.tmp, "fetch-report")
        argv = ["scan", "--isolate", "--fetch-claude", dump, "--model", "off", "--out", out]
        env = {k: v for k, v in os.environ.items() if k not in (cli.ISOLATED_ENV, "AGEN_SCAN_DEBUG")}
        # Proof from inside the isolated scan: a sitecustomize writes, only in a process that has the marker,
        # whether the marker is bound to its parent and which fetch variables it got.
        site, marker = os.path.join(self.tmp, "site"), os.path.join(self.tmp, "child.json")
        os.makedirs(site)
        with open(os.path.join(site, "sitecustomize.py"), "w", encoding="utf-8") as fh:
            fh.write("import json, os\n"
                     f"if os.environ.get({cli.ISOLATED_ENV!r}):\n"
                     f"    with open({marker!r}, 'w') as fh:\n"
                     f"        json.dump({{'pid_bound': os.environ[{cli.ISOLATED_ENV!r}] == str(os.getppid()),\n"
                     f"                   'fetch_env': sorted(set({list(cli.FETCH_ENV)!r}) & set(os.environ))}}, fh)\n")
        env["PYTHONPATH"] = os.pathsep.join(p for p in (site, env.get("PYTHONPATH", "")) if p)
        lines, at_fetch = [], None
        with synthetic.MockClaudeApi(world) as api:
            env.update({"ANTHROPIC_COMPLIANCE_ACCESS_KEY": world.api_key, "AGEN_SCAN_API_BASE": api.base_url})
            proc = self.subprocess.Popen([sys.executable, "-m", "agenscan", *argv], env=env, text=True,
                                         stdout=self.subprocess.DEVNULL, stderr=self.subprocess.PIPE)
            timer = threading.Timer(300, proc.kill)
            timer.start()
            try:
                for line in proc.stderr:
                    lines.append(line)
                    if line.startswith("fetched ") and " chats into " in line:
                        at_fetch = api.requests
                code = proc.wait()
            finally:
                timer.cancel()
                proc.stderr.close()
            final = api.requests
        stderr = "".join(lines)
        self.assertEqual(code, 0, stderr)
        self.assertIn(f"fetched {len(world.conversations)} chats into {dump}\n", lines)
        self.assertEqual(at_fetch, final, "a request reached the mock after the fetch")
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            found = Counter((f["category"], f["rule_id"]) for f in json.load(fh)["findings"] if f["detector"] == "rule")
        self.assertEqual(set(found), world.expected)
        self.assertEqual(found, world.plants)
        self.assertTrue(os.path.exists(os.path.join(out, "report.html")))
        self.assertEqual(os.stat(dump).st_mode & 0o777, 0o700)
        with open(marker, encoding="utf-8") as fh:  # the scan ran in the isolated child, without the key
            self.assertEqual(json.load(fh), {"pid_bound": True, "fetch_env": []})
