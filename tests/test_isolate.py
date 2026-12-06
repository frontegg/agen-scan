import contextlib
import io
import os
import sys
import unittest
from unittest import mock

from agenscan import __main__ as cli

HEADER = ("Inter-|   Receive                            |  Transmit\n"
          " face |bytes    packets errs drop fifo frame compressed multicast|bytes packets\n")
LO = "    lo:       0       0    0    0    0     0          0         0        0       0\n"
ETH = "  eth0:     100       1    0    0    0     0          0         0      100       1\n"
ARGV = ["scan", "--claude-export", "x", "--isolate", "--out", "o"]
OK = mock.Mock(returncode=0)


def run_main(platform, which, run, env=None):
    err = io.StringIO()
    clean = {k: v for k, v in os.environ.items() if k != cli.ISOLATED_ENV}
    with mock.patch.object(sys, "platform", platform), \
            mock.patch("shutil.which", side_effect=lambda n: which.get(n)), \
            mock.patch("subprocess.run", run), \
            mock.patch.dict(os.environ, {**clean, **(env or {})}, clear=True), \
            contextlib.redirect_stderr(err):
        return cli.main(list(ARGV)), err.getvalue()


class IsolateTest(unittest.TestCase):
    def test_isolate_command_line_per_platform(self):
        for platform, tool, prefix in (
                ("linux", "unshare", ["unshare", "-rn"]),
                ("darwin", "sandbox-exec", ["sandbox-exec", "-p", cli.MAC_PROFILE])):
            run = mock.Mock(side_effect=[OK, mock.Mock(returncode=4)])
            code, _ = run_main(platform, {tool: "/bin/" + tool}, run)
            self.assertEqual(code, 4)  # the child's exit code passes through
            probe, real = run.call_args_list
            self.assertEqual(probe.args[0][:len(prefix)], prefix)
            self.assertEqual(real.args[0], [*prefix, sys.executable, "-m", "agenscan", *ARGV])
            self.assertEqual(real.kwargs["env"][cli.ISOLATED_ENV], str(os.getpid()))
            self.assertNotIn("stdout", real.kwargs)  # output is not captured
        self.assertEqual(cli.MAC_PROFILE, "(version 1)(allow default)(deny network*)")

    def test_isolate_unavailable_exits_2(self):
        msg = "error: --isolate is not available on this system. Use airplane mode.\n"
        cases = [("win32", {"unshare": "/x"}), ("linux", {}), ("darwin", {})]
        for platform, which in cases:
            run = mock.Mock()
            code, err = run_main(platform, which, run)
            self.assertEqual((code, err), (2, msg))
            run.assert_not_called()

    def test_isolate_tool_fails_at_run_time_exits_2(self):
        run = mock.Mock(return_value=mock.Mock(returncode=1))  # unshare: user namespaces disabled
        code, err = run_main("linux", {"unshare": "/bin/unshare"}, run)
        self.assertEqual(code, 2)
        self.assertIn("--isolate is not available", err)
        self.assertEqual(run.call_count, 1)  # the scan did not start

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
            run = mock.Mock(side_effect=[OK, mock.Mock(returncode=0)])
            code, _ = run_main("linux", {"unshare": "/bin/unshare"}, run, env={cli.ISOLATED_ENV: value})
            self.assertEqual(code, 0)
            self.assertEqual(run.call_count, 2)  # it isolated as normal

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

    def test_child_killed_by_signal(self):
        run = mock.Mock(side_effect=[OK, mock.Mock(returncode=-9)])
        code, _ = run_main("linux", {"unshare": "/bin/unshare"}, run)
        self.assertEqual(code, 137)

    def test_ctrl_c_during_probe(self):
        run = mock.Mock(side_effect=KeyboardInterrupt)
        code, err = run_main("linux", {"unshare": "/bin/unshare"}, run)
        self.assertEqual(code, 130)
        self.assertEqual(err, "interrupted: the report is not complete. Run the scan again.\n")
        self.assertEqual(run.call_count, 1)


@unittest.skipUnless(os.environ.get("AGEN_SCAN_ISOLATE_SMOKE") == "1", "set AGEN_SCAN_ISOLATE_SMOKE=1 to run")
class RealIsolationTest(unittest.TestCase):
    """The real tool, no mocks. CI sets the variable on Linux and macOS."""

    def setUp(self):
        import socket
        import subprocess
        import tempfile
        from tests import fixtures as fx
        self.subprocess = subprocess
        self.prefix = cli._isolation_prefix()
        if self.prefix is None:
            self.skipTest(f"no isolation tool on {sys.platform}")
        probe = subprocess.run([*self.prefix, sys.executable, "-c", "pass"], capture_output=True, text=True)
        if probe.returncode != 0:  # for example, user namespaces are off on this runner
            self.skipTest(f"{self.prefix[0]} does not work here: {probe.stderr.strip()[:200]}")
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
