"""No egress during a scan (design §4.6): an audit hook that blocks network and process calls.

The hook is added once per process, on the first `guard()`, and acts only while a `guard()` block is
active, so tests and the fetch commands are not affected. A self-test event proves that the hook was
added: another hook can refuse it, and then the guard does not start (GuardError).

`_posixsubprocess.fork_exec` raises no audit event (`multiprocessing` "spawn" on POSIX starts a child
with it), so while a guard is active it is replaced with a stub that blocks.

It stops accidental egress from Python code (agenscan, its readers, numpy's Python code). It is not a
barrier against malicious code in the process: `ctypes` calls, native code and code that runs at
interpreter start (`.pth`, `sitecustomize`) are outside it.
"""
from __future__ import annotations

import contextlib
import os
import sys
import sysconfig

BLOCKED_EVENTS = (
    "socket.connect", "socket.sendto", "socket.sendmsg", "socket.bind", "socket.getaddrinfo",
    "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo", "subprocess.Popen", "os.system",
    "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "os.startfile",
    "_winapi.CreateProcess",  # not in §4.6: multiprocessing on Windows starts its child with it
)
FORK_EXEC = "_posixsubprocess.fork_exec"  # no audit event: blocked by the stub
SELFTEST = "agenscan.egress.selftest"
_BLOCKED = frozenset(BLOCKED_EVENTS)
_WATCHED = _BLOCKED | {SELFTEST}
UNKNOWN = "<unknown>"

tripped: tuple[str, str, bool] | None = None  # (event, module, model_started) of the first block in this guard
model_started = False  # `_scan` sets it before classifier.load(): a block from then on names --model off
_depth = 0          # active guard blocks
_installed = False  # the hook is added and the self-test event reached it (a hook cannot be removed)
_selftest_seen = False
_stdlib: tuple[str, ...] = ()
_site: tuple[str, ...] = ()
_fork_exec = None   # the real _posixsubprocess.fork_exec while a guard is active


class Blocked(BaseException):
    """A blocked network or process call. A BaseException: `except Exception` and `except OSError` miss it."""

    def __init__(self, event: str, module: str):
        super().__init__(f"{event} from {module}")
        self.event = event
        self.module = module


class GuardError(Exception):
    """The guard cannot start: the hook was not added. The scan must not run without it."""


def _forms(path) -> list[str]:
    """The folder as given and with its links resolved, in the case rules of this OS."""
    if not path:
        return []
    return list({os.path.normcase(os.path.abspath(path)), os.path.normcase(os.path.realpath(path))})


def _under(path: str, roots) -> bool:
    return any(path == r or path.startswith(r.rstrip(os.sep) + os.sep) for r in roots)


def _module(frame) -> str:
    """The module of the first frame outside egress and outside the standard library (innermost first).

    A file under purelib or platlib (site-packages) is not standard library, also when that folder is inside
    the standard-library folder (Windows, some Linux builds). Frozen modules (`<frozen os>`) are standard library."""
    while frame is not None:
        name = frame.f_code.co_filename
        if name != _THIS and not name.startswith("<frozen "):
            path = os.path.normcase(name)
            if _under(path, _site) or not _under(path, _stdlib):
                spec = frame.f_globals.get("__spec__")  # `python -m agenscan` runs __main__.py as __main__
                return getattr(spec, "name", None) or frame.f_globals.get("__name__") or UNKNOWN
        frame = frame.f_back
    return UNKNOWN


def _block(event: str):
    """Record the trip (the first one in this guard stays) and raise Blocked."""
    global tripped
    first = tripped is None
    if first:
        tripped = (event, UNKNOWN, model_started)  # before naming: the trip counts even if naming fails
    try:
        module = _module(sys._getframe())
    except BaseException:
        module = UNKNOWN
    if first:
        tripped = (event, module, model_started)
    raise Blocked(event, module)  # never the audit args: they can hold host names or commands


def _hook(event: str, args) -> None:
    if event not in _WATCHED:
        return
    if event == SELFTEST:
        global _selftest_seen
        _selftest_seen = True
        return
    if _depth:
        _block(event)


def _fork_exec_stub(*args, **kwargs):
    _block(FORK_EXEC)


_THIS = _hook.__code__.co_filename


def _install() -> None:
    """Add the hook and prove that it runs. Fail closed: another hook can refuse a new hook in silence."""
    global _installed, _selftest_seen
    _selftest_seen = False
    try:
        sys.addaudithook(_hook)  # an Exception from another hook is dropped and the hook is not added
        sys.audit(SELFTEST)
    except Exception as exc:
        raise GuardError(f"another audit hook in this Python stopped it ({type(exc).__name__})") from None
    if not _selftest_seen:
        raise GuardError("another audit hook in this Python refused it")
    _installed = True


def _posixsubprocess():
    try:
        import _posixsubprocess
    except ImportError:  # Windows
        return None
    return _posixsubprocess


@contextlib.contextmanager
def guard():
    """Block the BLOCKED_EVENTS and fork_exec inside this block. The outermost entry clears `tripped` and
    `model_started`; the outermost exit puts the real fork_exec back. Raises GuardError when the hook
    cannot be added."""
    global tripped, model_started, _depth, _stdlib, _site, _fork_exec
    if not _depth:
        tripped, model_started = None, False
        paths = sysconfig.get_paths()  # read here, not in the hook: the hook does no file access
        _stdlib = tuple(_forms(paths.get("stdlib")))
        _site = tuple(_forms(paths.get("purelib")) + _forms(paths.get("platlib")))
    if not _installed:
        _install()
    module = _posixsubprocess()
    if not _depth and module is not None:
        _fork_exec, module.fork_exec = module.fork_exec, _fork_exec_stub
    _depth += 1
    try:
        yield
    finally:
        _depth -= 1
        if not _depth and module is not None and _fork_exec is not None:
            module.fork_exec, _fork_exec = _fork_exec, None


def active() -> bool:
    return _depth > 0


def check() -> None:
    """Raise Blocked when a call was blocked in this guard, also when code caught and dropped the exception."""
    if tripped is not None:
        raise Blocked(tripped[0], tripped[1])
