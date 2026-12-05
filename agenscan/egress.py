"""No egress during a scan (design §4.6): an audit hook that blocks network and process calls.

The hook is added once per process, on the first `guard()`, and acts only while a `guard()` block is
active, so tests and the fetch commands are not affected. It stops accidental egress from Python code
(agenscan, its readers, numpy's Python code). It is not a barrier against malicious code in the
process: `ctypes` calls, native code and code that runs at interpreter start (`.pth`, `sitecustomize`)
are outside it.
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
)
_BLOCKED = frozenset(BLOCKED_EVENTS)
UNKNOWN = "<unknown>"

tripped: tuple[str, str, bool] | None = None  # (event, module, after_load) of the last block in this guard
loaded = False      # the local model loaded in this guard: `_scan` sets it after classifier.load()
_depth = 0          # active guard blocks
_installed = False  # sys.addaudithook ran (a hook cannot be removed)
_stdlib: tuple[str, ...] = ()
_site: tuple[str, ...] = ()


class Blocked(BaseException):
    """A blocked network or process call. A BaseException: `except Exception` and `except OSError` miss it."""

    def __init__(self, event: str, module: str):
        super().__init__(f"{event} from {module}")
        self.event = event
        self.module = module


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


def _hook(event: str, args) -> None:
    if event not in _BLOCKED or not _depth:
        return
    global tripped
    tripped = (event, UNKNOWN, loaded)  # first: the trip counts even if naming the module fails
    try:
        module = _module(sys._getframe())
    except BaseException:
        module = UNKNOWN
    tripped = (event, module, loaded)
    raise Blocked(event, module)  # never the audit args: they can hold host names or commands


_THIS = _hook.__code__.co_filename


@contextlib.contextmanager
def guard():
    """Block the BLOCKED_EVENTS inside this block. The outermost entry clears `tripped` and `loaded`."""
    global tripped, loaded, _depth, _installed, _stdlib, _site
    if not _depth:
        tripped, loaded = None, False
        paths = sysconfig.get_paths()  # read here, not in the hook: the hook does no file access
        _stdlib = tuple(_forms(paths.get("stdlib")))
        _site = tuple(_forms(paths.get("purelib")) + _forms(paths.get("platlib")))
    if not _installed:
        sys.addaudithook(_hook)
        _installed = True
    _depth += 1
    try:
        yield
    finally:
        _depth -= 1


def active() -> bool:
    return _depth > 0


def check() -> None:
    """Raise Blocked when a call was blocked in this guard, also when code caught and dropped the exception."""
    if tripped is not None:
        raise Blocked(tripped[0], tripped[1])
