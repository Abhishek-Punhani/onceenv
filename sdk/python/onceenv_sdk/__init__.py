"""Take this program's secrets from a onceenv hub, and follow their changes.

    import onceenv_sdk

    values = onceenv_sdk.load()
    db = connect(values["DATABASE_URL"])

    with onceenv_sdk.watch() as changes:   # in a thread
        for values in changes:
            reconnect(values["DATABASE_URL"])

The machine token comes from the file named in ONCEENV_TOKEN_FILE, or from
ONCEENV_TOKEN, which is removed from this process so that children do not
inherit it.

The package starts the `onceenv` program and speaks protobuf with it over a pipe.
All cryptography happens there.
"""
import os
import shutil
import subprocess
import threading
import warnings

from . import _messages as pb

__all__ = ["load", "watch", "Values", "OnceenvError"]
__version__ = "0.1.0"

_MAX = 64 << 20
_token = None
_lock = threading.Lock()


class OnceenvError(RuntimeError):
    """`retryable` says whether trying again later may help."""

    def __init__(self, message, retryable=False):
        super().__init__(message)
        self.retryable = retryable


class Values(dict):
    """The values by name. `versions` has the version of each, and `cached` the age
    of the copy in seconds if the hub could not be reached."""

    versions = {}
    cached = 0

    def __repr__(self):  # so that a log or a traceback does not show them
        return "Values(%s)" % ", ".join(sorted(self))

    __str__ = __repr__


def _binary(given):
    p = given or os.environ.get("ONCEENV_BIN") or shutil.which("onceenv")
    if not p:
        raise OnceenvError("the onceenv program was not found: install it, or set ONCEENV_BIN")
    return p


def _start(kind, binary, connect, cache_dir, cache_max_age, timeout):
    global _token
    with _lock:  # keep it for a second call, but not where children can see it
        _token = os.environ.pop("ONCEENV_TOKEN", None) or _token
        env = dict(os.environ)
        if _token:
            env["ONCEENV_TOKEN"] = _token
    q = pb.SdkRequest()
    o = getattr(q, kind).options
    o.connect, o.cache_dir = connect or "", os.fspath(cache_dir or "")
    o.cache_max_age_seconds, o.timeout_seconds = int(cache_max_age), int(timeout)
    p = subprocess.Popen([_binary(binary), "sdk"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    b = q.SerializeToString()
    try:
        p.stdin.write(_varint(len(b)) + b)
        p.stdin.flush()
    except BrokenPipeError:
        pass  # what it says, or its exit code, explains more
    return p


def _varint(n):
    out = bytearray()
    while n > 127:
        out.append(n & 127 | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def _read(f):
    n = shift = 0
    while True:
        b = f.read(1)
        if not b:
            return None
        n |= (b[0] & 127) << shift
        if b[0] < 128:
            break
        shift += 7
        if shift > 35:
            raise OnceenvError("unexpected output from the onceenv program")
    if n > _MAX:
        raise OnceenvError("unexpected output from the onceenv program")
    b = f.read(n)
    if len(b) != n:
        return None
    return pb.SdkResponse.FromString(b)


def _next(p):
    while True:
        m = _read(p.stdout)
        if m is None:
            return None
        kind = m.WhichOneof("kind")
        if kind == "values":
            v = Values(m.values.values)
            v.versions, v.cached = dict(m.values.versions), m.values.cached_seconds
            return v
        if kind == "error":
            raise OnceenvError(m.error.message, m.error.retryable)
        if kind == "warning":
            warnings.warn("onceenv: " + m.warning, stacklevel=3)


def _end(p):
    for f in (p.stdin, p.stdout):
        try:
            f.close()
        except OSError:
            pass
    try:
        return p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
        return p.wait()


def load(*, binary=None, connect=None, cache_dir=None, cache_max_age=0, timeout=0):
    """Return the values once.

    connect: "https", "grpc://host:port" or "wire://host:port"; by default what the
    token says. cache_dir keeps an encrypted copy for when the hub is unreachable.
    """
    p = _start("load", binary, connect, cache_dir, cache_max_age, timeout)
    try:
        v = _next(p)
    finally:
        code = _end(p)
    if v is None:
        raise OnceenvError("the onceenv program ended with code %s and no answer" % code)
    return v


class _Watch:
    def __init__(self, p):
        self._p, self._closed = p, False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            v = _next(self._p)
        except (ValueError, OSError):  # closed from another thread
            if self._closed:
                raise StopIteration from None
            raise
        if v is None:
            if self._closed:
                raise StopIteration
            raise OnceenvError("the onceenv program ended", retryable=True)
        return v

    def close(self):
        if not self._closed:
            self._closed = True
            self._p.stdin.close()  # it ends, and a reader in another thread sees the end
            try:
                self._p.wait(5)
            except subprocess.TimeoutExpired:
                self._p.kill()
                self._p.wait()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def watch(*, binary=None, connect=None, cache_dir=None, cache_max_age=0, timeout=0):
    """Return an iterator that gives the values now and after every change.

    It waits in between, so run it in a thread. Close it, or use `with`.
    """
    return _Watch(_start("watch", binary, connect, cache_dir, cache_max_age, timeout))
