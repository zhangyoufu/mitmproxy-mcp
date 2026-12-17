"""Helpers for the runtime/recorder tests: fake sink, local upstream, proxy client, flow reader."""

import asyncio
import contextlib
import http.client
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast
lazy from collections.abc import AsyncGenerator, Callable
lazy from pathlib import Path

from mitmproxy import flow as mflow
from mitmproxy.io import compat, tnetstring

from mitmproxy_mcp import recordings
from mitmproxy_mcp.runtime import InstanceError, ProxyRuntime, StartParams


class FakeSink:
    """Thread-safe IndexSink that remembers everything it was told."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.live: list[tuple[str, dict[str, Any], float | None]] = []
        self.written: dict[str, dict[str, Any]] = {}
        self.write_count: dict[str, int] = {}
        self.gone: list[str] = []

    def on_live(
        self, uuid: str, state: dict[str, Any], *, path: str, intercepted_since: float | None
    ) -> None:
        with self.lock:
            self.live.append((uuid, state, intercepted_since))

    def on_written(self, uuid: str, state: dict[str, Any], *, path: str, offset: int, length: int) -> None:
        with self.lock:
            self.written[uuid] = {"state": state, "path": path, "offset": offset, "length": length}
            self.write_count[uuid] = self.write_count.get(uuid, 0) + 1

    def on_gone(self, uuid: str) -> None:
        with self.lock:
            self.gone.append(uuid)

    def written_snapshot(self) -> dict[str, dict[str, Any]]:
        with self.lock:
            return dict(self.written)


class Upstream:
    """Local HTTP server; records the paths it served."""

    def __init__(self) -> None:
        hits: list[str] = []
        self.hits = hits

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                hits.append(self.path)
                body = b"ok " + self.path.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


@contextlib.contextmanager
def upstream() -> Any:
    server = Upstream()
    try:
        yield server
    finally:
        server.close()


def proxy(rt: ProxyRuntime) -> str:
    """host:port the running proxy listens on."""
    return rt.status()["proxy"]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fetch(proxy: str, url: str, timeout: float = 10) -> tuple[int, bytes]:
    """Blocking GET through the proxy (call via asyncio.to_thread)."""
    handler = urllib.request.ProxyHandler({"http": f"http://{proxy}"})
    opener = urllib.request.build_opener(handler)
    try:
        with opener.open(url, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def try_fetch(proxy: str, url: str, timeout: float = 10) -> tuple[int, bytes] | None:
    """Like fetch, but None when the proxy closed the connection (killed flow)."""
    try:
        return fetch(proxy, url, timeout)
    except OSError, http.client.HTTPException:
        return None


def raw_request(proxy: str, url: str) -> socket.socket:
    """Send a GET through the proxy on a raw socket and return it without reading."""
    host, port = proxy.rsplit(":", 1)
    s = socket.create_connection((host, int(port)))
    target = url.split("//", 1)[1].split("/", 1)[0]
    s.sendall(f"GET {url} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n".encode())
    return s


def read_flow(path: str, offset: int, length: int) -> mflow.Flow:
    """Random-read one record exactly like the tools layer does."""
    with open(path, "rb") as fo:
        fo.seek(offset)
        data = tnetstring.load(fo)
        assert fo.tell() - offset == length
    return mflow.Flow.from_state(compat.migrate_flow(cast("Any", data)))


def params(options: dict[str, Any] | None = None, **kw: Any) -> StartParams:
    """Start parameters; keyword arguments are mitmproxy options (listen_port defaults to 0 here)."""
    return StartParams(options={"listen_port": 0, **kw, **(options or {})})


def new_capture() -> Path:
    """An empty capture file like the workspace creates one (0600), in a fresh directory."""
    root = recordings.data_dir() / "test-captures"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    for n in range(1, 10_000):
        path = root / f"{n}-test.mitm"
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600))
        except FileExistsError:
            continue
        return path
    raise RuntimeError("no free capture name")


async def start(rt: ProxyRuntime, p: StartParams, path: Path | None = None) -> dict[str, Any]:
    """rt.start into a fresh capture file (or `path`)."""
    return await rt.start(p, path or new_capture())


@contextlib.asynccontextmanager
async def running(sink: FakeSink | None = None, **kw: Any) -> AsyncGenerator[ProxyRuntime]:
    """A started runtime that is always stopped afterwards."""
    stale = kw.pop("heartbeat_stale_after", 5.0)
    rt = ProxyRuntime(
        sink or FakeSink(),
        heartbeat_stale_after=stale,
        join_timeout=8,
        startup_timeout=kw.pop("startup_timeout", 30.0),
    )
    try:
        await start(rt, params(**kw))
        yield rt
    finally:
        await rt.stop()


async def wait_for(pred: Callable[[], Any], timeout: float = 8.0, what: str = "condition") -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = pred()
        if result:
            return result
        await asyncio.sleep(0.05)
    raise AssertionError(f"timed out waiting for {what}")


def write_script(tmp_path: Path, code: str, name: str = "script.py") -> str:
    path = tmp_path / name
    path.write_text(code, encoding="utf-8")
    return str(path)


__all__ = ["FakeSink", "InstanceError", "Upstream", "upstream"]


def held(rt: ProxyRuntime) -> list[tuple[str, float]]:
    """The recorder's intercept registry, read on the proxy loop (it is not shared across threads)."""
    recorder, loop = rt._recorder, rt._loop
    if recorder is None or loop is None or rt.state != "running":
        return []

    async def get() -> list[tuple[str, float]]:
        return recorder.intercepted()

    return asyncio.run_coroutine_threadsafe(get(), loop).result(5)


class _BrokenFile:
    """Stands in for flows.mitm: every write fails with `exc`."""

    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def tell(self) -> int:
        return 0

    def write(self, data: bytes) -> int:
        raise self.exc

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


def break_writer(rt: Any, exc: Exception) -> None:
    from mitmproxy import io as mio

    recorder = rt._recorder
    assert recorder is not None and recorder._fo is not None
    recorder._fo.close()  # do not leak the real file handle
    broken = _BrokenFile(exc)
    recorder._fo = cast("Any", broken)
    recorder._writer = mio.FlowWriter(cast("Any", broken))
