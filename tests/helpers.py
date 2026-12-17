import asyncio
import http.server as hserver
import json
import os
import re
import threading
import time
from typing import Any
lazy from collections.abc import Callable, Coroutine, Iterator

import anyio
from mcp import types
lazy from mitmproxy import http as mhttp

BIG = os.urandom(150_000).hex().encode()  # 300 KB of text


def text(result: types.CallToolResult) -> str:
    return "\n".join(c.text for c in result.content if isinstance(c, types.TextContent))


_ATTENTION = re.compile(
    r"\[attention: (\d+) flows intercepted, oldest ([\d.]+)s, (?:auto-kill in ([\d.]+)s|no auto-kill)"
)


def data(result: types.CallToolResult) -> dict[str, Any]:
    """The JSON line of a successful result, with the leading [notice]/[attention] lines as `notice` /
    `attention` and the flow lines (when "rows" counts them) as rows [{"id", "line"}]."""
    assert result.structured_content is None
    assert not result.is_error, text(result)
    lines = text(result).splitlines()
    out: dict[str, Any] = {}
    while lines and lines[0].startswith("["):
        head = lines.pop(0)
        if m := _ATTENTION.match(head):
            kill = float(m[3]) if m[3] else None
            out["attention"] = {"intercepted": int(m[1]), "oldest_age_s": float(m[2]), "kill_in_s": kill}
        else:
            out["notice"] = head
    out.update(json.loads(lines.pop(0)))
    if isinstance(out.get("rows"), int):
        assert len(lines) == out["rows"], lines
        out["rows"] = [_parse_row(line) for line in lines]
    else:
        assert not lines, lines
    return out


def _parse_row(line: str) -> dict[str, Any]:
    """What tests check of a flow line: id, file, state (from [live]/[intercepted]/ERROR:), status."""
    ref = line.split(" ", 1)[0]
    tag = re.search(r" \[(live|intercepted)\] ", line)
    state = tag[1] if tag else "error" if " ERROR: " in line else "complete"
    row: dict[str, Any] = {"id": ref, "file": int(ref.split("-")[0]), "state": state, "line": line}
    if status := re.search(r" → (\d{3})\b", line):
        row["status"] = int(status[1])
    if request := re.search(r" ([A-Z]+) (\w+://\S+)", line):
        row["method"], row["url"] = request[1], request[2]
    return row


def err(result: types.CallToolResult) -> str:
    assert result.is_error, text(result)
    body = text(result)
    return body[body.index("Error: ") + len("Error: ") :]  # to the end: errors may span lines


def first_line(result: types.CallToolResult) -> str:
    return text(result).splitlines()[0]


def resp(flow: mhttp.HTTPFlow) -> mhttp.Response:
    assert flow.response is not None
    return flow.response


class Origin:
    """Local HTTP origin: /hello, /big (300KB), /slow (held until `release`), /sse (4 events), /json."""

    def __init__(self) -> None:
        self.release = threading.Event()
        self.hits: list[str] = []
        origin = self

        class Handler(hserver.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                origin.hits.append(self.path)
                if self.path == "/sse":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    for i in range(4):
                        self.wfile.write(f"data: {i} {time.time()}\n\n".encode())
                        self.wfile.flush()
                        time.sleep(0.5)
                    return
                if self.path == "/slow":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", "10")
                    self.end_headers()
                    self.wfile.write(b"part1")
                    self.wfile.flush()
                    origin.release.wait(15)
                    self.wfile.write(b"part2")
                    return
                if self.path == "/big":
                    body, ctype = BIG, "text/plain"
                elif self.path.startswith("/json"):
                    body, ctype = json.dumps({"secret": "needle-42", "n": 1}).encode(), "application/json"
                else:
                    body, ctype = b"hello " + self.path.encode(), "text/plain"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.server = hserver.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self) -> None:
        self.release.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


def make_origin() -> Iterator[Origin]:
    origin = Origin()
    try:
        yield origin
    finally:
        origin.close()


async def poll(
    fn: Callable[[], Coroutine[Any, Any, Any]], pred: Callable[[Any], Any] = bool, timeout: float = 10
) -> Any:
    """Call fn until pred(result) holds; fail the test with the last result after `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while True:
        value = await fn()
        if pred(value):
            return value
        assert time.monotonic() < deadline, f"timed out; last value: {value}"
        await asyncio.sleep(0.05)


async def cancel_like_mcp(coro: Coroutine[Any, Any, Any], after: float) -> None:
    """Cancel `coro` the way the MCP dispatcher does: through an anyio cancel scope, which keeps
    cancelling every await of the task (asyncio's Task.cancel cancels only one)."""
    with anyio.CancelScope() as scope:
        asyncio.get_running_loop().call_later(after, scope.cancel)
        await coro
