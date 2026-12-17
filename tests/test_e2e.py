"""End-to-end: the real stdio server (separate process) proxying real local traffic.

Run with: uv run pytest -m e2e
"""

import asyncio
import base64
import contextlib
import functools
import hashlib
import http.client
import inspect
import itertools
import json
import os
import socket
import subprocess
import sys
import threading
import time
from typing import Any
lazy from collections.abc import AsyncGenerator, Callable, Coroutine
lazy from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters, types
from mitmproxy import io as mio

from tests.a_helpers import free_port, try_fetch, write_script
from tests.helpers import BIG, Origin, data, err, first_line, poll

pytestmark = pytest.mark.e2e

HOLD = """
def request(flow):
    try:
        if "hold" in flow.request.path:
            flow.intercept()
    except Exception:
        flow.kill()
"""


def server_env(home: Path, data_dir: Path) -> dict[str, str]:
    env = {
        **os.environ,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "MITMPROXY_MCP_DATA_DIR": str(data_dir),
        "MITMPROXY_MCP_LOG_LEVEL": "WARNING",
    }
    env.pop("XDG_STATE_HOME", None)
    return env


@contextlib.asynccontextmanager
async def running_server(home: Path, data_dir: Path) -> AsyncGenerator[Client]:
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "mitmproxy_mcp"], env=server_env(home, data_dir)
    )
    async with Client(params, read_timeout_seconds=60) as client:
        yield client


@pytest.fixture
def home(tmp_path: Path) -> Path:
    path = tmp_path / "home"
    (path / ".mitmproxy").mkdir(parents=True)
    return path


def with_client(fn: Callable[..., Coroutine[Any, Any, None]]) -> Callable[..., Coroutine[Any, Any, None]]:
    """Run the test with a connected `client` (an async fixture would enter/exit anyio scopes in
    different tasks)."""
    sig = inspect.signature(fn)
    extra = [p for n, p in sig.parameters.items() if n not in ("client", "home", "data_dir")]

    @functools.wraps(fn)
    async def wrapper(home: Path, data_dir: Path, **kw: Any) -> None:
        async with running_server(home, data_dir) as client:
            await fn(client=client, **kw)

    params = [
        inspect.Parameter("home", inspect.Parameter.POSITIONAL_OR_KEYWORD),
        inspect.Parameter("data_dir", inspect.Parameter.POSITIONAL_OR_KEYWORD),
        *extra,
    ]
    setattr(wrapper, "__signature__", sig.replace(parameters=params))  # ruff: ignore[setattr-with-constant]
    return wrapper


async def call(client: Client, name: str, **args: Any) -> types.CallToolResult:
    return await client.call_tool(name, args)


async def start_proxy(client: Client, label: str, **args: Any) -> types.CallToolResult:
    """workspace_open(label), then proxy_start."""
    data(await call(client, "workspace_open", label=label))
    return await call(client, "proxy_start", **args)


def lsof_listen(pid: int) -> list[str]:
    out = subprocess.run(
        ["lsof", "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:LISTEN", "-Fn"], capture_output=True, text=True
    ).stdout
    return [line[1:] for line in out.splitlines() if line.startswith("n")]


def port_is_free(port: int) -> bool:
    """Nothing listens on port. SO_REUSEADDR: a closed connection lingering in TIME_WAIT on the port
    (the proxy closed it first) must not count, while a listener still makes bind() fail."""
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
        return True


def via_proxy(proxy: str, url: str, timeout: float = 15) -> tuple[int, bytes]:
    host, port = proxy.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
    try:
        conn.request("GET", url)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


async def get(proxy: str, url: str) -> tuple[int, bytes]:
    return await asyncio.to_thread(via_proxy, proxy, url)


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError as exc:
        if sys.platform == "win32" and getattr(exc, "winerror", None) == 87:
            return False  # Windows OpenProcess reports dead PIDs as ERROR_INVALID_PARAMETER
        raise
    return True


# ------------------------------------------------------------------------------ basics


async def test_core_flow_and_restart(home: Path, data_dir: Path, tmp_path: Path, origin: Origin) -> None:
    (home / ".mitmproxy" / "config.yaml").write_text("listen_port: 1\nanticache: true\n")
    port = free_port()
    async with running_server(home, data_dir) as client:
        status = data(await call(client, "status"))
        pid = status["pid"]
        assert status["state"] == "stopped"
        started = data(await start_proxy(client, "e2e", options={"listen_port": port}))
        proxy = started["proxy"]
        assert proxy == f"127.0.0.1:{port}"
        # config.yaml is not applied; the real ~/.mitmproxy of the user is not involved (HOME is a temp dir)
        assert data(await call(client, "options_get", names=["anticache", "listen_port"]))["options"] == {
            "anticache": False,
            "listen_port": port,
        }
        assert started["confdir"] == str(home / ".mitmproxy")
        assert (home / ".mitmproxy" / "mitmproxy-ca-cert.pem").is_file()  # generated on first start
        # only the proxy port listens
        if sys.platform != "win32":
            assert lsof_listen(pid) == [proxy]

        code, body = await get(proxy, origin.url("/big"))
        assert code == 200 and body == BIG
        rows = data(await call(client, "flows_list"))["rows"]  # listed immediately, no sleeping
        assert len(rows) == 1 and rows[0]["state"] == "complete" and " 293KB " in rows[0]["line"]
        fid = rows[0]["id"]

        text_out, offset, pages = "", 0, 0
        while True:
            page = data(await call(client, "flow_read", id=fid, part="response", offset=offset))
            text_out += page["data"]
            pages += 1
            if not page["truncated"]:
                break
            assert page["next_offset"] == offset + page["length"]
            offset = page["next_offset"]
        assert pages > 5 and text_out.encode() == BIG
        saved = tmp_path / "big.bin"
        info = data(await call(client, "flow_export", id=fid, part="response", path=str(saved)))
        assert saved.read_bytes() == BIG and info["sha256"] == hashlib.sha256(BIG).hexdigest()

        # stop, then start again on the very same port
        assert data(await call(client, "proxy_stop"))["stopped"] == "clean"
        assert port_is_free(port)
        assert len(data(await call(client, "flows_list"))["rows"]) == 1  # still browsable
        again = data(await call(client, "proxy_start", options={"listen_port": port}))
        assert again["proxy"] == proxy
        assert (await get(proxy, origin.url("/hello")))[0] == 200
        assert data(await call(client, "proxy_stop"))["stopped"] == "clean"
    assert not alive(pid) and port_is_free(port)

    # a restarted server knows nothing until the workspace is opened, then ids mean the same flows again
    async with running_server(home, data_dir) as client:
        assert data(await call(client, "flows_list"))["rows"] == []
        assert data(await call(client, "file_list"))["files"] == []
        opened = data(await call(client, "workspace_open", label="e2e"))
        assert opened["created"] is False and opened["warnings"] == []
        assert [(f["file"], f["kind"], f["flows"]) for f in opened["files"]] == [
            (1, "capture", 1),
            (2, "capture", 1),
        ]
        captures = sorted(p.name for p in (data_dir / "workspaces" / "e2e" / "captures").iterdir())
        assert [n.split("-", 1)[0] for n in captures] == ["1", "1", "2", "2"]
        assert sorted(n.rsplit(".", 1)[1] for n in captures) == ["log", "log", "mitm", "mitm"]
        rows = data(await call(client, "flows_list", file=1))["rows"]
        assert rows[0]["url"].endswith("/big") and rows[0]["id"] == fid == "1-1"
        assert data(await call(client, "flow_get", id=fid))["request"]["url"].endswith("/big")
        hit = data(await call(client, "flows_grep", regex=BIG[1000:1040].decode()))
        assert [m["id"] for m in hit["matches"]] == [fid]


@with_client
async def test_sse_is_realtime_and_live_while_streaming(client: Client, origin: Origin) -> None:
    proxy = data(await start_proxy(client, "sse", options={"listen_port": 0}))["proxy"]
    arrivals: list[tuple[float, float]] = []

    def stream() -> None:
        host, port = proxy.rsplit(":", 1)
        conn = http.client.HTTPConnection(host, int(port), timeout=15)
        conn.request("GET", origin.url("/sse"))
        resp = conn.getresponse()
        while line := resp.readline():
            if line.startswith(b"data:"):
                sent = float(line.split()[2])
                arrivals.append((time.time(), sent))
        conn.close()

    thread = threading.Thread(target=stream)
    thread.start()
    live_seen = False
    for _ in range(40):
        rows = data(await call(client, "flows_list", state=["live"]))["rows"]
        if rows:
            live_seen = True
            break
        await asyncio.sleep(0.05)
    await asyncio.to_thread(thread.join, 15)
    assert live_seen
    assert len(arrivals) == 4
    lags = [recv - sent for recv, sent in arrivals]
    # delivered as sent (events are 0.5s apart; buffering until the end would delay the first by 1.5s)
    assert max(lags) < 0.45, lags
    gaps = [b[0] - a[0] for a, b in itertools.pairwise(arrivals)]
    assert all(0.2 < g < 1.0 for g in gaps), gaps
    done = await poll(
        lambda: call(client, "flows_list", state=["complete"]), lambda r: bool(data(r)["rows"]), timeout=5
    )
    flow = data(done)["rows"][0]
    body = data(await call(client, "flow_read", id=flow["id"], part="response"))["data"]
    assert body.count("data:") == 4


# ------------------------------------------------------------------------------ websocket


def _frame(payload: bytes, opcode: int = 1, mask: bool = False) -> bytes:
    head = bytes([0x80 | opcode])
    key = os.urandom(4)
    head += bytes([(0x80 if mask else 0) | len(payload)])
    if mask:
        return head + key + bytes(b ^ key[i % 4] for i, b in enumerate(payload))
    return head + payload


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def _read_frame(sock: socket.socket) -> tuple[int, bytes]:
    b1, b2 = _read_exact(sock, 2)
    length = b2 & 0x7F
    key = _read_exact(sock, 4) if b2 & 0x80 else None
    payload = _read_exact(sock, length)
    if key:
        payload = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
    return b1 & 0x0F, payload


class WsOrigin:
    """Minimal RFC 6455 server: pushes 'welcome', echoes text frames, closes on close."""

    def __init__(self) -> None:
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        with conn:
            request = b""
            while b"\r\n\r\n" not in request:
                request += conn.recv(4096)
            key = next(
                line.split(b":", 1)[1].strip()
                for line in request.split(b"\r\n")
                if line.lower().startswith(b"sec-websocket-key")
            )
            accept = base64.b64encode(
                hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
            ).decode()
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode()
            )
            conn.sendall(_frame(b"welcome"))
            while True:
                try:
                    opcode, payload = _read_frame(conn)
                except EOFError, OSError:
                    return
                if opcode == 8:
                    conn.sendall(_frame(b"", 8))
                    return
                conn.sendall(_frame(b"echo:" + payload))

    def close(self) -> None:
        self.listener.close()
        self.thread.join(5)


@with_client
async def test_websocket_messages(client: Client) -> None:
    ws = WsOrigin()
    try:
        proxy = data(await start_proxy(client, "ws", options={"listen_port": 0}))["proxy"]

        def talk() -> list[bytes]:
            host, port = proxy.rsplit(":", 1)
            s = socket.create_connection((host, int(port)), timeout=10)
            with s:
                s.sendall(
                    (
                        f"GET http://127.0.0.1:{ws.port}/ws HTTP/1.1\r\nHost: 127.0.0.1:{ws.port}\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    ).encode()
                )
                head = b""
                while b"\r\n\r\n" not in head:
                    head += s.recv(1)
                assert b" 101 " in head.split(b"\r\n")[0]
                got = [_read_frame(s)[1]]
                s.sendall(_frame(b"ping", mask=True))
                got.append(_read_frame(s)[1])
                s.sendall(_frame(b"", 8, mask=True))
                with contextlib.suppress(EOFError, OSError):
                    _read_frame(s)
                return got

        assert await asyncio.to_thread(talk) == [b"welcome", b"echo:ping"]
        rows = await poll(
            lambda: call(client, "flows_list", type=["websocket"], state=["complete"]),
            lambda r: bool(data(r)["rows"]),
        )
        rows = data(rows)["rows"]
        fid = rows[0]["id"]
        msgs = data(await call(client, "flow_messages", id=fid))
        previews = [(m["from_client"], m["preview"]) for m in msgs["messages"]]
        assert previews == [(False, "welcome"), (True, "ping"), (False, "echo:ping")]
        assert data(await call(client, "flow_read", id=fid, part="message", index=2))["data"] == "echo:ping"
        assert data(await call(client, "flows_grep", regex="echo:", fields=["messages"]))["matches"]
    finally:
        ws.close()


# ------------------------------------------------------------------------------ interception


@with_client
async def test_interception_end_to_end(client: Client, origin: Origin, tmp_path: Path) -> None:
    script = write_script(tmp_path, HOLD)
    proxy = data(await start_proxy(client, "hold", options={"listen_port": 0, "scripts": [script]}))["proxy"]

    async def held() -> dict[str, Any]:
        r = data(await call(client, "flows_wait", state=["intercepted"], timeout_s=10))
        assert not r["timed_out"]
        return r["rows"][0]

    # resume: the client finally gets its response
    waiter = asyncio.create_task(get(proxy, origin.url("/hold-a")))
    row = await held()
    status = await call(client, "status")
    assert first_line(status).startswith("[attention: 1 flows intercepted")
    assert data(status)["attention"]["kill_in_s"] <= 120
    assert "attention" in data(await call(client, "flows_list"))
    assert origin.hits.count("/hold-a") == 0  # nothing reached the origin yet
    assert data(await call(client, "flows_resume", ids=[row["id"]]))["resumed"] == [row["id"]]
    assert (await waiter)[0] == 200
    assert "attention" not in data(await call(client, "status"))

    # kill: reason is recorded in the flow comment in the file
    waiter = asyncio.create_task(asyncio.to_thread(try_fetch, proxy, origin.url("/hold-b")))
    row = await held()
    assert data(await call(client, "flows_kill", ids=[row["id"]], reason="not allowed"))["killed"] == [
        row["id"]
    ]
    assert await waiter is None
    detail = await poll(
        lambda: call(client, "flow_get", id=row["id"]), lambda r: "file" in data(r), timeout=5
    )
    assert "not allowed" in data(detail)["comment"]
    assert "/hold-b" not in origin.hits

    # timeout: fail closed
    assert data(await call(client, "options_set", updates={"intercept_timeout": 1}))["options"] == {
        "intercept_timeout": 1
    }
    waiter = asyncio.create_task(asyncio.to_thread(try_fetch, proxy, origin.url("/hold-c")))
    row = await held()
    assert await waiter is None
    detail = await poll(
        lambda: call(client, "flow_get", id=row["id"]), lambda r: "file" in data(r), timeout=5
    )
    assert "timeout" in data(detail)["comment"] and "/hold-c" not in origin.hits

    # a syntax error in a script is reported when it is loaded
    bad = write_script(tmp_path, "def request(flow:\n", "bad.py")
    result = await call(client, "options_set", updates={"scripts": [bad]})
    assert data(result)["errors"] and first_line(result).startswith("[warning")
    assert "Invalid arguments" in err(await call(client, "flows_kill", ids=[1]))


# ------------------------------------------------------------------------------ shutdown


@pytest.mark.parametrize(
    "end",
    [
        "stdin",
        pytest.param("sigterm", marks=pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGTERM")),
        pytest.param(
            "sigterm_twice", marks=pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGTERM")
        ),
    ],
)
async def test_server_exit_frees_the_port_and_writes_held_flows(
    home: Path, data_dir: Path, tmp_path: Path, origin: Origin, end: str
) -> None:
    import signal

    port = free_port()
    script = write_script(tmp_path, HOLD)
    proc = subprocess.Popen(
        [sys.executable, "-m", "mitmproxy_mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=server_env(home, data_dir),
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    stdin = proc.stdin

    def rpc(message: dict[str, Any]) -> None:
        stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        stdin.flush()

    try:
        rpc(
            {
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": types.LATEST_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "e2e", "version": "0"},
                },
            }
        )
        assert "result" in json.loads(proc.stdout.readline())
        rpc({"method": "notifications/initialized"})
        rpc(
            {
                "id": 9,
                "method": "tools/call",
                "params": {"name": "workspace_open", "arguments": {"label": "x"}},
            }
        )
        assert not json.loads(proc.stdout.readline())["result"].get("isError")
        rpc(
            {
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "proxy_start",
                    "arguments": {"options": {"listen_port": port, "scripts": [script]}},
                },
            }
        )
        reply = json.loads(proc.stdout.readline())
        assert not reply["result"].get("isError"), reply
        assert not port_is_free(port)
        client = asyncio.create_task(
            asyncio.to_thread(try_fetch, f"127.0.0.1:{port}", origin.url("/hold"), 20)
        )
        flows = next((data_dir / "workspaces" / "x" / "captures").glob("*.mitm"))
        rpc(
            {
                "id": 3,
                "method": "tools/call",
                "params": {"name": "flows_wait", "arguments": {"state": ["intercepted"]}},
            }
        )
        assert "[intercepted]" in await asyncio.to_thread(proc.stdout.readline)
        if end == "stdin":
            proc.stdin.close()
        else:
            proc.send_signal(signal.SIGTERM)
            if end == "sigterm_twice":
                await asyncio.sleep(0.01)
                proc.send_signal(signal.SIGTERM)
        assert await asyncio.to_thread(proc.wait, 20) == 0
        assert await client is None  # killed, never forwarded
        assert port_is_free(port)
        assert origin.hits == []
        with flows.open("rb") as fh:
            (record,) = list(mio.FlowReader(fh).stream())
        assert "proxy stopped while intercepted" in record.comment
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdout.close()


@with_client
async def test_script_writes_to_stdout_do_not_corrupt_the_protocol(
    client: Client, origin: Origin, tmp_path: Path
) -> None:
    noisy = write_script(
        tmp_path,
        "import os, sys\n"
        "def request(flow):\n"
        "    print('not json-rpc')\n"
        "    sys.stdout.flush()\n"
        "    os.write(1, b'raw fd 1 garbage\\n')\n"
        "    flow.comment = 'fd1=stderr' if os.path.samestat(os.fstat(1), os.fstat(2)) else 'fd1=other'\n",
    )
    proxy = data(await start_proxy(client, "noisy", options={"listen_port": 0, "scripts": [noisy]}))["proxy"]
    assert (await asyncio.to_thread(try_fetch, proxy, origin.url("/hello")) or (0,))[0] == 200
    rows = data(await call(client, "flows_list"))["rows"]  # the session still parses responses
    assert rows and rows[0]["status"] == 200
    # while serving, fd 1 points at stderr (the protocol uses a private duplicate of the real stdout)
    assert data(await call(client, "flow_get", id=rows[0]["id"]))["comment"] == "fd1=stderr"
    assert len((await client.list_tools()).tools) == 20


@with_client
async def test_grep_export_and_file_load_unload(client: Client, origin: Origin, tmp_path: Path) -> None:
    proxy = data(await start_proxy(client, "export", options={"listen_port": 0}))["proxy"]
    code, body = await get(proxy, origin.url("/json"))
    assert code == 200

    grep = data(await call(client, "flows_grep", regex="needle-42", fields=["resp_body"]))
    assert len(grep["matches"]) == 1
    fid = grep["matches"][0]["id"]

    body_out = tmp_path / "resp.json"
    exported_body = data(await call(client, "flow_export", id=fid, part="response", path=str(body_out)))
    assert body_out.read_bytes() == body
    assert exported_body["bytes"] == len(body)
    assert exported_body["sha256"] == hashlib.sha256(body).hexdigest()

    mitm_out = tmp_path / "exported.mitm"
    exported_flows = data(await call(client, "flows_export", ids=[fid], path=str(mitm_out)))
    assert exported_flows["flows"] == 1 and exported_flows["bytes"] == mitm_out.stat().st_size

    loaded = data(await call(client, "file_load", path=str(mitm_out)))
    loaded_fid = loaded["file"]
    assert loaded["flows_added"] == 1 and not loaded["already_loaded"]

    files = data(await call(client, "file_list"))["files"]
    assert [(f["file"], f["kind"], f["flows"]) for f in files] == [
        (1, "capture", 1),
        (loaded_fid, "loaded", 1),
    ]
    rows = data(await call(client, "flows_list", file=loaded_fid))["rows"]
    assert len(rows) == 1 and rows[0]["url"].endswith("/json")

    unloaded = data(await call(client, "file_unload", file=loaded_fid))
    assert unloaded == {"file": loaded_fid, "flows_removed": 1}
    assert [f["file"] for f in data(await call(client, "file_list"))["files"]] == [1]
    assert data(await call(client, "flows_list", file=loaded_fid))["rows"] == []
