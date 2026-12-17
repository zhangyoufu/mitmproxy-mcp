import asyncio
import itertools
import operator
from typing import Any
lazy from pathlib import Path

from mitmproxy import http

from mitmproxy_mcp.runtime import ProxyRuntime
from tests.a_helpers import (
    FakeSink,
    break_writer,
    fetch,
    held,
    params,
    proxy,
    raw_request,
    read_flow,
    running,
    start,
    try_fetch,
    upstream,
    wait_for,
    write_script,
)

HOLD_REQUEST = "def request(flow):\n    if flow.request.path.startswith('/hold'):\n        flow.intercept()\n"
HOLD_RESPONSE = (
    "def response(flow):\n    if flow.request.path.startswith('/hold'):\n        flow.intercept()\n"
)


async def test_offsets_allow_random_reads() -> None:
    sink = FakeSink()
    with upstream() as up:
        async with running(sink) as rt:
            for i in range(3):
                assert (await asyncio.to_thread(fetch, proxy(rt), up.url(f"/p{i}")))[0] == 200
            await wait_for(lambda: len(sink.written_snapshot()) == 3, what="3 writes")
    written = sink.written_snapshot()
    paths = set()
    for uuid, w in written.items():
        flow = read_flow(w["path"], w["offset"], w["length"])
        assert isinstance(flow, http.HTTPFlow)
        assert flow.id == uuid
        assert flow.response is not None
        assert flow.response.content == b"ok " + flow.request.path.encode()
        assert w["state"]["request"]["content"] is None  # light state
        assert w["state"]["response"]["content_length"] == len(flow.response.content)
        paths.add(flow.request.path)
    assert paths == {"/p0", "/p1", "/p2"}
    assert set(sink.write_count.values()) == {1}
    # the records tile the file exactly
    ordered = sorted(written.values(), key=operator.itemgetter("offset"))
    assert ordered[0]["offset"] == 0
    for a, b in itertools.pairwise(ordered):
        assert a["offset"] + a["length"] == b["offset"]


async def test_response_phase_intercept_defers_write_until_resume(tmp_path: Path) -> None:
    sink = FakeSink()
    script = write_script(tmp_path, HOLD_RESPONSE)
    with upstream() as up:
        async with running(sink, scripts=[script], response_streaming="off") as rt:
            task = asyncio.create_task(asyncio.to_thread(fetch, proxy(rt), up.url("/hold")))
            uuid = (await wait_for(lambda: held(rt), what="intercepted flow"))[0][0]
            await asyncio.sleep(1.5)  # a sweep happens; still must not be written
            assert uuid not in sink.written_snapshot()
            assert any(u == uuid and since is not None for u, _, since in sink.live)
            assert (await rt.resume([uuid]))["resumed"] == [uuid]
            assert (await task) == (200, b"ok /hold")
            await wait_for(lambda: uuid in sink.written_snapshot(), what="deferred write")
            assert sink.write_count[uuid] == 1
            assert held(rt) == []


async def test_script_resumed_flow_is_written_by_sweep(tmp_path: Path) -> None:
    # The script resumes the flow itself from a timer; no update hook fires for that.
    code = (
        "import asyncio\n"
        "async def response(flow):\n"
        "    flow.intercept()\n"
        "    asyncio.get_running_loop().call_later(1.5, flow.resume)\n"
    )
    sink = FakeSink()
    with upstream() as up:
        async with running(sink, scripts=[write_script(tmp_path, code)], response_streaming="off") as rt:
            assert (await asyncio.to_thread(fetch, proxy(rt), up.url("/x")))[0] == 200
            await wait_for(lambda: len(sink.written_snapshot()) == 1, what="write")


async def test_intercept_timeout_kills_and_records_comment(tmp_path: Path) -> None:
    sink = FakeSink()
    script = write_script(tmp_path, HOLD_REQUEST)
    with upstream() as up:
        async with running(sink, scripts=[script], intercept_timeout=1) as rt:
            assert await asyncio.to_thread(try_fetch, proxy(rt), up.url("/hold")) is None
            written = await wait_for(lambda: sink.written_snapshot() or None, what="write")
            (w,) = written.values()
            flow = read_flow(w["path"], w["offset"], w["length"])
            assert flow.comment == "killed: intercept timeout after 1s"
            assert flow.error is not None
            assert up.hits == []


async def test_agent_kill_records_reason(tmp_path: Path) -> None:
    sink = FakeSink()
    script = write_script(tmp_path, HOLD_REQUEST)
    with upstream() as up:
        async with running(sink, scripts=[script]) as rt:
            task = asyncio.create_task(asyncio.to_thread(try_fetch, proxy(rt), up.url("/hold")))
            uuid = (await wait_for(lambda: held(rt), what="intercepted"))[0][0]
            result = await rt.kill([uuid, "nope"], "not allowed")
            assert result == {"killed": [uuid], "not_found": ["nope"]}
            assert await task is None
            w = await wait_for(lambda: sink.written_snapshot().get(uuid), what="write")
            assert read_flow(w["path"], w["offset"], w["length"]).comment == "killed by agent: not allowed"
            assert up.hits == []


async def test_client_disconnect_while_intercepted_kills_flow(tmp_path: Path) -> None:
    sink = FakeSink()
    script = write_script(tmp_path, HOLD_REQUEST)
    with upstream() as up:
        async with running(sink, scripts=[script]) as rt:
            sock = raw_request(proxy(rt), up.url("/hold"))
            uuid = (await wait_for(lambda: held(rt), what="intercepted"))[0][0]
            sock.close()
            w = await wait_for(lambda: sink.written_snapshot().get(uuid), what="kill write")
            flow = read_flow(w["path"], w["offset"], w["length"])
            assert flow.comment == "killed: client disconnected while intercepted"
            assert held(rt) == []
            assert (await rt.resume([uuid])) == {"resumed": [], "not_found": [uuid]}
            await asyncio.sleep(0.5)
            assert up.hits == []  # never forwarded


async def test_write_failure_fails_closed() -> None:
    sink = FakeSink()
    with upstream() as up:
        async with running(sink) as rt:
            break_writer(rt, OSError("disk full"))
            await asyncio.to_thread(try_fetch, proxy(rt), up.url("/x"), 3)
            await wait_for(lambda: rt.state == "crashed", what="crashed state")
            status = rt.status()
            assert "disk full" in status["crash"]["message"]
            stopped = await rt.stop()
            assert stopped is not None and stopped["stopped"] == "crashed"
            assert sink.written_snapshot() == {}
            assert rt.state == "stopped"


async def test_non_oserror_write_failure_fails_closed() -> None:
    with upstream() as up:
        async with running() as rt:
            break_writer(rt, ValueError("cannot serialize"))
            await asyncio.to_thread(try_fetch, proxy(rt), up.url("/x"), 3)
            await wait_for(lambda: rt.state == "crashed", what="crashed state")
            assert "cannot serialize" in rt.status()["crash"]["message"]


async def test_write_failure_during_stop_is_not_clean(tmp_path: Path) -> None:
    script = write_script(tmp_path, "def request(flow):\n    flow.intercept()\n")
    sink = FakeSink()
    with upstream() as up:
        rt = ProxyRuntime(sink, join_timeout=8)
        await start(rt, params(scripts=[script]))
        try:
            client = asyncio.create_task(asyncio.to_thread(try_fetch, proxy(rt), up.url("/held"), 5))
            await wait_for(lambda: held(rt), what="held flow")
            break_writer(rt, OSError("disk full"))
            stopped = await rt.stop()
            assert stopped is not None and stopped["stopped"] == "crashed"
            assert "disk full" in stopped["crash"]["message"]
            assert await client is None
        finally:
            await rt.stop()  # no-op once stopped; frees the thread if an assertion failed first


def _connect(proxy_addr: str, target: str) -> bytes:
    """Send CONNECT through the proxy; return the first response bytes (b'' if closed)."""
    import socket

    host, port = proxy_addr.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=5) as s:
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        try:
            return s.recv(4096)
        except OSError:
            return b""


def _connect_records(sink: FakeSink) -> list[dict[str, Any]]:
    return [
        w["state"] for w in sink.written_snapshot().values() if w["state"]["request"]["method"] == b"CONNECT"
    ]


async def test_connect_refused_by_script_is_recorded(tmp_path: Path) -> None:
    script = write_script(
        tmp_path,
        "from mitmproxy import http\n"
        "def http_connect(flow):\n"
        "    flow.response = http.Response.make(403, b'no')\n",
    )
    sink = FakeSink()
    async with running(sink, scripts=[script]) as rt:
        assert b" 403 " in await asyncio.to_thread(_connect, proxy(rt), "example.invalid:443")
        await wait_for(lambda: _connect_records(sink), what="CONNECT record")
        (state,) = _connect_records(sink)
        assert state["response"]["status_code"] == 403
        assert "403" in state["error"]["msg"]


async def test_connect_to_unreachable_upstream_is_recorded() -> None:
    from tests.a_helpers import free_port

    sink = FakeSink()
    async with running(sink, options={"connection_strategy": "eager"}) as rt:
        reply = await asyncio.to_thread(_connect, proxy(rt), f"127.0.0.1:{free_port()}")
        assert b" 502 " in reply
        await wait_for(lambda: _connect_records(sink), what="CONNECT record")
        (state,) = _connect_records(sink)
        assert state["response"]["status_code"] == 502 and state["error"]


async def test_connect_killed_by_script_is_recorded(tmp_path: Path) -> None:
    script = write_script(tmp_path, "def http_connect(flow):\n    flow.kill()\n")
    sink = FakeSink()
    async with running(sink, scripts=[script]) as rt:
        await asyncio.to_thread(_connect, proxy(rt), "example.invalid:443")
        await wait_for(lambda: _connect_records(sink), what="CONNECT record")
        (state,) = _connect_records(sink)
        assert "killed" in state["error"]["msg"].lower()


async def test_held_connect_resume_and_kill(tmp_path: Path) -> None:
    script = write_script(tmp_path, "def http_connect(flow):\n    flow.intercept()\n")
    sink = FakeSink()
    with upstream() as up:
        async with running(sink, scripts=[script]) as rt:
            target = f"127.0.0.1:{up.port}"
            # resumed: tunnel established, the CONNECT stops being tracked
            task = asyncio.create_task(asyncio.to_thread(_connect, proxy(rt), target))
            holding = await wait_for(lambda: held(rt), what="held CONNECT")
            await rt.resume([holding[0][0]])
            assert b" 200 " in await task
            await wait_for(lambda: holding[0][0] in sink.gone, what="on_gone")
            assert held(rt) == []
            assert rt._recorder is not None and not rt._recorder._live
            # killed: recorded with the reason
            task = asyncio.create_task(asyncio.to_thread(_connect, proxy(rt), target))
            holding = await wait_for(lambda: held(rt), what="held CONNECT")
            await rt.kill([holding[0][0]], "not allowed")
            await task
            await wait_for(lambda: _connect_records(sink), what="CONNECT record")
            (state,) = _connect_records(sink)
            assert "not allowed" in state["comment"]
            assert held(rt) == []


async def test_intercept_timeout_ignores_wall_clock_jumps(tmp_path: Path, monkeypatch: Any) -> None:
    import time as real_time

    from mitmproxy_mcp import recorder as recorder_mod

    class Jumped:  # the wall clock jumps an hour ahead; monotonic time does not
        monotonic = staticmethod(real_time.monotonic)

        @staticmethod
        def time() -> float:
            return real_time.time() + 3600

    sink = FakeSink()
    with upstream() as up:
        async with running(sink, scripts=[write_script(tmp_path, HOLD_REQUEST)], intercept_timeout=60) as rt:
            client = asyncio.create_task(asyncio.to_thread(try_fetch, proxy(rt), up.url("/hold"), 10))
            holding = await wait_for(lambda: held(rt), what="held flow")
            with monkeypatch.context() as m:  # undo() would also restore HOME and the data dir
                m.setattr(recorder_mod, "time", Jumped)
                await asyncio.sleep(1.5)  # at least one sweep
                assert held(rt) == holding
            await rt.resume([u for u, _ in holding])
            assert (await client) is not None


async def test_held_flow_killed_by_script_releases_the_connection(tmp_path: Path) -> None:
    """flow.kill() on a held flow clears `intercepted` without waking mitmproxy's
    wait_for_resume(); the connection must still be torn down promptly."""
    script = write_script(
        tmp_path,
        "import asyncio\n"
        "def request(flow):\n"
        "    flow.intercept()\n"
        "    asyncio.get_running_loop().call_later(0.3, flow.kill)\n",
    )
    sink = FakeSink()
    with upstream() as up:
        async with running(sink, scripts=[script]) as rt:
            started = asyncio.get_running_loop().time()
            assert await asyncio.to_thread(try_fetch, proxy(rt), up.url("/x"), 8) is None
            assert asyncio.get_running_loop().time() - started < 4
            assert held(rt) == []
            await wait_for(lambda: sink.written_snapshot(), what="killed flow written")


def test_incremental_byte_counts_match_a_full_count(tmp_path: Path) -> None:
    from mitmproxy import tcp
    from mitmproxy.test import tflow

    from mitmproxy_mcp.contracts import light_state
    from mitmproxy_mcp.recorder import Recorder

    rec = Recorder(FakeSink(), lambda exc: None, tmp_path / "f.mitm")
    f = tflow.ttcpflow()
    for step in range(3):
        f.messages.append(tcp.TCPMessage(step % 2 == 0, b"x" * (step + 1)))
        got = rec._light_state(f)
        assert (got["bytes_up"], got["bytes_down"]) == (
            light_state(f)["bytes_up"],
            light_state(f)["bytes_down"],
        )
    f.messages = f.messages[:1]  # replaced by a script: recount
    got = rec._light_state(f)
    assert (got["bytes_up"], got["bytes_down"]) == (light_state(f)["bytes_up"], light_state(f)["bytes_down"])


async def test_written_byte_counts_follow_script_edits_of_old_messages(tmp_path: Path) -> None:
    from mitmproxy import tcp
    from mitmproxy.test import tflow

    from mitmproxy_mcp.recorder import Recorder

    sink = FakeSink()
    rec = Recorder(sink, lambda exc: None, tmp_path / "f.mitm")
    rec._open()
    f = tflow.ttcpflow()
    live = rec._light_state(f)  # counted incrementally
    f.messages[0] = tcp.TCPMessage(f.messages[0].from_client, b"1")  # a script edits an old message
    rec._write(f)
    written = sink.written_snapshot()[f.id]["state"]
    assert (written["bytes_up"], written["bytes_down"]) != (live["bytes_up"], live["bytes_down"])
    assert written["bytes_up"] == sum(len(m.content) for m in f.messages if m.from_client)
    assert written["bytes_down"] == sum(len(m.content) for m in f.messages if not m.from_client)
    assert f.id not in rec._byte_counts
    assert rec._fo is not None
    rec._fo.close()


WS_101 = """
from mitmproxy import http

def request(flow):
    flow.response = http.Response.make(
        101, headers={"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Accept": "x"}
    )

def response(flow):
    if "kill" in flow.request.path:
        flow.kill()
    elif "hold" in flow.request.path:
        flow.intercept()
"""


def _ws_upgrade(proxy_addr: str, path: str) -> Any:
    import socket

    host, port = proxy_addr.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=5)
    s.sendall(
        f"GET http://example.invalid{path} HTTP/1.1\r\nHost: example.invalid\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n".encode()
    )
    return s


async def test_websocket_upgrade_killed_at_response_is_written(tmp_path: Path) -> None:
    """mitmproxy fires no further hook (no error, no websocket_start/end) for a 101 killed in the
    response hook; it must not stay 'live' until stop."""
    sink = FakeSink()
    async with running(sink, scripts=[write_script(tmp_path, WS_101)]) as rt:
        with _ws_upgrade(proxy(rt), "/kill"):
            w = await wait_for(lambda: sink.written_snapshot(), what="killed upgrade written")
        assert next(iter(w.values()))["state"]["error"]["msg"] == "Connection killed."
        with _ws_upgrade(proxy(rt), "/hold"):
            holding = await wait_for(lambda: held(rt), what="held upgrade")
            await rt.kill([holding[0][0]], "no")
            await wait_for(lambda: len(sink.written_snapshot()) == 2, what="agent-killed upgrade written")


async def test_finished_bodies_are_collected_without_waiting_for_cpython_gc(monkeypatch: Any) -> None:
    # mitmproxy's layers form reference cycles; with the automatic GC off (it rarely runs when a few
    # large bodies arrive), only the recorder's bytes-triggered collection frees the finished flow.
    import gc

    from mitmproxy_mcp import recorder

    monkeypatch.setattr(recorder, "_GC_AFTER_BYTES", 1)
    monkeypatch.setattr(recorder, "_SWEEP_INTERVAL", 0.1)
    monkeypatch.setattr(recorder, "_GC_RETRY_MAX", 0.2)

    def live_flows() -> int:  # only this test's flow: other tests may keep theirs alive
        return sum(isinstance(o, http.HTTPFlow) and o.request.path == "/gc-probe" for o in gc.get_objects())

    gc.collect()
    gc.disable()
    try:
        with upstream() as up:
            async with running() as rt:
                assert (await asyncio.to_thread(fetch, proxy(rt), up.url("/gc-probe")))[0] == 200
                await wait_for(lambda: live_flows() == 0, what="the finished flow to be freed", timeout=10)
    finally:
        gc.enable()


def test_collection_retries_while_recorded_bodies_are_still_referenced(monkeypatch: Any) -> None:
    import gc

    from mitmproxy.test import tflow

    from mitmproxy_mcp import recorder

    monkeypatch.setattr(recorder, "_GC_AFTER_BYTES", 1)
    calls: list[float] = []
    real_collect = gc.collect
    monkeypatch.setattr(gc, "collect", lambda: calls.append(0) or real_collect())
    rec = recorder.Recorder(FakeSink(), lambda exc: None, Path("/nonexistent"))
    flow = tflow.tflow(resp=True)  # still referenced here, like a body still being sent
    rec._gc_debt, _ = 10, rec._gc_flows.add(flow)
    rec._collect(100.0)
    assert len(calls) == 1 and rec._gc_debt > 0 and rec._gc_next == 101.0 and rec._gc_retry == 2.0
    rec._collect(101.0)
    assert rec._gc_next == 103.0  # backing off
    del flow
    rec._collect(103.0)
    assert rec._gc_debt == 0 and rec._gc_retry == 1.0  # nothing left: no more collections


def test_sweep_flushes_throttled_live_updates(tmp_path: Path, monkeypatch: Any) -> None:
    from mitmproxy import tcp
    from mitmproxy.test import tflow

    from mitmproxy_mcp import recorder

    sink = FakeSink()
    rec = recorder.Recorder(sink, lambda exc: None, tmp_path / "f.mitm")
    monkeypatch.setattr(rec, "_timeout", lambda: 0)
    rec._open()
    try:
        flow = tflow.ttcpflow()
        initial_count = len(flow.messages)
        rec.tcp_start(flow)
        assert len(sink.live) == 1
        assert sink.live[-1][1]["messages_count"] == initial_count
        t0 = rec._last_report[flow.id]

        # Rapid burst within _REPORT_INTERVAL is throttled and marked dirty.
        flow.messages.append(tcp.TCPMessage(True, b"ping"))
        rec.tcp_message(flow)
        flow.messages.append(tcp.TCPMessage(False, b"pong!"))
        rec.tcp_message(flow)
        assert len(sink.live) == 1
        assert flow.id in rec._dirty

        # Before _REPORT_INTERVAL elapses, sweep does not flush yet.
        rec.sweep(now=t0 + recorder._REPORT_INTERVAL / 2)
        assert len(sink.live) == 1
        assert flow.id in rec._dirty

        # Once _REPORT_INTERVAL elapses, sweep flushes the final counts and clears dirty.
        rec.sweep(now=t0 + recorder._REPORT_INTERVAL)
        assert len(sink.live) == 2
        uuid, state, _ = sink.live[-1]
        assert uuid == flow.id
        assert state["messages_count"] == initial_count + 2
        assert state["bytes_up"] == sum(len(m.content) for m in flow.messages if m.from_client)
        assert state["bytes_down"] == sum(len(m.content) for m in flow.messages if not m.from_client)
        assert flow.id not in rec._dirty

        # A subsequent sweep with no new updates does not re-report.
        rec.sweep(now=t0 + 2 * recorder._REPORT_INTERVAL)
        assert len(sink.live) == 2

        # A throttled update followed by flow end clears dirty and never re-reports as live.
        flow.messages.append(tcp.TCPMessage(True, b"bye"))
        rec.tcp_message(flow)
        assert flow.id in rec._dirty
        rec.tcp_end(flow)
        assert flow.id not in rec._dirty
        assert flow.id in sink.written_snapshot()
        rec.sweep(now=t0 + 10 * recorder._REPORT_INTERVAL)
        assert len(sink.live) == 2
    finally:
        if rec._fo is not None:
            rec._fo.close()


async def test_kill_flow_preserves_existing_script_comment(tmp_path: Path) -> None:
    sink = FakeSink()
    script = write_script(
        tmp_path,
        "def request(flow):\n"
        "    if flow.request.path.startswith('/hold'):\n"
        "        flow.comment = 'flagged by audit.py'\n"
        "        flow.intercept()\n",
    )
    with upstream() as up:
        async with running(sink, scripts=[script]) as rt:
            task = asyncio.create_task(asyncio.to_thread(try_fetch, proxy(rt), up.url("/hold")))
            uuid = (await wait_for(lambda: held(rt), what="intercepted"))[0][0]
            result = await rt.kill([uuid], "not allowed")
            assert result == {"killed": [uuid], "not_found": []}
            assert await task is None
            w = await wait_for(lambda: sink.written_snapshot().get(uuid), what="write")
            assert (
                read_flow(w["path"], w["offset"], w["length"]).comment
                == "flagged by audit.py; killed by agent: not allowed"
            )
