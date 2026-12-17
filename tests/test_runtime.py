import asyncio
import contextlib
import os
import socket
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from mitmproxy_mcp.runtime import FORBIDDEN_OPTIONS, InstanceError, ProxyRuntime, StartParams
from tests.a_helpers import (
    FakeSink,
    fetch,
    free_port,
    new_capture,
    params,
    proxy,
    running,
    start,
    try_fetch,
    upstream,
    wait_for,
    write_script,
)


def _fds() -> int:
    return len(os.listdir("/dev/fd")) if os.path.isdir("/dev/fd") else 0


async def test_start_stop_three_times_same_port_no_leaks() -> None:
    port = free_port()
    sink = FakeSink()
    rt = ProxyRuntime(sink)
    baseline: tuple[int, int] | None = None
    with upstream() as up:
        for i in range(3):
            info = await start(rt, params(listen_port=port))
            assert info["proxy"] == f"127.0.0.1:{port}"
            assert (await asyncio.to_thread(fetch, info["proxy"], up.url(f"/{i}")))[0] == 200
            stopped = await rt.stop()
            assert stopped is not None and stopped["stopped"] == "clean"
            assert rt.state == "stopped"
            if baseline is None:
                baseline = (_fds(), threading.active_count())
        assert baseline is not None
        # The local origin closes its side of upstream keep-alive sockets asynchronously; allow it to settle.
        for _ in range(40):
            if (_fds(), threading.active_count()) <= baseline:
                break
            await asyncio.sleep(0.05)
        assert (_fds(), threading.active_count()) <= baseline
    assert await rt.stop() is None
    # the port is really released
    with socket.socket() as s:
        if sys.platform != "win32":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # ignore TIME_WAIT, not listeners
        s.bind(("127.0.0.1", port))


async def test_start_twice_is_an_error_and_stop_when_stopped_is_none() -> None:
    async with running() as rt:
        with pytest.raises(InstanceError, match="already"):
            await start(rt, params())
        assert rt.state == "running"
    fresh = ProxyRuntime(FakeSink())
    assert await fresh.stop() is None
    with pytest.raises(InstanceError, match="not running"):
        await fresh.resume(["x"])


async def test_start_result_and_status(data_dir: Path) -> None:
    async with running(intercept_timeout=7) as rt:
        status = rt.status()
        assert status["state"] == "running"
        assert status["intercept_timeout"] == 7 == rt.intercept_timeout
        assert status["listening"] == [status["proxy"]]
        recording = Path(status["recording"])
        assert recording.parent == data_dir / "test-captures" and recording.name.endswith("-test.mitm")
        assert Path(status["log_file"]) == recording.with_suffix(".log")
        assert status["heartbeat_age_s"] < 3
        assert "intercepted" not in status and status["recent_errors"] == []
    assert rt.status()["state"] == "stopped"


async def test_startup_failure_when_port_is_taken(data_dir: Path) -> None:
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen()
        port = blocker.getsockname()[1]
        rt = ProxyRuntime(FakeSink(), join_timeout=5)
        capture = new_capture()
        with pytest.raises(
            InstanceError, match=r"(?i)address already in use|errno 48|errno 98|errno 10048"
        ) as e:
            await start(rt, params(listen_port=port), capture)
        assert "Failed to start" in str(e.value)
        assert rt.state == "stopped"
        assert not [t for t in threading.enumerate() if t.name == "mitmproxy-proxy"]
        # the run never recorded anything: the empty capture and its log are removed
        assert not capture.exists() and not capture.with_suffix(".log").exists()
        assert rt.recording is None
        # and a later start on a free port works
        await start(rt, params())
        await rt.stop()


async def test_startup_timeout_with_blocked_script_never_serves(tmp_path: Path, data_dir: Path) -> None:
    """start() times out while a script import blocks the proxy thread: it must report a clean
    InstanceError, keep refusing while the thread lives, and the thread must shut down instead of
    serving once unblocked."""
    import logging

    port = free_port()
    script = write_script(tmp_path, "import time\ntime.sleep(2.5)\n")
    handlers_before = list(logging.getLogger().handlers)
    rt = ProxyRuntime(FakeSink(), join_timeout=0.3, startup_timeout=0.5)
    with pytest.raises(InstanceError, match="did not start") as e:
        await start(rt, params(listen_port=port, scripts=[script]))
    assert "still blocked" in str(e.value)
    assert rt.state == "stopping"
    with pytest.raises(InstanceError, match="not exited"):
        await start(rt, params())
    await wait_for(lambda: rt.state == "stopped", timeout=10, what="blocked thread exit")
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # ignore TIME_WAIT, not listeners
        s.bind(("127.0.0.1", port))  # the aborted proxy released (or never kept) its port
    async with running() as rt2:
        assert rt2.state == "running"
    # a later start on the same runtime works and does not leak the old log handler
    await start(rt, params())
    await rt.stop()
    assert logging.getLogger().handlers == handlers_before


async def test_invalid_start_options() -> None:
    rt = ProxyRuntime(FakeSink())
    with pytest.raises(InstanceError, match="bogus"):
        await start(rt, params(options={"bogus": 1}))
    with pytest.raises(InstanceError, match="confdir"):
        await start(rt, params(options={"confdir": "/tmp"}))
    with pytest.raises(InstanceError):
        await start(rt, params(mode=["nonsense"]))
    with pytest.raises(ValidationError, match="http2"):  # a mitmproxy option, not a start field
        StartParams.model_validate({"http2": False})
    assert rt.state == "stopped"


async def test_params_schema() -> None:
    with pytest.raises(ValidationError):
        StartParams.model_validate({"save_flows": True})
    with pytest.raises(ValidationError):
        StartParams.model_validate({"label": "x"})  # captures are named by the workspace now
    schema = StartParams.model_json_schema()
    assert all("description" in p for p in schema["properties"].values())
    assert "required" not in schema and set(schema["properties"]) == {"options"}


async def test_heartbeat_detects_blocked_proxy_thread(tmp_path: Path) -> None:
    script = write_script(
        tmp_path,
        "import time\ndef request(flow):\n    if flow.request.path == '/block':\n        time.sleep(4)\n",
    )
    with upstream() as up:
        async with running(scripts=[script], heartbeat_stale_after=1.5) as rt:
            task = asyncio.create_task(asyncio.to_thread(fetch, proxy(rt), up.url("/block")))
            await wait_for(lambda: rt.state == "unresponsive", what="unresponsive")
            assert "restart" in rt.status()["hint"]
            with pytest.raises(InstanceError, match="unresponsive"):
                await rt.options_get(["listen_port"])
            with pytest.raises(InstanceError, match="already unresponsive"):
                await start(rt, params())
            assert (await task)[0] == 200
            await wait_for(lambda: rt.state == "running", what="recovery")


async def test_options_set_and_get_errors() -> None:
    async with running() as rt:
        with pytest.raises(InstanceError, match="cannot be changed"):
            await rt.options_set({"hardump": "/tmp/all.har"})  # would overwrite any file on stop
        for name in (*FORBIDDEN_OPTIONS, "mcp_intercept_timeout"):
            with pytest.raises(InstanceError, match="cannot be changed"):
                await rt.options_set({name: 1})
        with pytest.raises(InstanceError, match="nonexistent"):
            await rt.options_set({"nonexistent": 1})
        with pytest.raises(InstanceError):
            await rt.options_set({"http2": "maybe"})
        with pytest.raises(InstanceError, match="Unknown option"):
            await rt.options_get(["nonexistent"])
        with pytest.raises(InstanceError, match="Unknown option"):
            await rt.options_get(["mcp_intercept_timeout"])
        result = await rt.options_set({"ssl_insecure": True})
        assert result == {"options": {"ssl_insecure": True}, "errors": []}
        assert (await rt.options_get(["ssl_insecure", "store_streamed_bodies"]))["options"] == {
            "ssl_insecure": True,
            "store_streamed_bodies": True,
        }
        # server-managed streaming options are reachable under their start-parameter names
        assert (await rt.options_get(["response_streaming"]))["options"] == {"response_streaming": "types"}
        result = await rt.options_set({"response_streaming": "off", "stream_content_types": ["text/csv"]})
        assert result["options"] == {"response_streaming": "off", "stream_content_types": ["text/csv"]}
        with pytest.raises(InstanceError):
            await rt.options_set({"response_streaming": "sometimes"})


def _chain(rt: ProxyRuntime) -> list[str]:
    assert rt._master is not None
    return [type(a).__name__ for a in rt._master.addons.chain]


async def test_addon_chain_order_and_scripts_change(tmp_path: Path) -> None:
    async with running() as rt:
        chain = _chain(rt)
        assert chain[-1] == "Recorder"
        assert chain.index("StreamingAddon") == chain.index("ScriptLoader") - 1
        for forbidden in ("ErrorCheck", "Dumper", "KeepServing", "ReadFileStdin", "CommandHistory"):
            assert forbidden not in chain
        assert rt._master is not None
        assert rt._master.options.save_stream_file is None
        assert rt._master.addons.get("save").stream is None  # type: ignore[union-attr]

        script = write_script(tmp_path, "def request(flow):\n    pass\n")
        assert (await rt.options_set({"scripts": [script]}))["errors"] == []
        assert _chain(rt) == chain
        assert (await rt.options_set({"scripts": []}))["errors"] == []
        assert _chain(rt) == chain


async def test_script_syntax_error_is_reported_by_options_set(tmp_path: Path) -> None:
    bad = write_script(tmp_path, "def request(flow)\n    pass\n", "bad.py")
    async with running() as rt:
        result = await rt.options_set({"scripts": [bad]})
        assert any("bad.py" in e and "SyntaxError" in e and "line 1" in e for e in result["errors"]), result
        runtime_error = write_script(tmp_path, "x = 1\nraise ImportError('nope')\n", "boom.py")
        result = await rt.options_set({"scripts": [runtime_error]})
        assert any("ImportError: nope" in e and "boom.py:2" in e for e in result["errors"]), result
        assert rt.status()["recent_errors"]
        assert rt.state == "running"


async def test_slow_script_load_error_is_reported_by_options_set(tmp_path: Path) -> None:
    slow_boom = write_script(
        tmp_path,
        "import time\ntime.sleep(0.35)\nraise RuntimeError('late failure')\n",
        "slow_boom.py",
    )
    async with running() as rt:
        result = await rt.options_set({"scripts": [slow_boom]})
        assert any("RuntimeError: late failure" in e and "slow_boom.py:3" in e for e in result["errors"]), (
            result
        )
        assert rt.state == "running"


async def test_proxy_log_has_only_proxy_thread_records(tmp_path: Path) -> None:
    import logging

    script = write_script(
        tmp_path,
        "import logging\nlogging.getLogger('myscript').info('hello from script')\n"
        "def request(flow):\n    logging.getLogger('myscript').warning('saw ' + flow.request.path)\n",
    )
    with upstream() as up:
        async with running(scripts=[script]) as rt:
            logging.getLogger("elsewhere").warning("main thread noise")
            await asyncio.to_thread(fetch, proxy(rt), up.url("/seen"))
            log_file = Path(rt.status()["log_file"])
            await wait_for(lambda: "saw /seen" in log_file.read_text(), what="script log line")
            ring = rt.status()["recent_errors"]
            assert [r["message"] for r in ring] == ["saw /seen"]
            assert set(ring[0]) == {"time", "level", "logger", "message"}
    text = log_file.read_text()
    first = text.splitlines()[0]
    assert first.split(" start ", 1)[1].startswith('{"options":')
    assert "hello from script" in text
    assert "Loading script" in text
    assert "main thread noise" not in text
    # handler is removed again
    assert not any(type(h).__name__ == "_ProxyThreadLogHandler" for h in logging.getLogger().handlers)


async def test_unexpected_loop_exit_is_a_crash() -> None:
    rt = ProxyRuntime(FakeSink(), join_timeout=5)
    await start(rt, params())
    assert rt._master is not None
    rt._master.shutdown()  # as a script calling ctx.master.shutdown() would
    await wait_for(lambda: rt.state == "crashed", what="crashed")
    assert "exited unexpectedly" in rt.status()["crash"]["message"]
    stopped = await rt.stop()
    assert stopped is not None and stopped["stopped"] == "crashed"
    # crashed instances are replaced on start
    await start(rt, params())
    assert rt.state == "running"
    await rt.stop()


async def test_live_state_resume_and_intercepted(tmp_path: Path) -> None:
    script = write_script(
        tmp_path, "def request(flow):\n    if flow.request.path == '/hold':\n        flow.intercept()\n"
    )
    sink = FakeSink()

    def held() -> list[str]:
        with sink.lock:
            return [u for u, _, since in sink.live if since is not None]

    with upstream() as up:
        async with running(sink, scripts=[script]) as rt:
            task = asyncio.create_task(asyncio.to_thread(fetch, proxy(rt), up.url("/hold")))
            uuid = (await wait_for(held, what="intercepted"))[0]
            state = await rt.live_state(uuid)
            assert state is not None and state["request"]["path"] == b"/hold" and state["intercepted"]
            assert await rt.live_state("nope") is None
            assert await rt.resume(["nope"]) == {"resumed": [], "not_found": ["nope"]}
            assert (await rt.resume([uuid]))["resumed"] == [uuid]
            assert (await task) == (200, b"ok /hold")
            await wait_for(lambda: uuid in sink.written_snapshot(), what="written")
            assert await rt.live_state(uuid) is None  # written, no longer live


async def test_ipv6_listen_address_is_bracketed() -> None:
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
    except OSError:
        pytest.skip("no IPv6 loopback")
    async with running(listen_host="::1") as rt:
        proxy_addr = rt.status()["proxy"]
        assert proxy_addr.startswith("[::1]:")
        with socket.create_connection(("::1", int(proxy_addr.rsplit(":", 1)[1])), timeout=3):
            pass


async def test_recording_files_are_private() -> None:
    import stat
    import sys

    with upstream() as up:
        async with running() as rt:
            await asyncio.to_thread(fetch, proxy(rt), up.url("/x"))
            status = rt.status()
            await wait_for(lambda: Path(status["recording"]).stat().st_size > 0, what="flow written")
            for key in ("recording", "log_file"):
                path = Path(status[key])
                assert path.exists(), key
                if sys.platform != "win32":
                    assert stat.S_IMODE(path.stat().st_mode) == 0o600, key


async def test_script_logging_an_error_does_not_abort_start(tmp_path: Path) -> None:
    script = write_script(
        tmp_path, "import logging\nlogging.getLogger('myscript').error('config missing, using defaults')\n"
    )
    async with running(scripts=[script]) as rt:
        assert rt.state == "running"
        await wait_for(lambda: rt.status()["recent_errors"], what="logged error")
        assert "config missing" in rt.status()["recent_errors"][0]["message"]


async def test_start_options_accept_aliases_and_timeout_must_not_be_negative() -> None:
    opts = {"intercept_timeout": 9, "response_streaming": "off", "http2": False, "tcp_hosts": ["x:5222"]}
    async with running(options=opts) as rt:
        assert rt.intercept_timeout == 9
        got = await rt.options_get(list(opts))
        assert got["options"] == opts
        with pytest.raises(InstanceError, match=">= 0"):
            await rt.options_set({"intercept_timeout": -1})
        assert rt.intercept_timeout == 9


async def test_blocked_stop_waits_join_timeout_once(tmp_path: Path) -> None:
    script = write_script(tmp_path, "import time\ndef request(flow):\n    time.sleep(3)\n")
    rt = ProxyRuntime(FakeSink(), join_timeout=1.0)
    with upstream() as up:
        await start(rt, params(scripts=[script]))
        client = asyncio.create_task(asyncio.to_thread(try_fetch, proxy(rt), up.url("/x"), 10))
        await asyncio.sleep(0.5)  # the proxy thread is now blocked in the script
        started = asyncio.get_running_loop().time()
        stopped = await rt.stop()
        assert stopped is not None and stopped["stopped"] == "join timeout"
        assert asyncio.get_running_loop().time() - started < 1.8  # not 2 x join_timeout
        await client
        await wait_for(lambda: rt.state == "stopped", timeout=10, what="thread exit")
        await rt.stop()


@pytest.mark.parametrize("bad", ["bad", None])
async def test_invalid_alias_value_leaks_nothing(bad: object, data_dir: Path) -> None:
    import logging

    handlers = list(logging.getLogger().handlers)
    rt = ProxyRuntime(FakeSink(), join_timeout=5)
    capture = new_capture()
    with pytest.raises(InstanceError, match=r"(?i)invalid options"):
        await start(rt, params(options={"intercept_timeout": bad}), capture)
    assert logging.getLogger().handlers == handlers
    assert rt.state == "stopped"
    assert not [t for t in threading.enumerate() if t.name == "mitmproxy-proxy"]
    assert not capture.exists()


async def test_start_aborted_during_server_setup_releases_mitmproxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Master.run returns without done() when shutdown comes while servers are being set up; the
    runtime must still run done() (it removes mitmproxy's root log handler, which holds the master)."""
    import logging

    from mitmproxy.addons import proxyserver

    async def slow_setup(self: Any) -> bool:
        await asyncio.sleep(3)
        return True

    monkeypatch.setattr(proxyserver.Proxyserver, "setup_servers", slow_setup)
    handlers_before = list(logging.getLogger().handlers)
    rt = ProxyRuntime(FakeSink(), join_timeout=5, startup_timeout=0.3)
    with pytest.raises(InstanceError, match="did not start"):
        await start(rt, params())
    assert rt.state == "stopped"
    assert logging.getLogger().handlers == handlers_before


async def test_start_with_a_broken_script_fails(tmp_path: Path, data_dir: Path) -> None:
    script = write_script(tmp_path, "def broken(:\n", "bad.py")
    rt = ProxyRuntime(FakeSink(), join_timeout=5)
    with pytest.raises(InstanceError, match=r"(?s)Failed to start.*bad\.py.*SyntaxError"):
        await start(rt, params(scripts=[script]))
    assert rt.state == "stopped"


async def test_unwritable_recording_fails_the_start_without_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    from mitmproxy_mcp import recorder as recorder_mod

    def refuse(path: Any, **kw: Any) -> Any:
        raise PermissionError("read-only filesystem")

    monkeypatch.setattr(recorder_mod, "open_private_append", refuse)
    rt = ProxyRuntime(FakeSink(), join_timeout=5)
    with pytest.raises(InstanceError, match="read-only filesystem"):
        await start(rt, params())
    assert rt.state == "stopped" and "crash" not in rt.status()


async def test_intercept_timeout_follows_script_changes(tmp_path: Path) -> None:
    script = write_script(
        tmp_path,
        "from mitmproxy import ctx\n\ndef request(flow):\n    ctx.options.mcp_intercept_timeout = 7\n",
    )
    with upstream() as up:
        async with running(scripts=[script]) as rt:
            await asyncio.to_thread(fetch, proxy(rt), up.url("/x"))
            await wait_for(lambda: rt.intercept_timeout == 7, what="script-set timeout")
            assert rt.status()["intercept_timeout"] == 7


async def test_start_refuses_while_a_crashed_thread_is_still_alive(tmp_path: Path) -> None:
    script = write_script(tmp_path, "import time\ndef request(flow):\n    time.sleep(2)\n")
    rt = ProxyRuntime(FakeSink(), join_timeout=0.5)
    with upstream() as up:
        await start(rt, params(scripts=[script]))
        client = asyncio.create_task(asyncio.to_thread(try_fetch, proxy(rt), up.url("/x"), 10))
        await asyncio.sleep(0.3)  # the proxy thread is now blocked in the script
        rt._record_crash("simulated recorder failure", "")  # as _on_recorder_failure does
        with pytest.raises(InstanceError, match="has not exited yet"):
            await start(rt, params())
        assert rt.state == "crashed"
        await client
        await rt.stop()
        assert rt.state == "stopped"


async def test_start_log_masks_credentials(data_dir: Path) -> None:
    async with running(upstream_auth="user:s3cret-up", proxyauth="u:s3cret-pa") as rt:
        log = Path(rt.status()["log_file"]).read_text().splitlines()[0]
    assert "s3cret" not in log and "<redacted>" in log and '"upstream_auth"' in log


def test_option_catalog_includes_server_addons() -> None:
    from mitmproxy_mcp.recorder import DEFAULT_INTERCEPT_TIMEOUT
    from mitmproxy_mcp.runtime import option_catalog

    catalog = option_catalog()
    assert catalog["intercept_timeout"]["default"] == DEFAULT_INTERCEPT_TIMEOUT
    assert catalog["response_streaming"]["default"] == "types"
    assert "stream_content_types" in catalog
    assert not any(name in FORBIDDEN_OPTIONS or name.startswith("mcp_") for name in catalog)


async def test_slow_startup_reports_starting_and_refreshes_heartbeat(tmp_path: Path) -> None:
    script = write_script(tmp_path, "import time\ntime.sleep(0.4)\n")
    rt = ProxyRuntime(FakeSink(), heartbeat_stale_after=0.15)
    start_task = asyncio.create_task(start(rt, params(scripts=[script])))
    try:
        await wait_for(lambda: rt.state == "starting", timeout=2, what="starting state")
        await asyncio.sleep(0.25)
        assert not start_task.done()
        assert rt.state == "starting"
        with pytest.raises(InstanceError, match="already starting"):
            await rt.preflight(params())
        with pytest.raises(InstanceError, match=r"not running.*starting"):
            await rt.options_get(["listen_port"])
        await start_task
        assert rt.state == "running"
        got = await rt.options_get(["listen_port"])
        assert "listen_port" in got["options"]
    finally:
        if not start_task.done():
            start_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, InstanceError):
                await start_task
        await rt.stop()


async def test_on_state_change_called_on_stop_and_crash() -> None:
    states: list[str] = []

    def on_change() -> None:
        states.append(rt.state)

    rt = ProxyRuntime(FakeSink(), join_timeout=5, on_state_change=on_change)
    await start(rt, params())
    states.clear()
    stopped = await rt.stop()
    assert stopped is not None and stopped["stopped"] == "clean"
    assert "stopped" in states

    # Crash triggers on_state_change with state == "crashed".
    await start(rt, params())
    states.clear()
    assert rt._master is not None
    rt._master.shutdown()
    await wait_for(lambda: rt.state == "crashed", what="crashed")
    assert "crashed" in states
    await rt.stop()

    # Exceptions raised by on_state_change are suppressed and do not disrupt stop.
    def explode() -> None:
        raise RuntimeError("boom")

    rt2 = ProxyRuntime(FakeSink(), join_timeout=5, on_state_change=explode)
    await start(rt2, params())
    stopped2 = await rt2.stop()
    assert stopped2 is not None and stopped2["stopped"] == "clean"
    assert rt2.state == "stopped"


def test_failed_startup_future_never_reports_running() -> None:
    rt = ProxyRuntime(FakeSink())
    blocker = threading.Event()
    t = threading.Thread(target=blocker.wait, daemon=True)
    t.start()
    try:
        rt._thread = t
        rt._running.set_exception(InstanceError("bad option"))
        assert rt.state == "starting"
    finally:
        blocker.set()
        t.join(5)
