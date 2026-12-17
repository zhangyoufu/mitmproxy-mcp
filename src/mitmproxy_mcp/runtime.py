"""ProxyRuntime: runs mitmproxy in-process on a dedicated thread with its own event loop."""

import asyncio
import collections
import concurrent.futures
import contextlib
import functools
import json
import logging
import threading
import time
import traceback
import types
from typing import IO, Any, Literal
lazy from collections.abc import Callable, Coroutine
lazy from pathlib import Path

import anyio
from mitmproxy import addonmanager, exceptions, options
from mitmproxy import master as mmaster
from mitmproxy.addons import command_history, default_addons, script
from pydantic import BaseModel, ConfigDict, Field

from mitmproxy_mcp import recordings
from mitmproxy_mcp.files import open_private_append
from mitmproxy_mcp.meta import format_addr
from mitmproxy_mcp.recorder import DEFAULT_INTERCEPT_TIMEOUT, Recorder
from mitmproxy_mcp.streaming import StreamingAddon
lazy from mitmproxy_mcp.contracts import FlowState, IndexSink

logger = logging.getLogger(__name__)

# hardump: SaveHar keeps every flow in memory and writes them to any path on shutdown (flows.mitm too).
FORBIDDEN_OPTIONS = frozenset(
    {"confdir", "save_stream_file", "save_stream_filter", "store_streamed_bodies", "hardump"}
)
CALL_TIMEOUT = 5.0
_STARTUP_TIMEOUT = 30.0
_JOIN_TIMEOUT = 10.0
_DRAIN_TIMEOUT = 2.0  # seconds to let cancelled client connections finish on stop
_QUIET_LOGGERS = ("hpack", "quic", "asyncio")
_ERROR_RING = 50
_STILL_BUSY = (
    "The proxy thread is still blocked (e.g. in a slow script import); it shuts down without serving "
    "as soon as it is unblocked. status shows 'stopping' until then."
)

State = Literal["stopped", "starting", "running", "stopping", "crashed", "unresponsive"]


class InstanceError(Exception):
    """A problem the agent can act on (bad parameters, nothing running, proxy unresponsive...)."""


# Server-managed settings the agent may change at runtime under a friendly name.
OPTION_ALIASES = {
    "intercept_timeout": "mcp_intercept_timeout",
    "response_streaming": "mcp_response_streaming",
    "stream_content_types": "mcp_stream_content_types",
}


def _check_option_names(names: Any) -> None:
    for name in names:
        if name in OPTION_ALIASES:
            continue
        if name in FORBIDDEN_OPTIONS or name.startswith("mcp_"):
            raise InstanceError(f"Option {name!r} is managed by the server and cannot be changed.")


# Where the server's defaults differ from mitmproxy's (a local-only proxy whose streaming APIs stay
# real time); the agent's `options` override them.
SERVER_DEFAULTS: dict[str, Any] = {
    "listen_host": "127.0.0.1",
    "listen_port": 8080,
    "stream_large_bodies": "1m",
}


# What differs for these options when mitmproxy runs inside this server.
_SERVER_NOTES = {
    "listen_host": "Server default: 127.0.0.1 (mitmproxy: all interfaces).",
    "listen_port": (
        "Server default: 8080. Used by listeners whose mode has no @port; changing it while running does not "
        "rebind (change mode instead)."
    ),
    "mode": (
        "Each entry is a listener; all of them record to the same file. options_set replaces the list: "
        "listeners that stay keep running; connections already open on a removed listener keep working "
        "(and are recorded)."
    ),
    "scripts": (
        "Scripts run inside this server process (a blocking call freezes the proxy, os._exit kills the "
        "server); edits are hot-reloaded. A script that fails to load in proxy_start makes it fail; a later "
        "load failure is logged and the script is inactive (fail open)."
    ),
    "stream_large_bodies": (
        "Server default: 1m. Streamed bodies are recorded anyway (store_streamed_bodies is always on): "
        "mitmproxy keeps them in memory until the flow ends and the record is written, peaking at about 3.5x "
        "the body size (this server process); keep large downloads out with ignore_hosts/allow_hosts. "
        "A streamed request body reaches the upstream before the request hook runs, so it cannot be held."
    ),
    "body_size_limit": "Flows above the limit are KILLED with an error, not just left unrecorded.",
}


def _type_name(typespec: Any) -> str:
    if isinstance(typespec, type):
        return typespec.__name__
    return str(typespec).replace("typing.", "").replace("collections.abc.", "")


def _mitmproxy_addons() -> list[Any]:
    """mitmdump's default addons minus CommandHistory: there is no command prompt here, and its done()
    rewrites ~/.mitmproxy/command_history (the user's mitmproxy history) once it has 1024 lines."""
    return [a for a in default_addons() if not isinstance(a, command_history.CommandHistory)]


@functools.cache
def option_catalog() -> dict[str, dict[str, Any]]:
    """Every option the agent may set: type, default (the server's where it differs), choices, help.

    Built from the addons' own option definitions without creating a Master (that would replace
    mitmproxy's global ctx of a running proxy)."""
    opts = options.Options()
    loader = addonmanager.Loader(types.SimpleNamespace(options=opts))
    for addon in _mitmproxy_addons():
        if hasattr(addon, "load"):
            addon.load(loader)
    StreamingAddon.load(loader)
    Recorder.load(loader)
    aliases = {real: alias for alias, real in OPTION_ALIASES.items()}
    catalog: dict[str, dict[str, Any]] = {}
    for real, opt in sorted(opts.items()):
        name = aliases.get(real, real)
        if real in FORBIDDEN_OPTIONS or name.startswith("mcp_"):
            continue
        help_text = " ".join(opt.help.split())
        if note := _SERVER_NOTES.get(name):
            help_text = f"{help_text} {note}"
        entry: dict[str, Any] = {
            "type": _type_name(opt.typespec),
            "default": _jsonable(SERVER_DEFAULTS.get(name, opt.default)),
            "help": help_text,
        }
        if opt.choices:
            entry["choices"] = list(opt.choices)
        catalog[name] = entry
    return catalog


def _jsonable(value: Any) -> Any:
    try:
        json.dumps(value)
        return value
    except TypeError:
        return list(value) if isinstance(value, tuple | set | frozenset) else str(value)


class StartParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    options: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "mitmproxy options as typed values (same names as options_set), applied before any traffic, "
            "e.g. {'scripts': ['/abs/hold.py'], 'ssl_insecure': true}. Listeners: mode, e.g. "
            "{'mode': ['regular@8080', 'socks5@1080']} (default: one regular listener; [] = none yet). "
            "Server defaults that differ from mitmproxy: listen_host=127.0.0.1, listen_port=8080, "
            "stream_large_bodies=1m. Names, types and help: options_help."
        ),
    )

    def mitmproxy_options(self) -> dict[str, Any]:
        return {**SERVER_DEFAULTS, **{OPTION_ALIASES.get(n, n): v for n, v in self.options.items()}}

    def for_log(self) -> str:
        """JSON for the log's first line, with credentials replaced (the log outlives the run)."""
        masked = {n: "<redacted>" if n in _SECRET_OPTIONS and v else v for n, v in self.options.items()}
        return json.dumps({"options": masked}, default=str, separators=(",", ":"))


# Options that carry credentials: proxy auth passwords (incl. LDAP), upstream user:password, key passphrase.
_SECRET_OPTIONS = frozenset({"proxyauth", "upstream_auth", "cert_passphrase"})


def _fatal_at_startup(record: logging.LogRecord) -> bool:
    """Errors that make start() fail: mitmproxy's own (bind failures, scripts that do not load) and
    ours (recording file). A script logging an error itself, or asyncio reporting a stray task that
    happened to be collected on the proxy thread, does not abort the start (it still shows in
    recent_errors)."""
    name = record.name
    return name == "mitmproxy" or name.startswith(("mitmproxy.", "mitmproxy_mcp."))


def _describe(record: logging.LogRecord) -> str:
    """The message plus the exception it carries: mitmproxy logs script errors as
    'error in script <path>' with the actual SyntaxError/ImportError only in exc_info."""
    message = record.getMessage()
    exc = record.exc_info[1] if record.exc_info else None
    if exc is None:
        return message
    detail = "".join(traceback.format_exception_only(exc)).strip()
    if not isinstance(exc, SyntaxError) and (frames := traceback.extract_tb(exc.__traceback__)):
        detail += f" (at {frames[-1].filename}:{frames[-1].lineno})"
    return f"{message}: {detail}"


class _ProxyThreadLogHandler(logging.Handler):
    """Accepts only records emitted on the proxy thread; writes proxy.log and keeps WARNING+ in a ring."""

    def __init__(self, fo: IO[str]) -> None:
        super().__init__(logging.INFO)
        self.fo = fo
        self.thread_ident: int | None = None
        self.ring: collections.deque[dict[str, Any]] = collections.deque(maxlen=_ERROR_RING)
        self.seq = 0  # number of WARNING+ records seen (for "errors during this call")
        self.startup_errors: list[str] | None = []  # ERROR messages until `running`
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        assert self.lock is not None  # created by Handler.__init__; handle() runs emit() under it
        self._lock = self.lock

    # emit() runs under self._lock (Handler.handle takes it); readers on other threads take it too,
    # so nothing relies on the GIL making deque/list copies atomic.

    def emit(self, record: logging.LogRecord) -> None:
        if record.thread != self.thread_ident:
            return
        try:
            text = self.format(record)
            self.fo.write(text + "\n")
            self.fo.flush()
            if record.levelno >= logging.WARNING:
                message = _describe(record)
                self.seq += 1
                self.ring.append(
                    {
                        "time": record.created,
                        "level": record.levelname,
                        "logger": record.name,
                        "message": message,
                    }
                )
                if (
                    record.levelno >= logging.ERROR
                    and self.startup_errors is not None
                    and _fatal_at_startup(record)
                ):
                    self.startup_errors.append(message)
        except Exception:
            self.handleError(record)

    def recent(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.ring)

    def mark(self) -> int:
        with self._lock:
            return self.seq

    def since(self, seq: int) -> list[str]:
        with self._lock:
            count = min(self.seq - seq, len(self.ring))
            records = list(self.ring)[-count:] if count > 0 else []
        return [f"{r['level']} {r['logger']}: {r['message']}" for r in records]

    def startup_lines(self, *, final: bool = False) -> list[str]:
        """Startup errors so far; final: stop collecting (the proxy is up or the start failed)."""
        with self._lock:
            lines = list(self.startup_errors or [])
            if final:
                self.startup_errors = None
            return lines


def _remaining(deadline: float) -> float:
    return max(0.0, deadline - time.monotonic())


class ProxyRuntime:
    def __init__(
        self,
        sink: IndexSink,
        *,
        heartbeat_stale_after: float = 5.0,
        join_timeout: float = _JOIN_TIMEOUT,
        startup_timeout: float = _STARTUP_TIMEOUT,
        on_state_change: Callable[[], None] | None = None,
    ) -> None:
        self.sink = sink
        self.heartbeat_stale_after = heartbeat_stale_after
        self.join_timeout = join_timeout
        self.startup_timeout = startup_timeout
        self._on_state_change = on_state_change
        self._tasks: set[asyncio.Task[None]] = set()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._master: mmaster.Master | None = None
        self._recorder: Recorder | None = None
        self._handler: _ProxyThreadLogHandler | None = None
        self._saved_levels: dict[str, int] = {}
        self._heartbeat = 0.0
        self._started = False
        self._stopping = False
        self._shutdown_started = False
        self._crash: dict[str, str] | None = None
        self._recording: Path | None = None
        self._listening: list[str] = []
        self._intercept_timeout = DEFAULT_INTERCEPT_TIMEOUT
        self._running = concurrent.futures.Future[None]()

    # ------------------------------------------------------------------ state

    @property
    def intercept_timeout(self) -> int:
        """The live option (a script may change it via ctx.options), else the last value seen."""
        master = self._master
        value = getattr(master.options, "mcp_intercept_timeout", None) if master is not None else None
        if isinstance(value, int):
            self._intercept_timeout = value
        return self._intercept_timeout

    @property
    def state(self) -> State:
        alive = self._thread is not None and self._thread.is_alive()
        if self._crash is not None:
            return "crashed"
        if not alive:
            return "stopped"
        if self._stopping:
            return "stopping"
        if not self._started:
            return "starting"
        if time.monotonic() - self._heartbeat > self.heartbeat_stale_after:
            return "unresponsive"
        return "running"

    @property
    def recording(self) -> Path | None:
        """The flows file of the current (or last) proxy run."""
        return self._recording

    def _paths(self) -> dict[str, Any]:
        if self._recording is None:
            return {}
        return {"recording": str(self._recording), "log_file": str(recordings.log_path(self._recording))}

    def status(self) -> dict[str, Any]:
        state = self.state
        result: dict[str, Any] = {"state": state, **self._paths()}
        if self._recording is None:
            return result
        try:
            result["recording_bytes"] = self._recording.stat().st_size
        except OSError:
            result["recording_bytes"] = 0
        if state in ("running", "unresponsive"):
            result["listening"] = list(self._listening)
            result["proxy"] = self._listening[0] if self._listening else None
            result["heartbeat_age_s"] = round(time.monotonic() - self._heartbeat, 2)
        result["intercept_timeout"] = self.intercept_timeout
        result["recent_errors"] = self._handler.recent() if self._handler else []
        if state == "unresponsive":
            result["hint"] = (
                "The proxy thread is not responding (a user script is probably blocking the event loop). "
                "proxy_stop cannot complete; restart the MCP server."
            )
        elif state == "stopping":
            result["hint"] = (
                "The proxy is shutting down. If this persists, a user script is blocking the proxy thread "
                "(it shuts down as soon as the script returns); restart the MCP server if it never does."
            )
        if self._crash is not None:
            result["crash"] = dict(self._crash)
        return result

    # ------------------------------------------------------------------ cross-thread calls

    async def _call[T](self, fn: Callable[[], Coroutine[Any, Any, T]], wait: float = CALL_TIMEOUT) -> T:
        state = self.state
        loop = self._loop
        if state == "unresponsive":
            raise InstanceError(
                "The proxy thread is unresponsive (a user script is probably blocking it); "
                "restart the MCP server."
            )
        if state != "running" or loop is None:
            raise InstanceError(f"The proxy is not running (state: {state}). Call proxy_start first.")
        fut = asyncio.run_coroutine_threadsafe(fn(), loop)
        try:
            return await asyncio.wait_for(asyncio.wrap_future(fut), wait)
        except TimeoutError:
            fut.cancel()
            raise InstanceError(
                f"The proxy thread did not answer within {wait:g}s (is a script blocking it?)."
            ) from None

    # ------------------------------------------------------------------ start

    async def preflight(self, params: StartParams) -> None:
        """Everything start() checks before it touches any file: the state (a crashed run is reaped)
        and the option names. Raises InstanceError/ValueError."""
        state = self.state
        if state == "stopping":
            raise InstanceError(
                "The previous proxy thread has not exited yet (a blocked script?); it shuts down as soon "
                "as it is unblocked. Check status; restart the MCP server if it stays 'stopping'."
            )
        if state in ("starting", "running", "unresponsive") or (
            self._thread and self._thread.is_alive() and not self._crash
        ):
            raise InstanceError(f"The proxy is already {state}; call proxy_stop first.")
        if self._crash is not None:
            await self.reap_crashed()
        elif self._thread is not None:
            # A thread that outlived an earlier stop/abort has exited since: release its log handler.
            self._finish_run()
        _check_option_names(params.options)

    async def start(self, params: StartParams, flows_file: Path) -> dict[str, Any]:
        """Start the proxy recording into `flows_file` (an existing, empty file the caller created;
        a failed start deletes it again unless a blocked thread still owns it)."""
        await self.preflight(params)
        opts = params.mitmproxy_options()
        # mitmproxy's default confdir: only the CA lives there for an embedded Master (config.yaml is
        # read by mitmproxy's command-line tools, never by Master); tlsconfig creates the CA if missing.
        confdir = str(recordings.mitmproxy_home())
        self._recording, self._handler = flows_file, None
        try:  # until the thread runs, nothing else would undo the handler and the recording files
            log_fo = open_private_append(recordings.log_path(flows_file), text=True)
            log_fo.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} start {params.for_log()}\n")
            log_fo.flush()
            handler = self._handler = _ProxyThreadLogHandler(log_fo)
            self._install_logging(handler)

            self._crash, self._started, self._stopping = None, False, False
            self._shutdown_started = False
            self._listening = []
            # Provisional until the proxy runs (the property then reads the live, validated option).
            timeout = opts.get("mcp_intercept_timeout", DEFAULT_INTERCEPT_TIMEOUT)
            self._intercept_timeout = timeout if isinstance(timeout, int) else DEFAULT_INTERCEPT_TIMEOUT
            self._heartbeat = time.monotonic()
            self._running = concurrent.futures.Future()
            thread = threading.Thread(
                target=self._thread_main,
                args=(opts, confdir, flows_file),
                name="mitmproxy-proxy",
                daemon=True,
            )
            self._thread = thread
            thread.start()
        except BaseException:
            self._thread = None
            self._finish_run()
            self._discard_empty_recording()
            raise
        try:
            await asyncio.wait_for(asyncio.wrap_future(self._running), self.startup_timeout)
        except BaseException as exc:
            lines = handler.startup_lines(final=True)
            if isinstance(exc, TimeoutError):
                lines.append(f"proxy did not start within {self.startup_timeout:g}s")
            elif isinstance(exc, InstanceError | exceptions.OptionsError):
                lines.append(str(exc))
            elif not isinstance(exc, asyncio.CancelledError):
                lines.append(f"{type(exc).__name__}: {exc}")
            if not await self._shielded(self._abort_start()):
                lines.append(_STILL_BUSY)
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise InstanceError(
                "Failed to start the proxy:\n" + "\n".join(lines or ["unknown error"])
            ) from None
        if lines := handler.startup_lines(final=True):
            if not await self._shielded(self._abort_start()):
                lines.append(_STILL_BUSY)
            raise InstanceError("Failed to start the proxy:\n" + "\n".join(lines))
        return {
            **self._paths(),
            "proxy": self._listening[0] if self._listening else None,
            "listening": list(self._listening),
            "confdir": confdir,
        }

    async def _abort_start(self) -> bool:
        """Undo a failed start. False if the proxy thread is still alive (blocked): it is kept so
        start refuses until it exits, and it shuts itself down instead of serving (_on_running)."""
        loop, master = self._loop, self._master
        self._stopping = True
        deadline = time.monotonic() + self.join_timeout  # shutdown and join share one budget
        running = self._running  # cancelled when start() timed out waiting for it
        failed_by_itself = running.done() and not running.cancelled() and running.exception() is not None
        if not failed_by_itself and loop is not None and master is not None:
            await self._shutdown_threadsafe(loop, master, deadline)
        thread = self._thread
        if thread is not None:
            await asyncio.to_thread(thread.join, _remaining(deadline))
            if thread.is_alive():
                return False
        self._crash = None  # e.g. the recording could not be opened: reported by start(), not a crash
        self._finish_run()
        self._discard_empty_recording()
        return True

    def _discard_empty_recording(self) -> None:
        """Remove the files of a recording that never recorded anything (failed start)."""
        flows = self._recording
        if flows is None:
            return
        with contextlib.suppress(OSError):
            if flows.exists() and flows.stat().st_size:
                return
            flows.unlink(missing_ok=True)
            recordings.log_path(flows).unlink(missing_ok=True)
            self._recording = None

    def _install_logging(self, handler: _ProxyThreadLogHandler) -> None:
        root = logging.getLogger()
        root.addHandler(handler)
        self._saved_levels = {}
        if root.level == logging.NOTSET or root.level > logging.INFO:
            self._saved_levels[""] = root.level
            root.setLevel(logging.INFO)
        for name in _QUIET_LOGGERS:
            lg = logging.getLogger(name)
            if lg.level == logging.NOTSET or lg.level < logging.WARNING:
                self._saved_levels[name] = lg.level
                lg.setLevel(logging.WARNING)

    def _remove_logging(self) -> None:
        if self._handler is not None:
            logging.getLogger().removeHandler(self._handler)
        for name, level in self._saved_levels.items():
            logging.getLogger(name).setLevel(level)
        self._saved_levels = {}

    def _notify_state(self) -> None:
        if self._on_state_change is not None:
            try:
                self._on_state_change()
            except Exception:
                logger.exception("on_state_change callback failed")

    def _finish_run(self) -> None:
        """Detach logging and close the log file (keeps the ring buffer for status)."""
        self._remove_logging()
        if self._handler is not None:
            with contextlib.suppress(OSError):
                self._handler.fo.close()
        self._thread = None
        self._loop = None
        self._master = None
        self._started = False
        self._notify_state()

    # ------------------------------------------------------------------ proxy thread

    def _thread_main(self, opts: dict[str, Any], confdir: str, flows_file: Path) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        if self._handler is not None:
            self._handler.thread_ident = threading.get_ident()
        try:
            loop.run_until_complete(self._amain(opts, confdir, flows_file))
            if not self._stopping and self._crash is None:
                self._record_crash("The proxy loop exited unexpectedly.", "")
        except BaseException as exc:
            if not self._running.done():  # startup failure: reported by start(), not a crash
                self._running.set_exception(exc)
            elif not self._stopping:
                self._record_crash(f"{type(exc).__name__}: {exc}", traceback.format_exc())
        finally:
            if not self._running.done():
                self._running.set_exception(InstanceError("The proxy exited during startup."))
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            finally:
                loop.close()

    async def _amain(self, opts: dict[str, Any], confdir: str, flows_file: Path) -> None:
        loop = asyncio.get_running_loop()
        mopts = options.Options()
        master = mmaster.Master(mopts, event_loop=loop, with_termlog=False)
        self._master = master
        recorder = Recorder(self.sink, self._on_recorder_failure, flows_file, on_running=self._on_running)
        self._recorder = recorder
        addons = _mitmproxy_addons()
        loader_index = next(i for i, a in enumerate(addons) if isinstance(a, script.ScriptLoader))
        addons.insert(loader_index, StreamingAddon())
        master.addons.add(*addons)
        master.addons.add(recorder)
        try:
            mopts.update(**opts, store_streamed_bodies=True, confdir=confdir)
        except (exceptions.OptionsError, KeyError, TypeError, ValueError) as exc:
            await master.done()  # uninstalls mitmproxy's legacy log hook
            raise InstanceError(f"Invalid options: {exc}") from None
        heartbeat = loop.create_task(self._heartbeat_loop())
        try:
            await master.run()
        finally:
            heartbeat.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat
            if not recorder.done_called:
                # run() returns without done() when shutdown comes while servers are still being set
                # up (an aborted start); done() removes mitmproxy's root log handler (it holds the master).
                await master.done()

    async def _heartbeat_loop(self) -> None:
        while True:
            self._heartbeat = time.monotonic()
            await asyncio.sleep(1.0)

    def _on_running(self) -> None:
        master, loop = self._master, self._loop
        assert master is not None and loop is not None
        if self._stopping:
            # start() gave up while this thread was blocked (e.g. a slow script import): never serve.
            task = loop.create_task(self._shutdown(master))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            return
        proxyserver = master.addons.get("proxyserver")
        self._listening = (
            [format_addr(h, p) for h, p, *_ in proxyserver.listen_addrs()] if proxyserver else []
        )
        self._heartbeat = time.monotonic()
        self._started = True
        if not self._running.done():
            self._running.set_result(None)

    def _record_crash(self, message: str, tb: str) -> None:
        self._crash = {"message": message, "traceback": tb}
        logger.error("Proxy crashed: %s\n%s", message, tb)
        self._notify_state()

    def _on_recorder_failure(self, exc: BaseException) -> None:
        """Called on the proxy thread when the recording cannot be written: fail closed."""
        self._record_crash(f"Writing the recording failed: {exc}", "".join(traceback.format_exception(exc)))
        loop, master = self._loop, self._master
        if loop is not None and master is not None and not self._stopping:
            task = loop.create_task(self._shutdown(master))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _shutdown(self, master: mmaster.Master) -> None:
        """Graceful in-process stop (runs on the proxy loop).

        mitmproxy normally relies on process exit to drop listeners and client connections; here the
        process lives on, so: kill held flows (never forward them), close the listeners, cancel every
        client connection so its flows finish through the normal hooks, then shut the master down.
        """
        if self._shutdown_started:
            return
        self._shutdown_started = True
        proxyserver = master.addons.get("proxyserver")
        recorder = self._recorder
        try:
            if recorder is not None:
                recorder.stopping = True
                for uuid, _ in recorder.intercepted():
                    flow = recorder.intercepted_flow(uuid)
                    if flow is not None:
                        recorder.kill_flow(flow, "killed: proxy stopped while intercepted")
            if proxyserver is not None:
                await proxyserver.servers.update([])
                conns = list(proxyserver.connections.values())
                handlers = [
                    io.handler
                    for conn in conns
                    if (io := conn.transports.get(conn.client)) is not None and io.handler is not None
                ]
                for task in handlers:
                    task.cancel("proxy stopping")
                if handlers:
                    await asyncio.wait(handlers, timeout=_DRAIN_TIMEOUT)
                # A handler cancelled mid-cleanup may leave sockets open; the loop is about to close.
                for conn in conns:
                    for io in list(conn.transports.values()):
                        if io.writer is not None and not io.writer.is_closing():
                            io.writer.close()
                await asyncio.sleep(0)
        finally:
            master.shutdown()

    async def _shutdown_threadsafe(
        self, loop: asyncio.AbstractEventLoop, master: mmaster.Master, deadline: float
    ) -> None:
        if loop.is_closed():
            return
        fut = asyncio.run_coroutine_threadsafe(self._shutdown(master), loop)
        # On timeout the shutdown stays queued (never cancel it: a cancelled shutdown would still stop
        # the master but leave the listeners open); it runs as soon as a blocked loop is free again.
        with contextlib.suppress(TimeoutError, RuntimeError, concurrent.futures.CancelledError):
            await asyncio.wait_for(asyncio.shield(asyncio.wrap_future(fut)), _remaining(deadline))

    # ------------------------------------------------------------------ stop

    async def reap_crashed(self) -> None:
        """Release a crashed run once its thread has exited (raises while it is still alive)."""
        thread = self._thread
        if thread is not None:
            await asyncio.to_thread(thread.join, self.join_timeout)
            if thread.is_alive():  # never run a second Master next to it (mitmproxy.ctx is global)
                raise InstanceError(
                    "The crashed proxy thread has not exited yet (a blocked script?); it exits as soon as "
                    "it is unblocked. Try again later; restart the MCP server if it stays blocked."
                )
        self._crash = None
        self._finish_run()

    @staticmethod
    async def _shielded[T](coro: Coroutine[Any, Any, T]) -> T:
        """Run bounded cleanup to the end even if the caller is cancelled. MCP cancels a request through
        an anyio cancel scope, which cancels every later await of the task as well (not just one)."""
        with anyio.CancelScope(shield=True):
            result = await coro
        return result

    async def stop(self) -> dict[str, Any] | None:
        return await self._shielded(self._stop())  # bounded by join_timeout

    async def _stop(self) -> dict[str, Any] | None:
        thread, loop, master = self._thread, self._loop, self._master
        if thread is None:
            return None
        paths = self._paths()
        self._stopping = True
        self._notify_state()
        deadline = time.monotonic() + self.join_timeout  # shutdown and join share one budget
        if loop is not None and master is not None and thread.is_alive():
            await self._shutdown_threadsafe(loop, master, deadline)
        await asyncio.to_thread(thread.join, _remaining(deadline))
        if thread.is_alive():
            return {
                "stopped": "join timeout",
                "hint": "The proxy thread did not exit (blocked script?); restart the MCP server.",
                **paths,
            }
        # Read the crash only now: flows still open are written during the shutdown and may fail.
        crash = dict(self._crash) if self._crash else None
        self._crash = None
        self._finish_run()
        result: dict[str, Any] = {"stopped": "crashed" if crash else "clean", **paths}
        if crash:
            result["crash"] = crash
        return result

    # ------------------------------------------------------------------ flows

    async def live_state(self, uuid: str) -> FlowState | None:
        recorder = self._recorder

        async def run() -> FlowState | None:
            flow = recorder.live_flow(uuid) if recorder else None
            return flow.get_state() if flow is not None else None

        if self.state != "running":
            return None
        return await self._call(run)

    async def resume(self, uuids: list[str]) -> dict[str, Any]:
        recorder = self._recorder

        async def run() -> dict[str, Any]:
            assert recorder is not None
            resumed: list[str] = []
            missing: list[str] = []
            for uuid in uuids:
                flow = recorder.intercepted_flow(uuid)
                if flow is None:
                    missing.append(uuid)
                    continue
                flow.resume()
                recorder.after_resume(flow)
                resumed.append(uuid)
            return {"resumed": resumed, "not_found": missing}

        return await self._call(run)

    async def kill(self, uuids: list[str], reason: str) -> dict[str, Any]:
        recorder = self._recorder

        async def run() -> dict[str, Any]:
            assert recorder is not None
            killed: list[str] = []
            missing: list[str] = []
            for uuid in uuids:
                flow = recorder.intercepted_flow(uuid)
                if flow is not None and recorder.kill_flow(flow, f"killed by agent: {reason}"):
                    killed.append(uuid)
                else:
                    missing.append(uuid)
            return {"killed": killed, "not_found": missing}

        return await self._call(run)

    # ------------------------------------------------------------------ options

    async def options_get(self, names: list[str]) -> dict[str, Any]:
        master = self._master

        async def run() -> dict[str, Any]:
            assert master is not None
            unknown = [
                n for n in names if n.startswith("mcp_") or OPTION_ALIASES.get(n, n) not in master.options
            ]
            if unknown:
                raise InstanceError(f"Unknown option(s): {', '.join(unknown)}; options_help() lists them all")
            return {
                "options": {n: _jsonable(getattr(master.options, OPTION_ALIASES.get(n, n))) for n in names}
            }

        return await self._call(run)

    async def options_set(self, updates: dict[str, Any]) -> dict[str, Any]:
        _check_option_names(updates)
        if fixed := sorted({"listen_host", "listen_port"} & updates.keys()):
            raise InstanceError(
                f"{', '.join(fixed)} cannot change while running (mitmproxy only rebinds on `mode` changes). "
                "Use mode, e.g. {'mode': ['regular@8081']}, or proxy_stop and proxy_start again."
            )
        master, handler = self._master, self._handler

        async def run() -> dict[str, Any]:
            assert master is not None and handler is not None
            seq = handler.mark()
            try:
                master.options.update(**{OPTION_ALIASES.get(n, n): v for n, v in updates.items()})
            except (exceptions.OptionsError, KeyError, TypeError, ValueError) as exc:
                raise InstanceError(f"Invalid options: {exc}") from None
            if "scripts" in updates:
                # ScriptLoader starts a watcher() task that yields once via asyncio.sleep(0) and
                # then runs loadscript() synchronously on this loop; two yields wait for it to finish.
                await asyncio.sleep(0)
                await asyncio.sleep(0)
            else:
                await asyncio.sleep(0)
            proxyserver = master.addons.get("proxyserver")
            if ("mode" in updates or "server" in updates) and proxyserver is not None:
                # Servers are re-created by a task after the update: wait for it, then refresh addresses.
                await asyncio.sleep(0)
                for _ in range(100):
                    if not proxyserver.servers.is_updating:
                        break
                    await asyncio.sleep(0.05)
                self._listening = [format_addr(h, p) for h, p, *_ in proxyserver.listen_addrs()]
            result: dict[str, Any] = {
                "options": {n: _jsonable(getattr(master.options, OPTION_ALIASES.get(n, n))) for n in updates},
                "errors": handler.since(seq),
            }
            if (
                "mode" in updates or "server" in updates
            ):  # e.g. the port of regular@0, or [] if binding failed
                result["listening"] = list(self._listening)
            return result

        return await self._call(run)
