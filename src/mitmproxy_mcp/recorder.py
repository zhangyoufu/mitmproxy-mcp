"""Recorder addon: writes every flow to flows.mitm and reports offsets to the index.

Runs last in the addon chain, so user scripts have already processed each event. Everything
here executes on the proxy thread's event loop (except the read-only snapshot helpers).
"""

import asyncio
import gc
import logging
import time
import traceback
import weakref
from typing import IO
lazy from collections.abc import Callable
lazy from pathlib import Path

from mitmproxy import connection, dns, exceptions, http, tcp, udp
from mitmproxy import flow as mflow
from mitmproxy import io as mio

from mitmproxy_mcp.contracts import IndexSink, light_state
from mitmproxy_mcp.files import open_private_append
lazy from mitmproxy_mcp.contracts import FlowState

logger = logging.getLogger(__name__)

DEFAULT_INTERCEPT_TIMEOUT = 120
_REPORT_INTERVAL = 1.0  # per-flow throttle for message/update driven live reports
_SWEEP_INTERVAL = 1.0
_STOPPED = "proxy stopped before the flow finished"
# mitmproxy's layers reference themselves (HttpStream._handle_event is a bound method of the layer),
# so a finished flow and its body are only freed by CPython's cyclic GC. That GC is triggered by
# allocation counts, not bytes: a few large bodies barely allocate objects, and they pile up
# (4 x 400 MB downloads: 1.4 -> 3.2 GB RSS). Collect once this many body bytes were written.
_GC_AFTER_BYTES = 64 << 20
_GC_RETRY_MAX = 60.0  # seconds between collections while recorded bodies stay referenced


class Recorder:
    def __init__(
        self,
        sink: IndexSink,
        on_failure: Callable[[BaseException], None],
        flows_file: Path,
        *,
        on_running: Callable[[], None] | None = None,
    ) -> None:
        self.sink = sink
        self.on_failure = on_failure
        self.flows_file = flows_file
        self.on_running = on_running
        self.failed = False
        self.done_called = False
        self.stopping = False  # set by the runtime before it closes client connections
        self._fo: IO[bytes] | None = None
        self._writer: mio.FlowWriter | None = None
        self._live: dict[str, mflow.Flow] = {}
        self._written: weakref.WeakSet[mflow.Flow] = weakref.WeakSet()
        self._pending: dict[str, mflow.Flow] = {}  # write point reached while intercepted
        # uuid -> (flow, held since, time.monotonic(): timeout and displayed ages share one clock)
        self._intercepted: dict[str, tuple[mflow.Flow, float]] = {}
        self._last_report: dict[str, float] = {}
        self._dirty: set[str] = set()  # live flows with a throttled update waiting for the next sweep
        self._byte_counts: dict[str, tuple[int, int, int]] = {}  # tcp/udp: (messages counted, up, down)
        # WebSocket handshakes between the response hook and websocket_start: killed there, mitmproxy
        # fires no further hook (no error, no websocket_end), so we write them ourselves.
        self._ws_handshakes: set[str] = set()
        self._sweeper: asyncio.Task[None] | None = None
        self._gc_debt = 0  # body bytes of recorded flows that may still be in memory
        self._gc_flows: weakref.WeakSet[mflow.Flow] = weakref.WeakSet()  # the flows counted in _gc_debt
        self._gc_retry = 1.0
        self._gc_next = 0.0

    # ------------------------------------------------------------------ options / lifecycle

    @staticmethod
    def load(loader) -> None:
        loader.add_option(
            "mcp_intercept_timeout",
            int,
            DEFAULT_INTERCEPT_TIMEOUT,
            "Seconds an intercepted flow waits for flows_resume/flows_kill before it is killed with a "
            "comment (fail closed); 0 = wait forever.",
        )

    def configure(self, updated: set[str]) -> None:
        from mitmproxy import ctx

        # e.g. -1 meant as "forever" would kill every held flow on the next sweep
        if "mcp_intercept_timeout" in updated and ctx.options.mcp_intercept_timeout < 0:
            raise exceptions.OptionsError("intercept_timeout must be >= 0 (0 = wait forever)")

    def running(self) -> None:
        self._open()
        if self.failed:  # the recording cannot be opened: the proxy is being stopped, never serve
            return
        self._sweeper = asyncio.get_running_loop().create_task(self._sweep_loop())
        if self.on_running is not None:
            self.on_running()

    def done(self) -> None:
        self.done_called = True
        if self._sweeper is not None:
            self._sweeper.cancel()
            self._sweeper = None
        if self._fo is None:
            return
        for uuid, flow in list(self._live.items()):
            if flow.error is None and flow.live:
                # Still in progress at shutdown: say so instead of recording it as complete.
                flow.error = mflow.Error(_STOPPED)
            self._write(flow)
            self._live.pop(uuid, None)
        self._intercepted.clear()
        self._pending.clear()
        self._dirty.clear()
        self._byte_counts.clear()
        self._ws_handshakes.clear()
        try:
            self._fo.close()
        except OSError:
            logger.exception("Closing %s failed", self.flows_file)
        self._fo = None
        self._writer = None

    def _open(self) -> None:
        if self._fo is not None:
            return
        try:
            self._fo = open_private_append(self.flows_file)  # closed in done()
        except OSError as exc:
            self._fail(exc)
            return
        self._writer = mio.FlowWriter(self._fo)

    # ------------------------------------------------------------------ proxy-loop helpers
    # Everything here runs on the proxy loop only; other threads read the index (it has a lock).

    def intercepted(self) -> list[tuple[str, float]]:
        return [(uuid, since) for uuid, (_, since) in self._intercepted.items()]

    def live_flow(self, uuid: str) -> mflow.Flow | None:
        return self._live.get(uuid)

    def intercepted_flow(self, uuid: str) -> mflow.Flow | None:
        entry = self._intercepted.get(uuid)
        return entry[0] if entry else None

    def kill_flow(self, flow: mflow.Flow, comment: str) -> bool:
        """Kill a live flow, recording why. resume() first so a waiting hook wakes up."""
        if not flow.killable:
            return False
        flow.comment = f"{flow.comment}; {comment}" if flow.comment else comment
        flow.resume()  # kill() clears `intercepted` without waking wait_for_resume()
        flow.kill()
        self._refresh(flow)
        return True

    def after_resume(self, flow: mflow.Flow) -> None:
        """Called after the runtime resumed a flow: write a deferred record or report right away."""
        self._refresh(flow)

    # ------------------------------------------------------------------ tracking / reporting

    def _intercept_state(self, flow: mflow.Flow) -> bool:
        """Sync the intercept registry with the flow. Returns True if the status changed."""
        if flow.intercepted and flow.live:
            if flow.id not in self._intercepted:
                self._intercepted[flow.id] = (flow, time.monotonic())
                return True
        elif self._intercepted.pop(flow.id, None) is not None:
            # flow.kill() (e.g. by a script) clears `intercepted` without waking the connection that
            # waits in wait_for_resume(); wake it so mitmproxy sees the kill and closes the connection.
            event = getattr(flow, "_resume_event", None)
            if event is not None and not event.is_set():
                event.set()
            return True
        return False

    @staticmethod
    def _is_tunnel(flow: mflow.Flow) -> bool:
        """An HTTP CONNECT request. It does not get the usual HTTP hooks, only http_connect,
        http_connected and http_connect_error (and error on protocol errors). A successful tunnel is
        not recorded (its traffic shows up as the flows inside it; tracking the CONNECT would leave a
        'live' entry for the lifetime of every HTTPS connection). Failed, refused and killed CONNECTs
        are recorded; a CONNECT is tracked live only while a script holds it."""
        return isinstance(flow, http.HTTPFlow) and flow.request.method.upper() == "CONNECT"

    def _report(self, flow: mflow.Flow, *, throttle: bool = False, now: float | None = None) -> None:
        if self.failed:  # fail closed: the proxy is going down and nothing will be written any more
            return
        if self._is_tunnel(flow):
            if flow.error is not None:
                # Killed (by a script, the agent or the intercept timeout): mitmproxy fires no
                # further hook for a killed CONNECT, so this is its write point.
                self._write_point(flow)
                return
            if not flow.intercepted and flow.id not in self._live:
                return
        changed = self._intercept_state(flow)
        if flow in self._written:
            return
        now = time.monotonic() if now is None else now
        if throttle and not changed and now - self._last_report.get(flow.id, 0.0) < _REPORT_INTERVAL:
            self._live.setdefault(flow.id, flow)
            self._dirty.add(flow.id)
            return
        self._dirty.discard(flow.id)
        self._live[flow.id] = flow
        self._last_report[flow.id] = now
        entry = self._intercepted.get(flow.id)
        try:
            self.sink.on_live(
                flow.id,
                self._light_state(flow),
                path=str(self.flows_file),
                intercepted_since=entry[1] if entry else None,
            )
        except Exception:
            logger.exception("Index on_live failed for flow %s", flow.id)

    def _light_state(self, flow: mflow.Flow) -> FlowState:
        """light_state with tcp/udp byte totals counted incrementally: a long-lived connection is
        reported every second, and summing all of its messages each time would be quadratic."""
        if not isinstance(flow, tcp.TCPFlow | udp.UDPFlow):
            return light_state(flow)
        msgs = flow.messages
        counted, up, down = self._byte_counts.get(flow.id, (0, 0, 0))
        if counted > len(msgs):  # a script replaced the list: start over
            counted, up, down = 0, 0, 0
        for i in range(counted, len(msgs)):
            if msgs[i].from_client:
                up += len(msgs[i].content)
            else:
                down += len(msgs[i].content)
        self._byte_counts[flow.id] = (len(msgs), up, down)
        return light_state(flow, (up, down))

    def _refresh(self, flow: mflow.Flow) -> None:
        """Report now (after a state change we caused) and write if a deferred write is due."""
        if flow.id in self._pending:
            self._maybe_write_pending(flow)
        elif flow.id in self._ws_handshakes and flow.error is not None:
            self._ws_handshakes.discard(flow.id)
            self._write_point(flow)
        else:
            self._report(flow)

    # ------------------------------------------------------------------ writing

    def _write_point(self, flow: mflow.Flow) -> None:
        if flow in self._written or self.failed:
            return
        self._intercept_state(flow)
        if flow.intercepted and flow.live:
            self._pending[flow.id] = flow
            self._report(flow)  # shows as intercepted in the index
            return
        self._pending.pop(flow.id, None)
        self._write(flow)

    def _maybe_write_pending(self, flow: mflow.Flow) -> None:
        self._intercept_state(flow)
        if flow.intercepted and flow.live:
            return
        self._pending.pop(flow.id, None)
        self._write(flow)

    def _write(self, flow: mflow.Flow) -> None:
        if flow in self._written or self.failed or self._fo is None or self._writer is None:
            return
        err = flow.error
        # Closing the client connection on stop makes mitmproxy record e.g. "Client disconnected."
        if (
            self.stopping
            and err is not None
            and not err.msg.startswith((_STOPPED, mflow.Error.KILLED_MESSAGE))
        ):
            flow.error = mflow.Error(f"{_STOPPED} ({err.msg})", err.timestamp)
        try:
            offset = self._fo.tell()
            self._writer.add(flow)
            length = self._fo.tell() - offset
            self._fo.flush()
        except Exception as exc:  # disk errors, but also unserialisable state (ValueError...)
            # Fail closed: an exception escaping a hook would only be logged by mitmproxy.
            self._fail(exc)
            return
        self._written.add(flow)
        if size := _body_bytes(flow):
            self._gc_debt += size
            self._gc_flows.add(flow)
        self._live.pop(flow.id, None)
        self._intercepted.pop(flow.id, None)
        self._last_report.pop(flow.id, None)
        self._dirty.discard(flow.id)
        self._byte_counts.pop(flow.id, None)
        self._ws_handshakes.discard(flow.id)
        try:
            # Full count once per flow: the incremental live totals miss scripts editing old messages,
            # and the index must match the record just written.
            self.sink.on_written(
                flow.id, light_state(flow), path=str(self.flows_file), offset=offset, length=length
            )
        except Exception:
            logger.exception("Index on_written failed for flow %s", flow.id)

    def _fail(self, exc: BaseException) -> None:
        if self.failed:
            return
        self.failed = True
        logger.error(
            "Writing %s failed, stopping the proxy (fail closed): %s",
            self.flows_file,
            exc,
            exc_info=(type(exc), exc, exc.__traceback__),
        )
        try:
            self.on_failure(exc)
        except Exception:
            logger.exception("Failure callback raised\n%s", traceback.format_exc())

    # ------------------------------------------------------------------ sweep (1s)

    async def _sweep_loop(self) -> None:
        while True:
            await asyncio.sleep(_SWEEP_INTERVAL)
            try:
                self.sweep()
            except Exception:
                logger.exception("Recorder sweep failed")

    def sweep(self, now: float | None = None) -> None:
        """Pick up resumes done by scripts, flush throttled updates, write deferred flows, enforce the
        intercept timeout. `now` is time.monotonic(): wall-clock jumps must not kill held flows early
        or never."""
        now = time.monotonic() if now is None else now
        if self._gc_debt >= _GC_AFTER_BYTES and now >= self._gc_next:
            self._collect(now)
        for flow in list(self._pending.values()):
            self._maybe_write_pending(flow)
        for flow in list(self._live.values()):
            if flow.intercepted != (flow.id in self._intercepted) and flow.id not in self._pending:
                self._report(flow, now=now)
        for uuid in list(self._dirty):
            flow = self._live.get(uuid)
            if flow is None or uuid in self._pending:
                self._dirty.discard(uuid)
            elif now - self._last_report.get(uuid, 0.0) >= _REPORT_INTERVAL:
                self._report(flow, now=now)
        timeout = self._timeout()
        if not timeout:
            return
        for uuid, (flow, since) in list(self._intercepted.items()):
            if now - since >= timeout:
                logger.warning("Killing flow %s: intercept timeout after %ss", uuid, timeout)
                self.kill_flow(flow, f"killed: intercept timeout after {timeout}s")

    def _collect(self, now: float) -> None:
        """Free finished flows held only by mitmproxy's reference cycles. A flow still referenced (its
        body still being sent, a script keeping it) survives; while those hold enough bytes, retry with
        a growing interval."""
        gc.collect()
        self._gc_debt = sum(_body_bytes(f) for f in self._gc_flows)
        if self._gc_debt >= _GC_AFTER_BYTES:
            self._gc_next = now + self._gc_retry
            self._gc_retry = min(self._gc_retry * 2, _GC_RETRY_MAX)
        else:
            self._gc_retry = 1.0

    @staticmethod
    def _timeout() -> int:
        from mitmproxy import ctx

        return int(ctx.options.mcp_intercept_timeout)

    # ------------------------------------------------------------------ hooks: CONNECT

    def http_connect(self, flow: http.HTTPFlow) -> None:
        self._report(flow)  # tracked only if a script holds it; written if a script killed it

    def http_connected(self, flow: http.HTTPFlow) -> None:
        """Tunnel established: stop tracking the CONNECT (it was live only while held)."""
        self._intercepted.pop(flow.id, None)
        self._pending.pop(flow.id, None)
        self._last_report.pop(flow.id, None)
        self._dirty.discard(flow.id)
        if self._live.pop(flow.id, None) is not None:
            try:
                self.sink.on_gone(flow.id)
            except Exception:
                logger.exception("Index on_gone failed for flow %s", flow.id)

    def http_connect_error(self, flow: http.HTTPFlow) -> None:
        """Upstream unreachable, proxy auth required, or a non-2xx response set by a script.
        mitmproxy does not guarantee flow.error here; set one so the record reads as failed."""
        if flow.error is None:
            resp = flow.response
            what = f"{resp.status_code} {resp.reason}".strip() if resp is not None else "no response"
            flow.error = mflow.Error(f"CONNECT failed: {what}")
        self._write_point(flow)

    # ------------------------------------------------------------------ hooks: live reporting

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        self._report(flow)

    def request(self, flow: http.HTTPFlow) -> None:
        self._report(flow)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        self._report(flow)

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.websocket is None or flow.error is not None:  # error: a script killed the handshake
            self._write_point(flow)
        else:
            self._ws_handshakes.add(flow.id)
            self._report(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        self._write_point(flow)

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        self._ws_handshakes.discard(flow.id)
        self._report(flow)

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        self._report(flow, throttle=True)

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        self._write_point(flow)

    def tcp_start(self, flow: tcp.TCPFlow) -> None:
        self._report(flow)

    def tcp_message(self, flow: tcp.TCPFlow) -> None:
        self._report(flow, throttle=True)

    def tcp_end(self, flow: tcp.TCPFlow) -> None:
        self._write_point(flow)

    def tcp_error(self, flow: tcp.TCPFlow) -> None:
        self._write_point(flow)

    def udp_start(self, flow: udp.UDPFlow) -> None:
        self._report(flow)

    def udp_message(self, flow: udp.UDPFlow) -> None:
        self._report(flow, throttle=True)

    def udp_end(self, flow: udp.UDPFlow) -> None:
        self._write_point(flow)

    def udp_error(self, flow: udp.UDPFlow) -> None:
        self._write_point(flow)

    def dns_request(self, flow: dns.DNSFlow) -> None:
        self._report(flow)

    def dns_response(self, flow: dns.DNSFlow) -> None:
        self._write_point(flow)

    def dns_error(self, flow: dns.DNSFlow) -> None:
        self._write_point(flow)

    def update(self, flows: list[mflow.Flow]) -> None:
        for flow in flows:
            if flow.id in self._pending:
                self._maybe_write_pending(flow)
            else:
                self._report(flow, throttle=True)

    def client_disconnected(self, client: connection.Client) -> None:
        """Kill flows still intercepted for a client that went away (never forward them later)."""
        for flow, _ in list(self._intercepted.values()):
            if flow.client_conn.id == client.id:
                self.kill_flow(flow, "killed: client disconnected while intercepted")


def _body_bytes(flow: mflow.Flow) -> int:
    """Bytes of bodies and message payloads the flow holds in memory."""
    total = 0
    if isinstance(flow, http.HTTPFlow):
        for msg in (flow.request, flow.response):
            if msg is not None and msg.raw_content is not None:
                total += len(msg.raw_content)
        messages = flow.websocket.messages if flow.websocket is not None else ()
    else:
        messages = getattr(flow, "messages", ())
    return total + sum(len(m.content) for m in messages)
