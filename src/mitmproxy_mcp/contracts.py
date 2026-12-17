"""Contracts shared by the proxy runtime (recorder), the flow index and the content layer.

Data flow:
    proxy thread: Recorder --on_live/on_written/on_gone--> FlowIndex (IndexSink)
    main thread:  tools --FlowIndex.list/get/...--> Entry --load state--> parts / grep

A "state" is always a mitmproxy flow state dict as produced by ``Flow.get_state()`` (or read
from a .mitm file and passed through ``mitmproxy.io.compat.migrate_flow``). A "light state" is
the same dict with bulky payloads removed (see ``light_state``); ``meta.extract_meta`` must
accept both.

Every result that may be cut short follows one convention so the agent can always tell:
    truncated: bool            # True if more data exists than was returned
    reason: str                # page_limit | time_budget | scan_budget | decoded_cap | match_limit
    next_offset / next_index / next_cursor   # how to continue (None when complete)
    total_*: int               # total bytes / messages / rows when known
    notice: str                # one human-readable line, shown as the first line of the tool text
"""

from dataclasses import dataclass
from typing import Any, Literal, Protocol

from mitmproxy import flow as mflow
from mitmproxy import http, tcp, udp

FlowState = dict[str, Any]
FlowType = Literal["http", "websocket", "tcp", "udp", "dns"]
FlowStatus = Literal["live", "intercepted", "complete", "error"]


def light_state(f: mflow.Flow, byte_counts: tuple[int, int] | None = None) -> FlowState:
    """State of a live flow without bodies or message payloads.

    Must run on the proxy event loop (it briefly detaches message lists so get_state() does not
    copy them; nothing else can observe the flow meanwhile). Adds:
      request/response: content_length (int), content=None
      websocket / tcp / udp: messages_count (int), messages=[]
      tcp / udp: bytes_up, bytes_down (payload bytes sent by client / server); pass byte_counts
        when the caller maintains them incrementally, else all messages are summed
    """
    holder: Any = None
    if isinstance(f, http.HTTPFlow) and f.websocket is not None:
        holder = f.websocket
    elif isinstance(f, (tcp.TCPFlow, udp.UDPFlow)):
        holder = f
    messages: Any = holder.messages if holder is not None else None
    if holder is not None:
        holder.messages = []
    try:
        state = f.get_state()
    finally:
        if holder is not None:
            holder.messages = messages
    for key in ("request", "response"):
        part = state.get(key)
        if isinstance(part, dict) and "content" in part:
            content = part.get("content")
            part["content_length"] = len(content) if content else 0
            part["content"] = None
    count = len(messages) if messages is not None else 0
    if isinstance(f, http.HTTPFlow) and isinstance(state.get("websocket"), dict):
        state["websocket"]["messages_count"] = count
    elif isinstance(f, (tcp.TCPFlow, udp.UDPFlow)):
        state["messages_count"] = count
        if byte_counts is None:
            byte_counts = (
                sum(len(m.content) for m in messages or () if m.from_client),
                sum(len(m.content) for m in messages or () if not m.from_client),
            )
        state["bytes_up"], state["bytes_down"] = byte_counts
    return state


class NotFound(LookupError):
    """An unknown flow id or file id: a caller error, reported to the agent (unlike a KeyError bug)."""


class Cancelled(Exception):
    """The caller gave up (MCP cancellation): blocking work stops and commits nothing."""


class IndexSink(Protocol):
    """Implemented by FlowIndex; called by the Recorder on the proxy thread (must be cheap)."""

    def on_live(self, uuid: str, state: FlowState, *, path: str, intercepted_since: float | None) -> None:
        """A flow started or changed while not yet written to `path` (the recording); called
        repeatedly for updates. intercepted_since (time.monotonic()) is set while a script holds it."""

    def on_written(self, uuid: str, state: FlowState, *, path: str, offset: int, length: int) -> None:
        """The flow's full record now lives at path[offset:offset+length]. It is no longer live."""

    def on_gone(self, uuid: str) -> None:
        """A live flow disappeared without being written (should be rare; kept for robustness)."""


@dataclass(frozen=True)
class Entry:
    """One indexed flow as seen by the tools layer."""

    id: int  # internal insertion sequence: sort key, "newest first" order and list/grep cursors
    ref: str  # agent-facing id: "<fid>-<n>" (n-th record of file fid) or "<fid>-live-<n>" while live
    uuid: str  # mitmproxy flow id
    file: int  # fid: the workspace file holding (or receiving) the record
    path: str | None  # file holding the record (None while live)
    offset: int | None
    length: int | None
    meta: dict[str, Any]  # extract_meta() output plus id (= ref)/file/state; nulls omitted
    live: bool
    intercepted_since: float | None = None  # time.monotonic(), only for ages (never shown absolute)
    live_ref: str | None = None  # the "<fid>-live-<n>" id this flow had before it was written (alias)


@dataclass
class Filters:
    """Structured filters shared by flows_list, flows_wait, flows_grep and flows_export."""

    ids: list[str] | None = None  # "<fid>-<n>" / "<fid>-live-<n>"
    file: int | None = None  # fid
    type: list[FlowType] | None = None
    state: list[FlowStatus] | None = None
    host: str | None = None  # case-insensitive substring of http host / tcp-udp server / dns qname
    since: float | None = None  # unix timestamp, compared with meta["started"]
    until: float | None = None
    method: list[str] | None = None  # http only, case-insensitive
    url_regex: str | None = None  # RE2 syntax, http only
    status_min: int | None = None
    status_max: int | None = None
    content_type: str | None = None  # case-insensitive substring of req_type or resp_type
