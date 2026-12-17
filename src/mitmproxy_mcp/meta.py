"""Metadata extraction from flow states (full or light) and one-line summaries.

``extract_meta`` accepts states from ``Flow.get_state()``, from a tnetstring dump/load +
``migrate_flow`` roundtrip (tuples become lists) and from ``contracts.light_state``.

Fields per type (None values are omitted):
  common:    type, started, ended, duration_ms, client, listener, server, error, comment,
             is_replay (if truthy)
  http/ws:   method, url, http_version, status, req_type, resp_type, req_bytes, resp_bytes
  websocket: + messages, close_code
  tcp/udp:   messages, bytes_up, bytes_down, sni
  dns:       qname, qtype, rcode, answers

bytes_up/bytes_down come from the message payloads of full states, or from the explicit
``bytes_up`` / ``bytes_down`` keys of light states (messages=[]).
"""

import ipaddress
import re
import time
from typing import Any

from mitmproxy import dns
from mitmproxy.net.http.url import parse_authority

lazy from .contracts import FlowState, FlowStatus

_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def _s(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def format_addr(host: Any, port: Any = None) -> str:
    """host:port with IPv6 hosts in brackets ([::1]:8080); just the host when port is None."""
    text = _s(host) or ""
    if ":" in text and not text.startswith("["):
        text = f"[{text}]"
    return text if port is None else f"{text}:{port}"


def addr(pair: Any) -> str | None:
    """Format a (host, port) pair from a flow state; None if absent."""
    if not isinstance(pair, (list, tuple)) or len(pair) < 2 or pair[0] in (None, ""):
        return None
    return format_addr(pair[0], pair[1])


def _header(part: dict[str, Any], name: bytes) -> str | None:
    for item in part.get("headers") or ():
        if len(item) == 2 and bytes(item[0]).lower() == name:
            return _s(item[1])
    return None


def _size(part: dict[str, Any]) -> int:
    content = part.get("content")
    if content is not None:
        return len(content)
    return int(part.get("content_length") or 0)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _url_host(req: dict[str, Any], host: str) -> str:
    """The connection's host, or the name from :authority / Host when the connection only knows an
    IP (transparent, local, wireguard modes). The real destination stays in the `server` field."""
    if not _is_ip(host):
        return host
    named = _s(req.get("authority")) or _header(req, b"host")
    if named:
        try:
            name = parse_authority(named, check=False)[0]
        except ValueError:
            return host
        if name and not _is_ip(name):
            return name
    return host


def http_url(req: dict[str, Any]) -> str | None:
    """URL of a request state (CONNECT: its authority host:port, there is no URL)."""
    host = _s(req.get("host"))
    if not host:
        return None
    scheme = _s(req.get("scheme")) or "http"
    port = req.get("port")
    if (_s(req.get("method")) or "").upper() == "CONNECT":
        return format_addr(host, port)
    netloc = format_addr(_url_host(req, host), None if port in (None, _DEFAULT_PORTS.get(scheme)) else port)
    return f"{scheme}://{netloc}{_s(req.get('path')) or '/'}"


def _messages(holder: dict[str, Any], *, ws: bool = False) -> tuple[int, int | None, int | None]:
    """(count, bytes_up, bytes_down); byte counts are None when payloads are unavailable.

    tcp/udp messages are (from_client, content, ts); websocket ones (type, from_client, content, ...)
    and only counted."""
    msgs = holder.get("messages") or []
    if ws:
        return (len(msgs) or int(holder.get("messages_count") or 0)), None, None
    if not msgs and "messages_count" in holder:
        return int(holder["messages_count"] or 0), holder.get("bytes_up"), holder.get("bytes_down")
    up = sum(len(m[1]) for m in msgs if m[0])
    down = sum(len(m[1]) for m in msgs if not m[0])
    return len(msgs), up, down


def _last(*values: Any) -> float | None:
    nums = [v for v in values if isinstance(v, (int, float))]
    return max(nums) if nums else None


def extract_meta(state: FlowState) -> dict[str, Any]:
    """Extract the index metadata from a flow state (None values omitted)."""
    ws = state.get("websocket")
    ftype = "websocket" if ws is not None else state.get("type", "http")
    cc: dict[str, Any] = state.get("client_conn") or {}
    sc: dict[str, Any] = state.get("server_conn") or {}
    req: dict[str, Any] = state.get("request") or {}
    resp: dict[str, Any] = state.get("response") or {}
    err = state.get("error") or {}
    m: dict[str, Any] = {"type": ftype}
    started = state.get("timestamp_created")
    ended: float | None = None
    server = addr(sc.get("address")) or addr(sc.get("peername"))

    if ftype in ("http", "websocket"):
        started = req.get("timestamp_start") or started
        ended = resp.get("timestamp_end")
        if ws is not None:
            ended = ws.get("timestamp_end") or ended
        if req.get("host"):
            server = addr((req["host"], req.get("port")))
        m.update(
            method=_s(req.get("method")),
            url=http_url(req),
            http_version=_s(req.get("http_version")),
            status=resp.get("status_code"),
            req_type=_header(req, b"content-type"),
            resp_type=_header(resp, b"content-type"),
            req_bytes=_size(req) if req else None,
            resp_bytes=_size(resp) if resp else None,
        )
        if ws is not None:
            m["messages"] = _messages(ws, ws=True)[0]
            m["close_code"] = ws.get("close_code")
    elif ftype in ("tcp", "udp"):
        ended = _last(cc.get("timestamp_end"), sc.get("timestamp_end"))
        m["messages"], m["bytes_up"], m["bytes_down"] = _messages(state)
        m["sni"] = cc.get("sni") or sc.get("sni")
    elif ftype == "dns":
        started = req.get("timestamp") or started
        ended = resp.get("timestamp")
        q = (req.get("questions") or [{}])[0]
        m["qname"] = q.get("name")
        m["qtype"] = dns.types.to_str(q["type"]) if "type" in q else None
        if resp:
            m["rcode"] = dns.response_codes.to_str(resp.get("response_code", 0))
            m["answers"] = len(resp.get("answers") or [])

    if ended is None and err:
        ended = err.get("timestamp")
    m["started"] = started
    m["ended"] = ended
    if started is not None and ended is not None:
        m["duration_ms"] = round((ended - started) * 1000)
    m["client"] = addr(cc.get("peername"))
    m["listener"] = cc.get("proxy_mode")  # the mode spec that accepted the connection
    m["server"] = server
    m["error"] = err.get("msg") if err else None
    m["comment"] = state.get("comment") or None
    if state.get("is_replay"):
        m["is_replay"] = state["is_replay"]
    return {k: v for k, v in m.items() if v is not None}


def status_of(state: FlowState, *, live: bool, intercepted: bool) -> FlowStatus:
    """live / intercepted while in flight, else error if the flow carries an error, else complete."""
    if live:
        return "intercepted" if intercepted else "live"
    return "error" if state.get("error") else "complete"


_MARK = re.compile(r"…\[\+(\d+) chars\]\Z")


def cut(text: str, limit: int) -> tuple[str, bool]:
    """text, or its first `limit` characters marked '…[+N chars]' with N counted against the original
    (a text already cut this way is cut further with the right count)."""
    m = _MARK.search(text)
    full_len = m.start() + int(m[1]) if m else len(text)
    body = text[: m.start()] if m else text
    if len(body) <= limit:
        return text, False
    return f"{body[:limit]}…[+{full_len - limit} chars]", True


def _size_str(n: int) -> str:
    if n < 1024:
        return f"{n}B"
    value = float(n)
    for unit in ("KB", "MB", "GB"):
        value /= 1024
        if value < 1024 or unit == "GB":
            return f"{value:.1f}{unit}" if value < 10 else f"{value:.0f}{unit}"
    raise AssertionError  # unreachable


def summary(meta: dict[str, Any], text_max: int | None = None) -> str:
    """One human-readable line describing the flow; text_max cuts every string in it (marked)."""
    if text_max is not None:
        meta = {k: cut(v, text_max)[0] if isinstance(v, str) else v for k, v in meta.items()}
    t = meta.get("type")
    dur = f"{meta['duration_ms']}ms" if "duration_ms" in meta else None
    if t in ("http", "websocket"):
        url = meta.get("url", "?")
        if t == "websocket":
            parts = ["WS", url]  # same URL as the `url` field (the upgrade request)
            if "messages" in meta:
                parts.append(f"{meta['messages']} msgs")
        else:
            parts = [meta.get("method", "?"), url]
            if "status" in meta:
                ctype = (meta.get("resp_type") or "").split(";")[0].strip()
                parts += ["→", str(meta["status"])]
                if ctype:
                    parts.append(ctype)
                if "resp_bytes" in meta:
                    parts.append(_size_str(meta["resp_bytes"]))
        if dur:
            parts.append(dur)
    elif t in ("tcp", "udp"):
        parts = [t.upper(), meta.get("server", "?")]
        if "messages" in meta:
            parts.append(f"{meta['messages']} msgs")
        if "bytes_up" in meta:
            parts.append(f"↑{_size_str(meta['bytes_up'])}")
        if "bytes_down" in meta:
            parts.append(f"↓{_size_str(meta['bytes_down'])}")
        if dur:
            parts.append(dur)
    else:
        parts = ["DNS", meta.get("qtype", "?"), meta.get("qname", "?")]
        if "rcode" in meta:
            parts += ["→", meta["rcode"], f"{meta.get('answers', 0)} answers"]
        if dur:
            parts.append(dur)
    if "error" in meta:
        parts.append(f"ERROR: {meta['error']}")
    return " ".join(parts)


LINE_TEXT_MAX = 200

# Characters that end or rewrite a line (str.splitlines() splits on some of them; ESC drives terminals).
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def visible(text: str) -> str:
    """text with control characters and line/paragraph separators escaped (\\n, \\x1b, \\u2028), so
    text from traffic stays on its line in a result."""
    return _CONTROL.sub(lambda m: m[0].encode("unicode_escape").decode("ascii"), text)


def row_line(row: dict[str, Any], today: str | None = None) -> str:
    """A flow as one line of text: id, start time (server local time; the date only when it is not
    today), state unless complete/error, the summary, the comment."""
    started = row.get("started")
    if started is None:
        when = "-"
    else:
        stamp = time.localtime(started)
        day = time.strftime("%Y-%m-%d", stamp)
        when = time.strftime(
            "%H:%M:%S" if day == (today or time.strftime("%Y-%m-%d")) else "%Y-%m-%d %H:%M:%S", stamp
        )
    fields = [str(row.get("id")), when]
    if row.get("state") in ("live", "intercepted"):
        fields.append(f"[{row['state']}]")
    fields.append(summary(row, LINE_TEXT_MAX))
    if row.get("comment"):
        fields.append(f"# {cut(str(row['comment']), LINE_TEXT_MAX)[0]}")
    return visible(" ".join(fields))
