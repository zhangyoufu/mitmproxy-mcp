# ruff: file-ignore[ambiguous-unicode-character-string]
"""Content layer: turn a flow state dict into byte-stream "parts" and render them for an agent.

Everything here is pure (state dict in, data out). Decoding streams in bounded chunks, so a decompression
bomb cannot exhaust memory: see ``decode_stream``.
"""

import base64
import codecs
import copy
import itertools
import json
import re
import zlib
from compression import zstd
from dataclasses import dataclass, field
from typing import Any
lazy from collections.abc import Callable, Generator, Iterator, Sequence

import brotli
from mitmproxy import dns

from .meta import addr, cut, http_url
lazy from .contracts import FlowState, FlowType

MAX_DECODED_DEFAULT = 64 * 1024 * 1024
DEFAULT_LENGTH = {"text": 32768, "hex": 8192, "base64": 24576}  # ~20k tokens per page
MAX_LENGTH = DEFAULT_LENGTH  # a page stays within the output budget; larger reads: flow_export
ENCODINGS = ("auto", "text", "hex", "base64")
MAX_MESSAGE_LIMIT = 1000
OUTPUT_BUDGET = 40_000  # characters of JSON per tool result (~10k tokens); lists stop here (size_limit)
TEXT_PAGE_CHARS = (
    36_000  # a text page as JSON: control characters take 6 (\u0001), quotes 2; past it: shorter
)

# Per-field caps of flow_get. Each cut is marked in the value itself ("…[+N chars]") and summarised in
# `truncated`; the complete values are in the request_head / response_head parts (flow_read).
HEADER_VALUE_MAX = 1024
COOKIE_VALUE_MAX = 128  # per cookie in Cookie / Set-Cookie: every cookie name stays visible
HEADERS_CHARS_MAX = 10_000  # JSON chars per header section; past it: name only (cut to 64), then a count
TRAILERS_CHARS_MAX = 2_000
_NAME_ONLY_RESERVE = 1_500  # of the section budget, kept for name-only entries
HEADERS_COUNT_MAX = 200
URL_MAX = 2048
TEXT_FIELD_MAX = 1024  # comment, error message, reason phrase, close reason, DNS record data
SHORT_FIELD_MAX = 256  # content type / content encoding as displayed (decoding uses the full value)
STRING_MAX = 2048  # any other string in a tool result (a last line of defence, see tools._result)
DNS_RECORDS_MAX = 50  # per section
DNS_CHARS_MAX = 12_000  # JSON chars of records per DNS message (request + response stays under OUTPUT_BUDGET)

# --------------------------------------------------------------------------------------------
# State accessors
# --------------------------------------------------------------------------------------------


def flow_type(state: FlowState) -> FlowType:
    """http / websocket / tcp / udp / dns (a websocket is an http state with a websocket section)."""
    kind = state.get("type")
    if kind == "http" and state.get("websocket"):
        return "websocket"
    if kind in ("http", "tcp", "udp", "dns"):
        return kind
    raise ValueError(f"unsupported flow type: {kind!r}")


def _text(value: Any) -> str:
    if isinstance(value, bytes | bytearray):
        return bytes(value).decode("utf-8", "replace")
    return "" if value is None else str(value)


def _headers(msg: dict[str, Any] | None) -> list[tuple[str, str]]:
    """Headers in wire order, duplicates preserved."""
    return [(_text(k), _text(v)) for k, v in ((msg or {}).get("headers") or ())]


def headers_text(msg: dict[str, Any] | None) -> str:
    """Headers and trailers in wire order as 'name: value\\r\\n' lines (empty if msg is absent)."""
    if not msg:
        return ""
    fields = [
        *_headers(msg),
        *((_text(k), _text(v)) for k, v in msg.get("trailers") or ()),
    ]
    return "".join(f"{k}: {v}\r\n" for k, v in fields)


def _header_values(msg: dict[str, Any] | None, name: str) -> list[str]:
    return [v for k, v in _headers(msg) if k.lower() == name]


def _content_type(msg: dict[str, Any] | None) -> str | None:
    values = _header_values(msg, "content-type")
    return values[0] if values else None


def _content_encoding(msg: dict[str, Any] | None) -> str | None:
    values = _header_values(msg, "content-encoding")
    return ", ".join(values) if values else None


def request_url(state: FlowState) -> str | None:
    """The same URL as the index's `url` field."""
    req = state.get("request")
    if not req or state.get("type") != "http":
        return None
    return http_url(req)


def _raw_messages(state: FlowState) -> Sequence[Any]:
    kind = flow_type(state)
    if kind == "websocket":
        return (state.get("websocket") or {}).get("messages") or ()
    if kind in ("tcp", "udp"):
        return state.get("messages") or ()
    raise ValueError(f"flow type {kind} has no messages")


def _decode_message(
    kind: FlowType, m: Sequence[Any]
) -> tuple[bool | None, bool, bytes, float, dict[str, bool]]:
    if kind == "websocket":
        flags = {}
        if len(m) > 4 and m[4]:
            flags["dropped"] = True
        if len(m) > 5 and m[5]:
            flags["injected"] = True
        return m[0] == 1, bool(m[1]), bytes(m[2]), m[3], flags
    return None, bool(m[0]), bytes(m[1]), m[2], {}


def iter_messages(state: FlowState) -> Iterator[tuple[bool | None, bool, bytes, float, dict[str, bool]]]:
    """Normalised (is_text, from_client, payload, timestamp, flags) for ws/tcp/udp messages, lazily."""
    kind = flow_type(state)
    for m in _raw_messages(state):
        yield _decode_message(kind, m)


def _message_count(state: FlowState) -> int:
    holder = (state.get("websocket") if flow_type(state) == "websocket" else state) or {}
    return len(holder.get("messages") or ())


def valid_parts(state: FlowState) -> list[str]:
    kind = flow_type(state)
    if kind == "websocket":
        return ["request_head", "request", "response_head", "response", "message"]
    if kind in ("tcp", "udp"):
        return ["message"]
    if kind == "http":
        return ["request_head", "request", "response_head", "response"]
    return ["request", "response"]


HEAD_PARTS = ("request_head", "response_head")


def _as_bytes(value: Any) -> bytes:
    if isinstance(value, bytes | bytearray):
        return bytes(value)
    return b"" if value is None else str(value).encode()


def head_bytes(state: FlowState, part: str) -> bytes:
    """Start line and header fields exactly as recorded, as HTTP/1.1-style text (also for HTTP/2 and
    HTTP/3 flows, whose heads have no such wire form): 'GET <url> HTTP/2.0' or 'HTTP/2.0 200 OK', then
    one 'name: value' line per field in recorded order (CRLF line ends), then trailers, if any, after
    an empty line."""
    side = part.removesuffix("_head")
    msg = state.get(side)
    if not msg:
        raise ValueError(f"no {side} yet (the flow has no {side} recorded)")
    version = _as_bytes(msg.get("http_version"))
    if side == "request":
        start = b"%s %s %s" % (_as_bytes(msg.get("method")), (request_url(state) or "").encode(), version)
    else:
        start = b"%s %d %s" % (version, msg.get("status_code") or 0, _as_bytes(msg.get("reason")))
    lines = [start, *(b"%s: %s" % (_as_bytes(k), _as_bytes(v)) for k, v in msg.get("headers") or ())]
    if msg.get("trailers"):
        lines += [b"", *(b"%s: %s" % (_as_bytes(k), _as_bytes(v)) for k, v in msg["trailers"])]
    return b"\r\n".join(lines) + b"\r\n"


def dns_message(msg_state: dict[str, Any]) -> dns.DNSMessage:
    # from_state mutates its argument
    return dns.DNSMessage.from_state(copy.deepcopy(msg_state))


def dns_text(state: FlowState) -> str:
    """Textual rendering of a dns flow (used by flow_detail-like views and grep)."""
    lines: list[str] = []
    for side in ("request", "response"):
        raw = state.get(side)
        if not raw:
            continue
        j = dns_message(raw).to_json()
        lines.append(f"{side}: id={j['id']} op={j['op_code']} rcode={j['response_code']}")
        lines.extend(f"  question: {q['name']} {q['type']} {q['class']}" for q in j["questions"])
        for section in ("answers", "authorities", "additionals"):
            lines.extend(
                f"  {section[:-1]}: {rr['name']} {rr['type']} {rr['class']} ttl={rr['ttl']} {rr['data']}"
                for rr in j[section]
            )
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------------------------
# Bounded decoding
# --------------------------------------------------------------------------------------------


# Each decoder turns an iterator of input chunks into output chunks of about _CHUNK bytes, so
# memory stays bounded however far the output is consumed. Problems that are not errors (stream
# incomplete, trailing garbage) are appended to `notes`. Concatenated gzip members (RFC 1952 2.2)
# and zstd frames (RFC 8878 3.1) are all decoded, unlike a single decompressor call.

_CHUNK = 1 << 20
_INCOMPLETE = "the compressed stream is incomplete (body cut short?); returning the bytes decoded so far"
type _Decoder = Callable[[Iterator[bytes], list[str]], Iterator[bytes]]


def _trailing(data: bytes, rest: Iterator[bytes]) -> str:
    return f"ignored {len(data) + sum(map(len, rest))} bytes of undecodable data after the compressed stream"


def _zlib_stream(src: Iterator[bytes], notes: list[str], wbits: int) -> Iterator[bytes]:
    dec, first_member, fed = zlib.decompressobj(wbits=wbits), True, False
    for data in src:
        while data:
            if dec.eof:
                if wbits < 0:  # raw deflate has no members
                    notes.append(_trailing(data, src))
                    return
                dec, first_member = zlib.decompressobj(wbits=wbits), False
            try:
                out = dec.decompress(data, _CHUNK)
            except zlib.error:
                if first_member:
                    raise
                notes.append(_trailing(data, src))
                return
            fed = True
            if out:
                yield out
            data = dec.unused_data if dec.eof else dec.unconsumed_tail
            while not data and not dec.eof and len(out) == _CHUNK:  # output still pending inside zlib
                if out := dec.decompress(b"", _CHUNK):
                    yield out
    if fed and not dec.eof:
        notes.append(_INCOMPLETE)


def _deflate_stream(src: Iterator[bytes], notes: list[str]) -> Iterator[bytes]:
    """deflate: zlib-wrapped as the RFC says, or raw deflate as some servers send it."""
    first = next(src, b"")
    try:
        zlib.decompressobj(wbits=15).decompress(first, 1)  # a header or first-block error shows at once
        wbits = 15
    except zlib.error:
        wbits = -15
    return _zlib_stream(itertools.chain((first,), src), notes, wbits)


def _brotli_stream(src: Iterator[bytes], notes: list[str]) -> Iterator[bytes]:
    dec, fed = brotli.Decompressor(), False
    for data in src:
        fed = True
        if out := dec.process(data, output_buffer_limit=_CHUNK):
            yield out
        while not dec.is_finished() and not dec.can_accept_more_data():  # output still pending
            if out := dec.process(b"", output_buffer_limit=_CHUNK):
                yield out
    if fed and not dec.is_finished():
        notes.append(_INCOMPLETE)


def _zstd_stream(src: Iterator[bytes], notes: list[str]) -> Iterator[bytes]:
    dec, first_frame, fed = zstd.ZstdDecompressor(), True, False
    for data in src:
        while data or (fed and not dec.eof and not dec.needs_input):
            try:
                out = dec.decompress(data, _CHUNK)
            except zstd.ZstdError:
                if first_frame:
                    raise
                notes.append(_trailing(data, src))
                return
            fed = True
            if out:
                yield out
            data = b""
            if dec.eof:
                data, dec, first_frame, fed = dec.unused_data, zstd.ZstdDecompressor(), False, False
    if fed and not dec.eof:
        notes.append(_INCOMPLETE)


_DECODERS: dict[str, _Decoder] = {
    "gzip": lambda src, notes: _zlib_stream(src, notes, 31),
    "x-gzip": lambda src, notes: _zlib_stream(src, notes, 31),
    "deflate": _deflate_stream,
    "deflateraw": lambda src, notes: _zlib_stream(src, notes, -15),  # mitmproxy's name for raw deflate
    "br": _brotli_stream,
    "zstd": _zstd_stream,
}


class _StageFailed(Exception):
    def __init__(self, stage: int, coding: str, error: Exception) -> None:
        super().__init__(stage, coding, error)
        self.stage, self.coding, self.error = stage, coding, error


def _stage(stream: Iterator[bytes], stage: int, coding: str) -> Iterator[bytes]:
    try:
        yield from stream
    except _StageFailed:
        raise
    except Exception as e:  # corrupt input of any codec
        raise _StageFailed(stage, coding, e) from e


@dataclass
class Decoding:
    """Filled in while a decode_stream is consumed."""

    notes: list[str] = field(default_factory=list)
    decoded: bool = False  # at least one coding was removed


def decode_stream(data: bytes, encoding: str | None, info: Decoding) -> Generator[bytes]:
    """Remove Content-Encoding lazily, in chunks of about 1 MiB: memory stays bounded.

    An unknown coding stops decoding there: the bytes come out still encoded with it, with a note.
    A coding that fails before producing any output is treated the same way; one that fails later
    ends the output after the bytes decoded so far, with a note (so whether damage shows as one or the
    other depends on where it is relative to the ~1 MiB output chunks). Incomplete streams and trailing
    garbage are decoded as far as possible, with a note.
    """
    codings = [c.strip().lower() for c in (encoding or "").split(",") if c.strip()]
    codings = [c for c in codings if c != "identity"]
    if not data:  # HEAD, 204 and 304 responses keep the Content-Encoding header of the full body
        return
    stages: list[str] = []
    for coding in reversed(codings):  # the last listed coding was applied last
        if coding not in _DECODERS:
            name = cut(coding, SHORT_FIELD_MAX)[0]
            info.notes.append(f"unknown Content-Encoding {name!r}; returning bytes still encoded with it")
            break
        stages.append(coding)
    while True:
        stream: Iterator[bytes] = iter((data,))
        for i, coding in enumerate(stages):
            stream = _stage(_DECODERS[coding](stream, info.notes), i, coding)
        produced = False
        try:
            for chunk in stream:
                if not produced:
                    produced, info.decoded = True, bool(stages)
                yield chunk
            info.decoded = bool(stages)
            return
        except _StageFailed as f:
            if produced:
                info.notes.append(
                    f"failed to decode {f.coding}: {f.error}; returning the bytes decoded so far"
                )
                return
            info.notes.append(
                f"failed to decode {f.coding}: {f.error}; returning bytes still encoded with it"
            )
            stages = stages[: f.stage]  # decode again without the failing coding (and those after it)


def decode_body(
    data: bytes, encoding: str | None, max_decoded: int, *, note_cap: bool = True
) -> tuple[bytes, bool, bool, list[str]]:
    """Remove Content-Encoding, keeping at most max_decoded bytes.

    Returns (data, decoded, truncated, notes); ``truncated`` means more decoded data exists. The
    result is always a prefix of the fully decoded body (see decode_stream).
    """
    info = Decoding()
    out, capped = _take(decode_stream(data, encoding, info), max_decoded, info.notes, note_cap=note_cap)
    return out, info.decoded, capped, info.notes


def _take(
    chunks: Generator[bytes], cap: int, notes: list[str], *, note_cap: bool = True
) -> tuple[bytes, bool]:
    """At most `cap` bytes of a decoded stream, and whether more existed (noted as decoded_cap)."""
    out = bytearray()
    try:
        for chunk in chunks:
            room = cap - len(out)
            out += chunk[:room]
            if len(chunk) > room:
                if note_cap:
                    notes.append(f"decoded output capped at {cap} bytes (decoded_cap)")
                return bytes(out), True
    finally:
        chunks.close()
    return bytes(out), False


# --------------------------------------------------------------------------------------------
# Parts
# --------------------------------------------------------------------------------------------


@dataclass
class PartBytes:
    data: bytes
    content_type: str | None = None
    content_encoding: str | None = None
    decoded: bool = False
    decoded_truncated: bool = False
    is_text: bool | None = None  # websocket messages only
    notes: list[str] = field(default_factory=list)


def _body_source(state: FlowState, part: str) -> tuple[dict[str, Any], bytes]:
    msg = state.get(part)
    kind = flow_type(state)
    if not msg:
        err = state.get("error")
        if err:
            raise ValueError(f"no {part}: the flow failed with error: {_text(err.get('msg'))}")
        raise ValueError(f"no {part} yet (the flow has no {part} recorded)")
    if kind == "dns":
        return msg, dns_message(msg).packed
    content = msg.get("content")
    if content is None:
        err = state.get("error")
        why = f"the flow ended with an error first: {_text(err.get('msg'))}" if err else "it was not recorded"
        raise ValueError(f"{part} body is not available ({why})")
    return msg, bytes(content)


def _once(data: bytes) -> Generator[bytes]:
    yield data


def part_stream(
    state: FlowState, part: str, index: int | None = None, *, decode: bool = True
) -> tuple[PartBytes, Generator[bytes]]:
    """A part as lazy chunks (decoded in bounded memory). The PartBytes carries the metadata with
    data=b""; its `decoded` and `notes` are filled in as the chunks are consumed."""
    kind = flow_type(state)
    valid = valid_parts(state)
    if part not in valid:
        raise ValueError(f"part {part!r} is not valid for a {kind} flow; valid parts: {', '.join(valid)}")
    if part == "message":
        raw_msgs = _raw_messages(state)
        total = len(raw_msgs)
        if index is None:
            raise ValueError(f"part 'message' needs an index (0..{total - 1}; {total} messages)")
        if not 0 <= index < total:
            raise ValueError(f"message index {index} out of range: the flow has {total} messages")
        is_text, _, payload, _, _ = _decode_message(kind, raw_msgs[index])
        return PartBytes(data=b"", is_text=is_text), _once(payload)
    if index is not None:
        raise ValueError(f"part {part!r} does not take an index")
    if part in HEAD_PARTS:
        return PartBytes(data=b"", content_type="text/plain"), _once(head_bytes(state, part))
    msg, raw = _body_source(state, part)
    if kind == "dns":
        return PartBytes(data=b"", content_type="application/dns-message"), _once(raw)
    pb = PartBytes(data=b"", content_type=_content_type(msg), content_encoding=_content_encoding(msg))
    if not decode or not pb.content_encoding:
        return pb, _once(raw)
    info = Decoding(notes=pb.notes)

    def chunks() -> Generator[bytes]:
        try:
            for chunk in decode_stream(raw, pb.content_encoding, info):
                pb.decoded = info.decoded  # set before the first chunk
                yield chunk
        finally:
            pb.decoded = info.decoded

    return pb, chunks()


def get_part(
    state: FlowState,
    part: str,
    index: int | None = None,
    *,
    decode: bool = True,
    max_decoded: int = MAX_DECODED_DEFAULT,
) -> PartBytes:
    pb, chunks = part_stream(state, part, index, decode=decode)
    if not (decode and pb.content_encoding):  # nothing to decode: the stored bytes as they are
        pb.data = b"".join(chunks)
        return pb
    pb.data, pb.decoded_truncated = _take(chunks, max_decoded, pb.notes)
    return pb


def list_parts(state: FlowState) -> list[dict[str, Any]]:
    """Parts of a flow. Messages are summarised in one entry (use flow_messages to enumerate)."""
    kind = flow_type(state)
    out: list[dict[str, Any]] = []
    for part in valid_parts(state):
        if part == "message":
            out.append({"part": "message", "count": _message_count(state)})
            continue
        if part in HEAD_PARTS:
            if state.get(part.removesuffix("_head")):
                out.append({"part": part, "size": len(head_bytes(state, part))})
            continue
        msg = state.get(part)
        if not msg:
            continue
        entry: dict[str, Any] = {"part": part}
        if kind == "dns":
            entry["size"] = len(dns_message(msg).packed)
            entry["content_type"] = "application/dns-message"
        else:
            content = msg.get("content")
            entry["size"] = len(content) if content is not None else None
            entry["available"] = content is not None
            entry["content_type"] = shown(_content_type(msg))
            entry["content_encoding"] = shown(_content_encoding(msg))
        out.append({k: v for k, v in entry.items() if v is not None})
    return out


# --------------------------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------------------------


def hexdump(data: bytes, base: int = 0) -> str:
    """xxd-style lines with absolute offsets: ``00000000: 4865 6c6c 6f0a    Hello.``"""
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        groups = [chunk[j : j + 2].hex() for j in range(0, len(chunk), 2)]
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08x}: {' '.join(groups):<39}  {ascii_}")
    return "\n".join(lines)


def _text_end(data: bytes, start: int, end: int) -> int:
    """Move end back so the page does not split a UTF-8 sequence (end stays > start)."""
    if end >= len(data):
        return end
    dec = codecs.getincrementaldecoder("utf-8")("replace")
    dec.decode(data[start:end], final=False)
    pending = len(dec.getstate()[0])
    return end - pending if end - pending > start else end


def _mostly_control(text: str) -> bool:
    """More than 30% control characters (other than tab/CR/LF): shown as text it is mostly escapes."""
    return (
        sum(1 for c in text if (c < " " and c not in "\t\r\n") or "\x7f" <= c <= "\x9f") * 10 > len(text) * 3
    )


def _text_fit(data: bytes, start: int, end: int) -> int:
    """end, moved back (to a character boundary) until the page takes at most TEXT_PAGE_CHARS as JSON."""
    if json_size(data[start:end].decode("utf-8", "replace")) <= TEXT_PAGE_CHARS:
        return end
    lo, hi = start + 1, end  # a single byte always fits
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if json_size(data[start:mid].decode("utf-8", "replace")) <= TEXT_PAGE_CHARS:
            lo = mid
        else:
            hi = mid - 1
    return _text_end(data, start, lo)


def render(
    data: bytes,
    offset: int = 0,
    length: int | None = None,
    encoding: str = "auto",
    *,
    decoded_truncated: bool = False,
) -> dict[str, Any]:
    if encoding not in ENCODINGS:
        raise ValueError(f"unknown encoding {encoding!r}; use one of: {', '.join(ENCODINGS)}")
    total = len(data)
    if offset < 0 or offset > total:
        raise ValueError(f"offset {offset} out of range: the part has {total} bytes")
    if length is not None and length <= 0:
        raise ValueError("length must be positive")
    notes: list[str] = []
    enc = encoding
    explicit_length = length is not None

    def page(kind: str) -> tuple[int, int]:
        n = length if explicit_length and length is not None else DEFAULT_LENGTH[kind]
        end = min(total, offset + min(n, MAX_LENGTH[kind]))
        return offset, _text_end(data, offset, end) if kind == "text" else end

    if enc in ("auto", "text"):
        start, end = page("text")
        chunk = data[start:end]
        if enc == "auto":
            try:
                enc = "hex" if b"\x00" in chunk or _mostly_control(chunk.decode("utf-8")) else "text"
            except UnicodeDecodeError:
                enc = "hex"
    else:
        start, end = page(enc)
    if enc == "hex" and encoding == "auto":
        start, end = page("hex")  # auto fell back to hex: use the hex page size
    if enc == "text" and (fit := _text_fit(data, start, end)) < end:
        notes.append(
            f"page shortened to {fit - start} bytes: escaped as JSON (control characters, quotes) the "
            f"text would exceed {TEXT_PAGE_CHARS} characters; encoding='hex' shows more bytes per page"
        )
        end = fit
    chunk = data[start:end]
    if length is not None and length > MAX_LENGTH[enc] and total - start > MAX_LENGTH[enc]:
        # only when the cap of the encoding finally used really returned fewer bytes
        notes.append(
            f"length capped at {MAX_LENGTH[enc]} bytes for {enc} pages; use flow_export for large content"
        )

    result: dict[str, Any] = {"encoding": enc}
    if enc == "text":
        if 0 < start < total and 0x80 <= data[start] < 0xC0:
            notes.append(f"offset {start} is inside a multibyte character; leading bytes shown as U+FFFD")
        result["data"] = chunk.decode("utf-8", "replace")
        try:
            chunk.decode("utf-8")
            result["lossy"] = False
        except UnicodeDecodeError:
            result["lossy"] = True
    elif enc == "hex":
        result["data"] = hexdump(chunk, start)
    else:
        result["data"] = base64.b64encode(chunk).decode("ascii")
    more = end < total
    result.update(offset=start, length=len(chunk), total_bytes=total, truncated=more)
    result["next_offset"] = end if more else None
    if more:
        result["reason"] = "page_limit"
        result["notice"] = (
            f"[truncated: bytes {start}–{end - 1} of {total} (page_limit); continue with offset={end}]"
        )
        if decoded_truncated:
            result["notice"] += (
                f" (the decoded body was also capped at {total} bytes: decoded_cap; "
                "flow_export writes all of it)"
            )
    elif decoded_truncated:
        result["truncated"] = True
        result["reason"] = "decoded_cap"
        result["notice"] = (
            f"[truncated: decoded output capped at {total} bytes (decoded_cap); more data exists: "
            "flow_export writes all of it]"
        )
    if notes:
        result["notes"] = notes
    return result


# --------------------------------------------------------------------------------------------
# flow_detail / messages_page
# --------------------------------------------------------------------------------------------


# json.dumps(ensure_ascii=False) leaves these raw; they occur only inside strings, where \uXXXX is valid
_JSON_RAW = re.compile(r"[\x7f-\x9f\u2028\u2029]")


def json_dumps(value: Any) -> str:
    """Compact JSON as sent in a tool result: non-ASCII kept, C1 controls and line separators escaped."""
    line = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    return _JSON_RAW.sub(lambda m: f"\\u{ord(m[0]):04x}", line)


def json_size(value: Any) -> int:
    """Characters the value takes in a tool result (compact JSON, wire escaping included)."""
    return len(json_dumps(value))


def shown(value: str | None, limit: int = SHORT_FIELD_MAX) -> str | None:
    """A header-derived value as displayed: cut (marked), never altered for processing."""
    return None if value is None else cut(value, limit)[0]


def _clean(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


def _conn(conn: dict[str, Any] | None, primary: str) -> dict[str, Any] | None:
    if not conn:
        return None
    out = {"address": addr(conn.get(primary))}
    if primary != "peername" and conn.get("peername"):
        out["ip"] = addr(conn["peername"])
    tls = _clean(
        {
            "sni": conn.get("sni"),
            "alpn": _text(conn["alpn"]) if conn.get("alpn") else None,
            "tls_version": conn.get("tls_version"),
            "cipher": conn.get("cipher"),
        }
    )
    if tls:
        out["tls"] = tls
    return _clean(out) or None


def _body_detail(state: FlowState, part: str, preview_bytes: int) -> dict[str, Any]:
    msg = state[part]
    content = msg.get("content")
    out: dict[str, Any] = {
        "size": len(content) if content is not None else None,
        "content_type": shown(_content_type(msg)),
        "content_encoding": shown(_content_encoding(msg)),
    }
    if content is None:
        out["available"] = False
        return _clean(out)
    # the preview needs only the first bytes: decode with a small cap (+ slack for a split character)
    cap = preview_bytes + 4
    data, _, capped, notes = decode_body(bytes(content), _content_encoding(msg), cap, note_cap=False)
    r = render(data, 0, preview_bytes, "auto")
    out["preview"] = r["data"]
    out["preview_encoding"] = r["encoding"]
    out["preview_truncated"] = r["truncated"] or capped
    if notes:
        out["decode_notes"] = notes
    return _clean(out)


def _cut(text: str, limit: int) -> tuple[str, bool]:
    """text, or its first `limit` characters marked with how many were cut."""
    return cut(text, limit)


def _cap_cookie_value(pair: str) -> tuple[str, bool]:
    name, eq, value = pair.partition("=")
    if not eq:
        return pair, False
    value, cut = _cut(value, COOKIE_VALUE_MAX)
    return f"{name}={value}", cut


def _cap_cookies(name: str, value: str) -> tuple[str, int]:
    """Cookie: cap every cookie's value; Set-Cookie: cap the cookie's value, keep the attributes."""
    if name == "cookie":
        capped = [_cap_cookie_value(p.strip()) for p in value.split(";")]
        return "; ".join(c for c, _ in capped), sum(cut for _, cut in capped)
    first, sep, attrs = value.partition(";")
    capped_first, cut = _cap_cookie_value(first)
    return capped_first + sep + attrs, int(cut)


def _cap_headers(
    pairs: list[tuple[str, str]], label: str, full: str, notes: list[str], budget: int = HEADERS_CHARS_MAX
) -> list[list[str]]:
    """Headers within the per-field caps and the section budget (counted as JSON, so escaping is
    included). Every cut is marked in place: past the budget a header keeps only its name, then the
    rest are counted."""
    out: list[list[str]] = []
    used = cut = omitted = 0
    shown_count = 0
    reserve = min(_NAME_ONLY_RESERVE, budget // 5)
    for name, value in pairs:
        if shown_count == HEADERS_COUNT_MAX:
            break
        name_shown, name_cut = _cut(name, HEADER_VALUE_MAX)
        lower = name.lower()
        shown, cookies_cut = _cap_cookies(lower, value) if lower in ("cookie", "set-cookie") else (value, 0)
        shown, value_cut = _cut(shown, HEADER_VALUE_MAX)
        entry = [name_shown, shown]
        size = json_size(entry) + 1
        if used + size <= budget - reserve:
            cut += bool(name_cut or cookies_cut or value_cut)
        else:
            entry = [_cut(name, 64)[0], f"…[value omitted: header budget; {len(value)} chars]"]
            size = json_size(entry) + 1
            if used + size > budget:
                break
            omitted += 1
        used += size
        out.append(entry)
        shown_count += 1
    more = len(pairs) - shown_count
    if more:
        out.append(["…", f"[+{more} more headers]"])
    if cut or omitted or more:
        what = ", ".join(
            f"{n} {w}" for n, w in ((cut, "cut"), (omitted, "values omitted"), (more, "headers omitted")) if n
        )
        notes.append(f"{label}: {what}; complete: {full}")
    return out


def _cap_text(value: str, label: str, notes: list[str], full: str) -> str:
    value, cut = _cut(value, TEXT_FIELD_MAX)
    if cut:
        notes.append(f"{label} cut; complete: {full}")
    return value


def _full_ref(flow_id: Any, part: str) -> str:
    if flow_id is None:
        return f"flow_read part={part}"
    return f"flow_read(id={json.dumps(flow_id)}, part='{part}')"


_EXPORT_REF = "flows_export the flow and read the file"


def _http_message(
    state: FlowState, part: str, preview_bytes: int, flow_id: Any, notes: list[str]
) -> dict[str, Any] | None:
    msg = state.get(part)
    if not msg:
        return None
    full = _full_ref(flow_id, f"{part}_head")
    out: dict[str, Any] = {}
    if part == "request":
        url, cut = _cut(request_url(state) or "", URL_MAX)
        if cut:
            notes.append(f"request url cut; complete: {full}")
        out.update(method=_text(msg.get("method")), url=url)
    else:
        reason = _cap_text(_text(msg.get("reason")), "response reason", notes, full)
        out.update(status=msg.get("status_code"), reason=reason)
    out["http_version"] = _text(msg.get("http_version"))
    out["headers"] = _cap_headers(_headers(msg), f"{part} headers", full, notes)
    if msg.get("trailers"):
        trailers = [(_text(k), _text(v)) for k, v in msg["trailers"]]
        out["trailers"] = _cap_headers(trailers, f"{part} trailers", full, notes, TRAILERS_CHARS_MAX)
    out["body"] = _body_detail(state, part, preview_bytes)
    return out


def _dns_records(
    records: list[dict[str, Any]],
    label: str,
    notes: list[str],
    budget: list[int],
    *,
    keep_first: bool = False,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cut_count = 0
    for rr in records[:DNS_RECORDS_MAX]:
        item = rr
        name, name_cut = _cut(str(rr.get("name", "")), TEXT_FIELD_MAX)
        data, data_cut = _cut(str(rr.get("data", "")), TEXT_FIELD_MAX)
        if name_cut or data_cut:
            item = {**rr}
            if name_cut:
                item["name"] = name
            if data_cut:
                item["data"] = data
        size = json_size(item) + 1
        if size > budget[0] and not (keep_first and not out):
            break
        budget[0] = max(0, budget[0] - size)
        cut_count += bool(name_cut or data_cut)
        out.append(item)
    more = len(records) - len(out)
    if more:
        out.append({"omitted": more})
    if cut_count or more:
        what = ", ".join(f"{n} {w}" for n, w in ((cut_count, "records cut"), (more, "records omitted")) if n)
        notes.append(f"{label}: {what}; complete: flow_read part=request/response (DNS wire format)")
    return out


def _dns_detail(state: FlowState, notes: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for side in ("request", "response"):
        raw = state.get(side)
        if not raw:
            continue
        j = dns_message(raw).to_json()
        budget = [DNS_CHARS_MAX]
        out[side] = {
            "id": j["id"],
            "op_code": j["op_code"],
            "rcode": j["response_code"],
            "flags": [
                name
                for name, on in (
                    ("qr", not j["query"]),
                    ("aa", j["authoritative_answer"]),
                    ("tc", j["truncation"]),
                    ("rd", j["recursion_desired"]),
                    ("ra", j["recursion_available"]),
                )
                if on
            ],
            "questions": _dns_records(j["questions"], f"{side} questions", notes, budget, keep_first=True),
            "answers": _dns_records(j["answers"], f"{side} answers", notes, budget),
            "authorities": _dns_records(j["authorities"], f"{side} authorities", notes, budget),
            "additionals": _dns_records(j["additionals"], f"{side} additionals", notes, budget),
            "size": j["size"],
        }
    return out


def flow_detail(state: FlowState, preview_bytes: int = 512, flow_id: Any = None) -> dict[str, Any]:
    """Structured detail within the per-field caps; `truncated` lists every cut and where the complete
    value is (flow_id makes those references exact)."""
    kind = flow_type(state)
    notes: list[str] = []
    out: dict[str, Any] = {"type": kind}
    cc, sc = state.get("client_conn"), state.get("server_conn")
    if kind in ("http", "websocket"):
        out["request"] = _http_message(state, "request", preview_bytes, flow_id, notes)
        out["response"] = _http_message(state, "response", preview_bytes, flow_id, notes)
        req, resp = state.get("request") or {}, state.get("response") or {}
        out["timings"] = {
            "created": state.get("timestamp_created"),
            "client_connected": (cc or {}).get("timestamp_start"),
            "client_tls_setup": (cc or {}).get("timestamp_tls_setup"),
            "server_connected": (sc or {}).get("timestamp_start"),
            "server_tcp_setup": (sc or {}).get("timestamp_tcp_setup"),
            "server_tls_setup": (sc or {}).get("timestamp_tls_setup"),
            "request_start": req.get("timestamp_start"),
            "request_end": req.get("timestamp_end"),
            "response_start": resp.get("timestamp_start"),
            "response_end": resp.get("timestamp_end"),
            "server_closed": (sc or {}).get("timestamp_end"),
            "client_closed": (cc or {}).get("timestamp_end"),
        }
        if kind == "websocket":
            ws = state["websocket"]
            out["websocket"] = _clean(
                {
                    "messages": _message_count(state),
                    "close_code": ws.get("close_code"),
                    "close_reason": _cap_text(
                        _text(ws.get("close_reason")), "close_reason", notes, _EXPORT_REF
                    )
                    if ws.get("close_reason") is not None
                    else None,
                    "closed_by_client": ws.get("closed_by_client"),
                    "timestamp_end": ws.get("timestamp_end"),
                }
            )
    elif kind in ("tcp", "udp"):
        out["messages"] = _message_count(state)
        msgs = state.get("messages") or ()
        out["bytes_up"] = sum(len(m[1]) for m in msgs if m[0])
        out["bytes_down"] = sum(len(m[1]) for m in msgs if not m[0])
        out["timings"] = {
            "created": state.get("timestamp_created"),
            "client_connected": (cc or {}).get("timestamp_start"),
            "server_connected": (sc or {}).get("timestamp_start"),
            "server_closed": (sc or {}).get("timestamp_end"),
            "client_closed": (cc or {}).get("timestamp_end"),
        }
    else:
        out.update(_dns_detail(state, notes))
        out["timings"] = {
            "created": state.get("timestamp_created"),
            "request": (state.get("request") or {}).get("timestamp"),
            "response": (state.get("response") or {}).get("timestamp"),
        }
    if "timings" in out:
        out["timings"] = _clean(out["timings"])
    out["client"] = _conn(cc, "peername")
    out["server"] = _conn(sc, "address")
    err = state.get("error")
    if err:
        msg = _cap_text(_text(err.get("msg")), "error", notes, _EXPORT_REF)
        out["error"] = _clean({"msg": msg, "timestamp": err.get("timestamp")})
    if state.get("comment"):
        out["comment"] = _cap_text(_text(state["comment"]), "comment", notes, _EXPORT_REF)
    for key in ("is_replay", "marked", "intercepted"):
        if state.get(key):
            out[key] = state[key]
    if notes:
        out["truncated"] = notes
    return _clean(out)


def messages_page(
    state: FlowState, cursor: int = 0, limit: int = 50, preview_bytes: int = 256
) -> dict[str, Any]:
    kind = flow_type(state)
    if kind not in ("websocket", "tcp", "udp"):
        raise ValueError(f"flow type {kind} has no messages (only websocket, tcp and udp do)")
    total = _message_count(state)
    raw_msgs = _raw_messages(state)
    if total and not raw_msgs:
        raise ValueError("message payloads are not available in this (light) flow state")
    if cursor < 0 or cursor > total:
        raise ValueError(f"cursor {cursor} out of range: the flow has {total} messages")
    limit = max(1, min(limit, MAX_MESSAGE_LIMIT))
    end = min(total, cursor + limit)
    items = []
    used = 0
    for i in range(cursor, end):
        is_text, from_client, payload, ts, flags = _decode_message(kind, raw_msgs[i])
        item: dict[str, Any] = {"index": i, "from_client": from_client, "timestamp": ts}
        if is_text is not None:
            item["type"] = "text" if is_text else "binary"
        item["size"] = len(payload)
        r = render(payload, 0, preview_bytes, "auto")
        item.update(preview=r["data"], preview_encoding=r["encoding"], preview_truncated=r["truncated"])
        item.update(flags)
        used += json_size(item) + 1  # and the comma
        if items and used > OUTPUT_BUDGET:
            end = i
            break
        items.append(item)
    more = end < total
    out: dict[str, Any] = {
        "messages": items,
        "total_messages": total,
        "next_cursor": end if more else None,
        "truncated": more,
    }
    if more:
        reason = "size_limit" if end < min(total, cursor + limit) else "page_limit"
        out["reason"] = reason
        out["notice"] = (
            f"[truncated: messages {cursor}–{end - 1} of {total} ({reason}); continue with cursor={end}]"
        )
    return out
