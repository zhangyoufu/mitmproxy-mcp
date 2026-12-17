import base64
import gzip
import random
import time
import zlib
from compression import zstd
from typing import Any

import brotli
import pytest
from mitmproxy import dns, tcp
from mitmproxy.http import Headers
from mitmproxy.io import compat, tnetstring
from mitmproxy.test import tflow

from mitmproxy_mcp import parts


def http_state(body: bytes, encoding: str | None = None, **resp_kw: Any) -> dict[str, Any]:
    f = tflow.tflow(resp=True)
    assert f.response is not None
    f.response.content = None
    f.response.raw_content = body
    if encoding:
        f.response.headers["content-encoding"] = encoding
    return f.get_state()


def roundtrip(state: dict[str, Any]) -> dict[str, Any]:
    return compat.migrate_flow(tnetstring.loads(tnetstring.dumps(state)))  # ty: ignore[invalid-argument-type, invalid-explicit-return]


def all_states() -> dict[str, dict[str, Any]]:
    return {
        "http": tflow.tflow(resp=True).get_state(),
        "websocket": tflow.twebsocketflow().get_state(),
        "tcp": tflow.ttcpflow().get_state(),
        "udp": tflow.tudpflow().get_state(),
        "dns": tflow.tdnsflow(resp=True).get_state(),
    }


# ---- bounded decoding -------------------------------------------------------------------


@pytest.fixture(scope="module")
def bombs() -> dict[str, bytes]:
    zeros = b"\0" * (200 * 1024 * 1024)  # only while building the bombs, not at import
    return {
        "gzip": gzip.compress(zeros, 1),
        "deflate": zlib.compress(zeros, 1),
        "br": brotli.compress(zeros, quality=1),
        "zstd": zstd.compress(zeros),
    }


@pytest.mark.parametrize("coding", ["gzip", "deflate", "br", "zstd"])
def test_decompression_bomb_is_capped(bombs: dict[str, bytes], coding: str) -> None:
    state = http_state(bombs[coding], coding)
    t = time.monotonic()
    pb = parts.get_part(state, "response", max_decoded=1024 * 1024)
    assert time.monotonic() - t < 2
    assert pb.decoded and pb.decoded_truncated
    assert len(pb.data) == 1024 * 1024 and set(pb.data) == {0}
    assert any("decoded_cap" in n for n in pb.notes)


def test_small_bodies_decode_fully() -> None:
    for coding, enc in [
        ("gzip", gzip.compress),
        ("deflate", zlib.compress),
        ("br", brotli.compress),
        ("zstd", zstd.compress),
    ]:
        pb = parts.get_part(http_state(enc(b"hello world"), coding), "response")
        assert pb.data == b"hello world" and pb.decoded and not pb.decoded_truncated


def test_raw_deflate_fallback() -> None:
    c = zlib.compressobj(wbits=-15)
    raw = c.compress(b"raw deflate") + c.flush()
    assert parts.get_part(http_state(raw, "deflate"), "response").data == b"raw deflate"


def test_chained_encodings_decode_in_reverse_order() -> None:
    body = brotli.compress(gzip.compress(b"layers"))  # "gzip, br": gzip applied first
    pb = parts.get_part(http_state(body, "gzip, br"), "response")
    assert pb.data == b"layers" and pb.content_encoding == "gzip, br"


def test_decode_false_returns_wire_bytes() -> None:
    wire = gzip.compress(b"x")
    pb = parts.get_part(http_state(wire, "gzip"), "response", decode=False)
    assert pb.data == wire and not pb.decoded


def test_unknown_and_corrupt_encoding() -> None:
    pb = parts.get_part(http_state(b"abc", "snappy"), "response")
    assert pb.data == b"abc" and not pb.decoded and "unknown" in pb.notes[0]
    pb = parts.get_part(http_state(b"not gzip", "gzip"), "response")
    assert pb.data == b"not gzip" and not pb.decoded and "failed to decode" in pb.notes[0]


def test_concatenated_members_and_frames_decode_fully() -> None:
    gz = gzip.compress(b"first ") + gzip.compress(b"second")
    pb = parts.get_part(http_state(gz, "gzip"), "response")
    assert pb.data == b"first second" and pb.decoded and not pb.notes
    zs = zstd.compress(b"first ") + zstd.compress(b"second")
    pb = parts.get_part(http_state(zs, "zstd"), "response")
    assert pb.data == b"first second" and not pb.notes
    # the cap applies across members
    pb = parts.get_part(http_state(gz, "gzip"), "response", max_decoded=8)
    assert pb.data == b"first se" and pb.decoded_truncated


@pytest.mark.parametrize(
    "coding,compress",
    [
        ("gzip", gzip.compress),
        ("deflate", zlib.compress),
        ("br", brotli.compress),
        ("zstd", zstd.compress),
    ],
)
def test_truncated_stream_is_flagged(coding: str, compress: Any) -> None:
    body = random.Random(coding).randbytes(4000).hex().encode()  # incompressible, reproducible
    cut = compress(body)[: -max(8, len(compress(body)) // 3)]
    pb = parts.get_part(http_state(cut, coding), "response")
    assert body.startswith(pb.data) and len(pb.data) < len(body)
    assert not pb.decoded_truncated
    assert any("incomplete" in n for n in pb.notes), pb.notes


def test_trailing_garbage_after_stream_is_flagged() -> None:
    pb = parts.get_part(http_state(gzip.compress(b"payload") + b"junk!", "gzip"), "response")
    assert pb.data == b"payload" and any("ignored 5 bytes" in n for n in pb.notes), pb.notes


# ---- parts for every type ---------------------------------------------------------------


@pytest.mark.parametrize("rt", [False, True])
def test_every_part_type(rt: bool) -> None:
    states = all_states()
    if rt:
        states = {k: roundtrip(v) for k, v in states.items()}
    h = states["http"]
    assert parts.get_part(h, "request").data == b"content"
    assert parts.get_part(h, "response").data == b"message"
    assert parts.get_part(h, "response").content_type is None
    ws = states["websocket"]
    assert parts.flow_type(ws) == "websocket"
    assert parts.get_part(ws, "message", 0).data == b"hello binary"
    assert parts.get_part(ws, "message", 0).is_text is False
    assert parts.get_part(ws, "message", 1).is_text is True
    assert parts.get_part(ws, "request").data == b""
    assert parts.get_part(states["tcp"], "message", 1).data == b"it's me"
    assert parts.get_part(states["udp"], "message", 0).is_text is None
    d = states["dns"]
    pb = parts.get_part(d, "response")
    assert pb.data == parts.dns_message(d["response"]).packed and pb.data[:2] == b"\x00*"
    assert parts.get_part(d, "request").content_type == "application/dns-message"
    assert [p["part"] for p in parts.list_parts(ws)] == [
        "request_head",
        "request",
        "response_head",
        "response",
        "message",
    ]
    assert parts.list_parts(states["tcp"]) == [{"part": "message", "count": 2}]
    assert {p["part"]: p for p in parts.list_parts(h)}["response"]["size"] == 7


def test_part_errors() -> None:
    s = all_states()
    with pytest.raises(ValueError, match="valid parts: message"):
        parts.get_part(s["tcp"], "request")
    with pytest.raises(ValueError, match="valid parts: request_head, request, response_head, response"):
        parts.get_part(s["http"], "message", 0)
    with pytest.raises(ValueError, match="needs an index"):
        parts.get_part(s["tcp"], "message")
    with pytest.raises(ValueError, match="2 messages"):
        parts.get_part(s["tcp"], "message", 5)
    with pytest.raises(ValueError, match="does not take an index"):
        parts.get_part(s["http"], "request", 0)
    noresp = tflow.tflow(err=True).get_state()
    noresp["response"] = None
    with pytest.raises(ValueError, match="failed with error: error"):
        parts.get_part(noresp, "response")
    noresp["error"] = None
    with pytest.raises(ValueError, match="no response yet"):
        parts.get_part(noresp, "response")


def test_unrecorded_body_is_reported() -> None:
    f = tflow.tflow(resp=True)
    assert f.response is not None
    f.response.content = None
    state = f.get_state()
    with pytest.raises(ValueError, match="not available"):
        parts.get_part(state, "response")
    assert {p["part"]: p for p in parts.list_parts(state)}["response"] == {
        "part": "response",
        "available": False,
    }
    assert parts.flow_detail(state)["response"]["body"] == {"available": False}


# ---- render -----------------------------------------------------------------------------


def test_render_text_basic_and_notice() -> None:
    r = parts.render(b"Hello\n" * 10, 0, 20)
    assert r["encoding"] == "text" and r["length"] == 20 and r["lossy"] is False
    assert r["truncated"] and r["next_offset"] == 20 and r["reason"] == "page_limit"
    assert r["notice"] == "[truncated: bytes 0–19 of 60 (page_limit); continue with offset=20]"  # ruff: ignore[ambiguous-unicode-character-string]
    last = parts.render(b"Hello\n" * 10, 20, 100)
    assert not last["truncated"] and last["next_offset"] is None and "notice" not in last


@pytest.mark.parametrize("ch", ["é", "€", "😀"])
def test_render_text_never_splits_code_point(ch: str) -> None:
    data = ("a" + ch * 5).encode()
    n = len(ch.encode())
    pages, off = [], 0
    while off is not None:
        r = parts.render(data, off, 2 + n // 2, "text")
        assert r["lossy"] is False and "�" not in r["data"]
        pages.append(r["data"])
        assert r["length"] > 0
        off = r["next_offset"]
    assert "".join(pages) == "a" + ch * 5


def test_render_text_lossy_and_mid_character_offset() -> None:
    r = parts.render(b"ab\xffcd", encoding="text")
    assert r["data"] == "ab�cd" and r["lossy"] is True
    r = parts.render("é!".encode(), 1, encoding="text")
    assert r["data"] == "�!" and r["lossy"] and "inside a multibyte character" in r["notes"][0]


def test_render_hex_exact_format() -> None:
    data = b"Hello\n" + bytes(range(0x41, 0x4B))
    r = parts.render(data, 0, encoding="hex")
    assert r["data"] == "00000000: 4865 6c6c 6f0a 4142 4344 4546 4748 494a  Hello.ABCDEFGHIJ"
    r = parts.render(b"Hello\n", encoding="hex")
    assert r["data"] == "00000000: 4865 6c6c 6f0a" + " " * 27 + "Hello."
    r = parts.render(bytes(40), 16, 17, "hex")  # absolute offsets, odd trailing group
    assert r["data"].splitlines()[0].startswith("00000010: 0000")
    assert r["data"].splitlines()[1].startswith("00000020: 00 ")
    assert r["next_offset"] == 33 and r["offset"] == 16 and r["length"] == 17


def test_render_base64_and_defaults() -> None:
    data = bytes(range(256)) * 200
    r = parts.render(data, 0, None, "base64")
    assert r["length"] == 24576 and base64.b64decode(r["data"]) == data[:24576]
    assert parts.render(data, encoding="hex")["length"] == 8192
    assert parts.render(b"a" * 100000, encoding="text")["length"] == 32768


def test_render_auto_switches() -> None:
    assert parts.render(b"plain text")["encoding"] == "text"
    r = parts.render(b"\xff\xfe\x00" * 5000)
    assert r["encoding"] == "hex" and r["length"] == 8192
    assert parts.render(b"a\x00b")["encoding"] == "hex"
    # invalid bytes beyond the first page do not matter
    assert parts.render(b"a" * 100 + b"\xff", 0, 50)["encoding"] == "text"
    assert parts.render(b"")["data"] == "" and not parts.render(b"")["truncated"]


def test_render_decoded_cap_notice() -> None:
    r = parts.render(b"abc", decoded_truncated=True)
    assert r["truncated"] and r["reason"] == "decoded_cap" and r["next_offset"] is None
    assert "decoded_cap" in r["notice"]
    r = parts.render(b"abcdef", 0, 3, decoded_truncated=True)
    assert r["reason"] == "page_limit" and "decoded_cap" in r["notice"] and r["next_offset"] == 3


def test_render_bad_args() -> None:
    with pytest.raises(ValueError, match="offset 5"):
        parts.render(b"abc", 5)
    with pytest.raises(ValueError, match="unknown encoding"):
        parts.render(b"abc", encoding="rot13")


# ---- flow_detail / messages_page --------------------------------------------------------


@pytest.mark.parametrize("rt", [False, True])
def test_flow_detail_http_duplicate_headers(rt: bool) -> None:
    f = tflow.tflow(resp=True)
    assert f.request and f.response
    f.request.headers.add("Set-Cookie", "a=1")
    f.request.headers.add("Set-Cookie", "b=2")
    f.response.headers["content-type"] = "text/plain"
    s = f.get_state()
    s = roundtrip(s) if rt else s
    d = parts.flow_detail(s)
    assert d["type"] == "http"
    assert d["request"]["method"] == "GET"
    assert d["request"]["url"] == "http://address:22/path"
    assert d["request"]["headers"][:2] == [["header", "qvalue"], ["content-length", "7"]]
    assert [h for h in d["request"]["headers"] if h[0] == "Set-Cookie"] == [
        ["Set-Cookie", "a=1"],
        ["Set-Cookie", "b=2"],
    ]
    assert d["response"]["status"] == 200 and d["response"]["reason"] == "OK"
    assert d["response"]["body"] == {
        "size": 7,
        "content_type": "text/plain",
        "preview": "message",
        "preview_encoding": "text",
        "preview_truncated": False,
    }
    assert d["client"]["tls"]["sni"] == "address" and d["server"]["address"] == "address:22"
    assert d["client"]["tls"]["alpn"] == "http/1.1"
    assert d["timings"]["response_end"] == 946681203 and d["timings"]["server_tls_setup"] == 946681204.0
    assert "error" not in d and "comment" not in d and "websocket" not in d


def test_flow_detail_body_preview_truncation_and_error() -> None:
    d = parts.flow_detail(http_state(gzip.compress(b"x" * 5000), "gzip"), preview_bytes=100)
    body = d["response"]["body"]
    assert body["preview"] == "x" * 100 and body["preview_truncated"] and body["content_encoding"] == "gzip"
    f = tflow.tflow(err=True)
    f.comment = "note"
    d = parts.flow_detail(f.get_state())
    assert d["error"]["msg"] == "error" and d["comment"] == "note"
    assert "response" not in d


def test_flow_detail_websocket_tcp_udp_dns() -> None:
    s = all_states()
    d = parts.flow_detail(s["websocket"])
    assert d["type"] == "websocket"
    assert d["websocket"] == {
        "messages": 3,
        "close_code": 1000,
        "close_reason": "",
        "closed_by_client": False,
        "timestamp_end": 946681205.0,
    }
    for kind in ("tcp", "udp"):
        d = parts.flow_detail(s[kind])
        assert d["messages"] == 2 and d["bytes_up"] == 5 and d["bytes_down"] == 7
        assert d["client"]["address"] == "127.0.0.1:22" and d["server"]["address"] == "address:22"
    d = parts.flow_detail(roundtrip(s["dns"]))
    assert d["request"]["questions"] == [{"name": "dns.google", "type": "A", "class": "IN"}]
    assert [a["data"] for a in d["response"]["answers"]] == ["8.8.8.8", "8.8.4.4"]
    assert d["response"]["answers"][0]["ttl"] == 32 and d["response"]["rcode"] == "NOERROR"
    assert "qr" in d["response"]["flags"] and "qr" not in d["request"]["flags"]


def test_messages_page_pagination() -> None:
    ws = tflow.twebsocketflow().get_state()
    p = parts.messages_page(ws, 0, 2)
    assert [m["index"] for m in p["messages"]] == [0, 1]
    assert p["truncated"] and p["next_cursor"] == 2 and p["total_messages"] == 3
    assert p["notice"] == "[truncated: messages 0–1 of 3 (page_limit); continue with cursor=2]"  # ruff: ignore[ambiguous-unicode-character-string]
    m0 = p["messages"][0]
    assert m0["type"] == "binary" and m0["from_client"] is True and m0["size"] == 12
    assert m0["preview"] == "hello binary" and m0["preview_encoding"] == "text"
    p2 = parts.messages_page(ws, 2, 2)
    assert not p2["truncated"] and p2["next_cursor"] is None and p2["messages"][0]["type"] == "text"
    assert "notice" not in p2
    tcp = parts.messages_page(roundtrip(tflow.ttcpflow().get_state()), preview_bytes=3)
    assert tcp["messages"][0]["preview"] == "hel" and tcp["messages"][0]["preview_truncated"]
    assert "type" not in tcp["messages"][0]
    with pytest.raises(ValueError, match="no messages"):
        parts.messages_page(all_states()["http"])
    with pytest.raises(ValueError, match="out of range"):
        parts.messages_page(ws, 9)


def test_length_is_capped_per_encoding() -> None:
    data = b"a" * 200_000
    r = parts.render(data, 0, 150_000, "text")
    assert r["length"] == parts.MAX_LENGTH["text"] and r["truncated"]
    assert r["next_offset"] == parts.MAX_LENGTH["text"] and "flow_export" in r["notes"][0]
    assert parts.render(data, 0, 150_000, "hex")["length"] == parts.MAX_LENGTH["hex"]
    assert "notes" not in parts.render(data, 0, 1000, "text")


def test_deflateraw_is_decoded() -> None:
    c = zlib.compressobj(wbits=-15)
    raw = c.compress(b"raw deflate") + c.flush()
    pb = parts.get_part(http_state(raw, "deflateraw"), "response")
    assert pb.data == b"raw deflate" and pb.decoded


def test_length_cap_note_only_when_it_applies() -> None:
    binary = bytes(range(256)) * 1000
    r = parts.render(binary, 0, 150_000, "auto")
    assert r["encoding"] == "hex" and len(r["notes"]) == 1 and "hex pages" in r["notes"][0]
    small = parts.render(b"short body", 0, 150_000, "auto")
    assert "notes" not in small and not small["truncated"]


def test_empty_encoded_body_is_not_incomplete() -> None:
    for coding in ("gzip", "deflate", "br", "zstd", "gzip, br"):
        pb = parts.get_part(http_state(b"", coding), "response")  # HEAD, 204, 304 keep the header
        assert pb.data == b"" and pb.notes == [] and not pb.decoded_truncated, (coding, pb.notes)


@pytest.mark.parametrize(
    "coding,compress",
    [("gzip", gzip.compress), ("deflate", zlib.compress), ("br", brotli.compress), ("zstd", zstd.compress)],
)
def test_empty_compressed_body_sets_decoded_flag(coding: str, compress: Any) -> None:
    wire = compress(b"")
    data, decoded, capped, notes = parts.decode_body(wire, coding, 1024)
    assert data == b"" and decoded is True and capped is False and notes == []
    state = http_state(wire, coding)
    pb = parts.get_part(state, "response")
    assert pb.data == b"" and pb.decoded is True and not pb.decoded_truncated and pb.notes == []
    pb_stream, chunks = parts.part_stream(state, "response")
    assert b"".join(chunks) == b""
    assert pb_stream.decoded is True and pb_stream.notes == []


def test_raw_deflate_fallback_only_for_deflate() -> None:
    c = zlib.compressobj(wbits=-15)
    raw = c.compress(b"raw deflate") + c.flush()
    pb = parts.get_part(http_state(raw, "gzip"), "response")
    assert pb.data == raw and not pb.decoded and "failed to decode gzip" in pb.notes[0]


@pytest.mark.parametrize("encoding", ["gzip, br", "gzip, gzip"])
def test_cap_in_outer_layer_still_decodes_inner_layers(encoding: str) -> None:
    body = b"".join(b"line %d\n" % i for i in range(20000))
    wire = gzip.compress(body)
    wire = brotli.compress(wire) if encoding.endswith("br") else gzip.compress(wire)
    pb = parts.get_part(http_state(wire, encoding), "response", max_decoded=1000)
    assert pb.data == body[:1000] and pb.decoded_truncated
    assert pb.notes == ["decoded output capped at 1000 bytes (decoded_cap)"]
    detail = parts.flow_detail(http_state(wire, encoding), preview_bytes=20)["response"]["body"]
    assert detail["preview"] == "line 0\nline 1\nline 2" and detail["preview_truncated"]


def test_body_preview_reports_decode_notes() -> None:
    detail = parts.flow_detail(http_state(b"not gzip", "gzip"))["response"]["body"]
    assert detail["preview"] == "not gzip"
    assert "failed to decode gzip" in detail["decode_notes"][0]
    hostile = parts.flow_detail(http_state(b"payload", "decoded_cap"))["response"]["body"]
    assert hostile["preview"] == "payload"
    assert any("unknown Content-Encoding 'decoded_cap'" in n for n in hostile["decode_notes"])


def test_cap_applies_when_an_inner_coding_cannot_be_removed() -> None:
    pb = parts.get_part(http_state(gzip.compress(b"x" * 5000), "snappy, gzip"), "response", max_decoded=100)
    assert pb.data == b"x" * 100 and pb.decoded_truncated and "unknown" in pb.notes[0]


@pytest.mark.parametrize(
    "coding,compress",
    [("gzip", gzip.compress), ("deflate", zlib.compress), ("br", brotli.compress), ("zstd", zstd.compress)],
)
def test_part_stream_decodes_in_bounded_chunks(coding: str, compress: Any) -> None:
    import tracemalloc

    body = b"".join(b"row %08d\n" % i for i in range(1_000_000))  # 13MB, compresses well
    pb, chunks = parts.part_stream(http_state(compress(body), coding), "response")
    tracemalloc.start()
    sizes, digest = [], __import__("hashlib").sha256()
    for chunk in chunks:
        sizes.append(len(chunk))
        digest.update(chunk)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert digest.digest() == __import__("hashlib").sha256(body).digest() and sum(sizes) == len(body)
    assert max(sizes) <= 4 << 20 and peak < 16 << 20, (max(sizes), peak)  # brotli chunks reach ~2MiB
    assert pb.decoded and pb.notes == []


def test_corruption_after_output_keeps_the_decoded_prefix() -> None:
    body = random.Random(1).randbytes(1_500_000).hex().encode()  # 3MB: several output chunks
    wire = bytearray(gzip.compress(body))
    at = len(wire) * 3 // 4
    wire[at : at + 64] = bytes(64)  # damage the deflate stream after the first chunks came out
    pb = parts.get_part(http_state(bytes(wire), "gzip"), "response")
    assert pb.decoded and body.startswith(pb.data) and 0 < len(pb.data) < len(body)
    assert any("returning the bytes decoded so far" in n for n in pb.notes), pb.notes


# ---- output caps ------------------------------------------------------------------------


def _capped_flow() -> dict[str, Any]:
    f = tflow.tflow(resp=True)
    assert f.response is not None
    f.request.path = "/" + "p" * 5000
    long_jwt = "e" * 3000
    f.request.headers["cookie"] = f"sid={long_jwt}; theme=dark; csrf={'c' * 200}"
    f.request.headers["x-long"] = "v" * 5000
    for i in range(300):
        f.request.headers[f"x-h{i}"] = "z" * 100
    f.response.headers["set-cookie"] = f"sid={long_jwt}; Path=/; HttpOnly; Secure"
    f.comment = "c" * 2000
    return f.get_state()


def test_flow_detail_caps_are_marked_in_place_and_listed() -> None:
    d = parts.flow_detail(_capped_flow(), flow_id="4-17")
    req = d["request"]
    assert req["url"].endswith(
        "…[+" + str(len(parts.request_url(_capped_flow()) or "") - parts.URL_MAX) + " chars]"
    )
    headers = dict((k, v) for k, v in req["headers"] if k != "…")
    # every cookie name stays visible, only long values are cut
    assert headers["cookie"] == f"sid={'e' * 128}…[+2872 chars]; theme=dark; csrf={'c' * 128}…[+72 chars]"
    assert headers["x-long"] == "v" * 1024 + "…[+3976 chars]"
    assert any("value omitted: header budget; 100 chars" in v for v in headers.values())
    assert req["headers"][-1][0] == "…" and req["headers"][-1][1].endswith("more headers]")
    set_cookie = dict(d["response"]["headers"])["set-cookie"]
    assert set_cookie == f"sid={'e' * 128}…[+2872 chars]; Path=/; HttpOnly; Secure"
    assert d["comment"].endswith("…[+976 chars]")
    notes = "\n".join(d["truncated"])
    assert "request url cut; complete: flow_read(id=\"4-17\", part='request_head')" in notes
    assert "request headers:" in notes and "headers omitted" in notes and "values omitted" in notes
    assert "response headers: 1 cut" in notes
    assert "comment cut" in notes


def test_flow_detail_stays_within_the_output_budget_at_its_caps() -> None:
    f = tflow.tflow(resp=True)
    assert f.response is not None
    f.request.path = "/" + "p" * 100_000
    f.comment = "\x01" * 5000  # escapes to 6 JSON chars each
    trailers = f.response.trailers = Headers()
    for msg in (f.request, f.response):
        for i in range(1000):
            msg.headers[f"x-{i}-" + "n" * 2000] = "\x01" * 10_000
            trailers[f"t-{i}"] = "v" * 2000
    d = parts.flow_detail(f.get_state(), flow_id="4-17")
    assert parts.json_size(d) < parts.OUTPUT_BUDGET


def test_flow_detail_without_cuts_has_no_truncated_list() -> None:
    assert "truncated" not in parts.flow_detail(tflow.tflow(resp=True).get_state())


def test_head_parts_hold_the_complete_start_line_and_fields() -> None:
    f = tflow.tflow(resp=True)
    assert f.response is not None
    f.request.headers.fields += ((b"x-bin", b"caf\xe9"),)  # not UTF-8: kept as recorded
    f.request.headers["x-long"] = "v" * 5000
    f.response.trailers = Headers(grpc_status="0")
    state = f.get_state()
    head = parts.get_part(state, "request_head").data
    assert head.startswith(b"GET http://address:22/path HTTP/1.1\r\n")
    assert b"\r\nx-long: " + b"v" * 5000 + b"\r\n" in head and b"x-bin: caf\xe9\r\n" in head
    assert head.endswith(b"\r\n") and not head.endswith(b"\r\n\r\n")
    resp = parts.get_part(state, "response_head").data
    assert resp.startswith(b"HTTP/1.1 200 OK\r\n") and resp.endswith(b"\r\n\r\ngrpc-status: 0\r\n")
    sizes = {p["part"]: p.get("size") for p in parts.list_parts(state)}
    assert sizes["request_head"] == len(head)


def test_dns_records_are_capped() -> None:
    state = all_states()["dns"]
    answers = state["response"]["answers"]
    state["response"]["answers"] = answers * 60
    d = parts.flow_detail(state)
    assert d["response"]["answers"][-1] == {"omitted": len(answers) * 60 - parts.DNS_RECORDS_MAX}
    assert any("response answers" in n for n in d["truncated"])


def test_dns_flow_detail_enforces_cross_section_char_budget() -> None:
    f = tflow.tdnsflow(resp=True)
    assert f.request and f.response
    txt = [
        dns.ResourceRecord(
            name=f"r{i}.example", type=dns.types.TXT, class_=dns.classes.IN, ttl=60, data=b"x" * 800
        )
        for i in range(50)
    ]
    for msg in (f.request, f.response):
        msg.answers = list(txt)
        msg.authorities = list(txt)
        msg.additionals = list(txt)
    d = parts.flow_detail(f.get_state())
    assert len(parts.json_dumps(d)) < parts.OUTPUT_BUDGET
    assert d["response"]["questions"]  # first question always kept
    assert d["response"]["answers"][-1]["omitted"] > 0
    assert d["response"]["authorities"] == [{"omitted": 50}]
    assert d["response"]["additionals"] == [{"omitted": 50}]
    assert any("response answers" in n for n in d["truncated"])
    assert any("response authorities" in n for n in d["truncated"])
    assert any("response additionals" in n for n in d["truncated"])


def test_message_pages_stop_at_the_output_budget() -> None:
    f = tflow.ttcpflow()
    f.messages = [tcp.TCPMessage(True, b"x" * 300) for _ in range(1000)]
    page = parts.messages_page(f.get_state(), 0, 1000, preview_bytes=256)
    assert page["reason"] == "size_limit" and 0 < len(page["messages"]) < 1000
    assert parts.json_size(page["messages"]) <= parts.OUTPUT_BUDGET
    assert page["next_cursor"] == len(page["messages"])


class _TrackedMessages:
    """Sequence that records indexed accesses and forbids full iteration."""

    def __init__(self, count: int, factory: Any) -> None:
        self._count = count
        self._factory = factory
        self.accessed: list[int] = []

    def __len__(self) -> int:
        return self._count

    def __getitem__(self, index: int) -> Any:
        if not 0 <= index < self._count:
            raise IndexError(index)
        self.accessed.append(index)
        return self._factory(index)

    def __iter__(self) -> Any:
        raise AssertionError("must not iterate all messages")


def test_part_stream_and_messages_page_do_not_materialize_untouched_messages() -> None:
    ws_seq = _TrackedMessages(
        10_000,
        lambda i: (1 if i % 2 else 2, i % 3 == 0, f"ws-{i}".encode(), float(i), i == 5001, i == 5002),
    )
    ws = tflow.twebsocketflow().get_state()
    ws["websocket"]["messages"] = ws_seq

    pb = parts.get_part(ws, "message", 7777)
    assert pb.data == b"ws-7777" and pb.is_text is True
    assert ws_seq.accessed == [7777]

    ws_seq.accessed.clear()
    page = parts.messages_page(ws, cursor=5000, limit=3)
    assert ws_seq.accessed == [5000, 5001, 5002]
    assert [m["index"] for m in page["messages"]] == [5000, 5001, 5002]
    assert page["messages"][0]["type"] == "binary" and "dropped" not in page["messages"][0]
    assert page["messages"][1]["type"] == "text" and page["messages"][1]["dropped"] is True
    assert "injected" not in page["messages"][1]
    assert page["messages"][2]["injected"] is True and "dropped" not in page["messages"][2]

    tcp_seq = _TrackedMessages(10_000, lambda i: (i % 2 == 0, f"tcp-{i}".encode(), float(i)))
    tstate = tflow.ttcpflow().get_state()
    tstate["messages"] = tcp_seq

    pb_tcp = parts.get_part(tstate, "message", 9999)
    assert pb_tcp.data == b"tcp-9999" and pb_tcp.is_text is None
    assert tcp_seq.accessed == [9999]

    tcp_seq.accessed.clear()
    tcp_page = parts.messages_page(tstate, cursor=100, limit=2)
    assert tcp_seq.accessed == [100, 101]
    assert [m["preview"] for m in tcp_page["messages"]] == ["tcp-100", "tcp-101"]


def test_messages_edge_cases_flags_bounds_and_light_state(monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tflow.twebsocketflow().get_state()
    ws["websocket"]["messages"] = [
        (1, True, b"plain", 1.0),
        (2, False, b"drop", 2.0, True),
        (1, True, b"both", 3.0, True, True),
    ]
    page = parts.messages_page(ws, cursor=0, limit=10)
    assert page["messages"][0]["type"] == "text"
    assert "dropped" not in page["messages"][0] and "injected" not in page["messages"][0]
    assert page["messages"][1]["dropped"] is True and "injected" not in page["messages"][1]
    assert page["messages"][2]["dropped"] is True and page["messages"][2]["injected"] is True
    assert [(m[0], m[2], m[4]) for m in parts.iter_messages(ws)] == [
        (True, b"plain", {}),
        (False, b"drop", {"dropped": True}),
        (True, b"both", {"dropped": True, "injected": True}),
    ]

    with pytest.raises(ValueError, match="out of range"):
        parts.get_part(ws, "message", -1)
    with pytest.raises(ValueError, match="out of range"):
        parts.get_part(ws, "message", 3)
    with pytest.raises(ValueError, match="out of range"):
        parts.messages_page(ws, cursor=-1)
    with pytest.raises(ValueError, match="out of range"):
        parts.messages_page(ws, cursor=4)
    end_page = parts.messages_page(ws, cursor=3)
    assert end_page == {"messages": [], "total_messages": 3, "next_cursor": None, "truncated": False}

    ws["websocket"]["messages"] = []
    monkeypatch.setattr(parts, "_message_count", lambda _s: 3)
    with pytest.raises(ValueError, match="light"):
        parts.messages_page(ws)


def test_headers_text_formats_headers_and_trailers() -> None:
    assert parts.headers_text(None) == ""
    assert parts.headers_text({}) == ""
    msg = {
        "headers": [(b"X-Dup", b"1"), (b"X-Dup", b"2"), (b"X-Bin", b"caf\xe9")],
        "trailers": [(b"grpc-status", b"0")],
    }
    assert parts.headers_text(msg) == "X-Dup: 1\r\nX-Dup: 2\r\nX-Bin: caf\ufffd\r\ngrpc-status: 0\r\n"


def test_json_dumps_escapes_del_c1_and_line_separators() -> None:
    s = parts.json_dumps({"v": "\x7f\x9b\u2028\u2029"})
    assert s == r'{"v":"\u007f\u009b\u2028\u2029"}'
    assert parts.json_size({"v": "\x7f\x9b\u2028\u2029"}) == len(s)


def test_render_and_budgets_account_for_wire_json_escaping() -> None:
    assert parts.render(b"\x7f" * 32768, encoding="auto")["encoding"] == "hex"
    assert parts.render("\x9b".encode() * 1000, encoding="auto")["encoding"] == "hex"

    r_del = parts.render(b"\x7f" * 32768, encoding="text")
    assert r_del["encoding"] == "text" and r_del["truncated"]
    assert len(parts.json_dumps(r_del)) < parts.OUTPUT_BUDGET
    assert len(parts.json_dumps(r_del["data"])) <= parts.TEXT_PAGE_CHARS

    r_ls = parts.render(("\u2028" * 10_000).encode(), encoding="text")
    assert r_ls["encoding"] == "text" and r_ls["truncated"] and r_ls["lossy"] is False
    assert len(parts.json_dumps(r_ls["data"])) <= parts.TEXT_PAGE_CHARS
    assert len(parts.json_dumps(r_ls)) < parts.OUTPUT_BUDGET

    notes: list[str] = []
    hdrs = parts._cap_headers([(f"x-{i}", "\x7f\u2028" * 500) for i in range(50)], "headers", "full", notes)
    assert len(parts.json_dumps(hdrs)) <= parts.HEADERS_CHARS_MAX + 64
    assert notes

    f = tflow.ttcpflow()
    f.messages = [tcp.TCPMessage(True, ("\u2028" * 80).encode()) for _ in range(300)]
    page = parts.messages_page(f.get_state(), 0, 300, preview_bytes=256)
    assert page["reason"] == "size_limit"
    assert len(parts.json_dumps(page["messages"])) <= parts.OUTPUT_BUDGET


def test_trailer_budget_reserves_proportionally() -> None:
    notes: list[str] = []
    trailers = [("x-a", "a" * 400), ("x-b", "b" * 400), ("x-c", "c" * 400)]
    capped = parts._cap_headers(trailers, "resp trailers", "flow_read", notes, parts.TRAILERS_CHARS_MAX)
    assert capped == [["x-a", "a" * 400], ["x-b", "b" * 400], ["x-c", "c" * 400]]
    assert notes == []
