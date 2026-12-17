import gzip
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest
from mitmproxy.test import tflow

from mitmproxy_mcp import parts
from mitmproxy_mcp.grep import ALL_FIELDS, grep

Item = tuple[int, Callable[[], dict[str, Any]]]


def http_item(
    i: int, body: bytes = b"hello", url_path: str = "/p", headers: dict[str, str] | None = None
) -> Item:
    f = tflow.tflow(resp=True)
    assert f.request and f.response
    f.request.path = url_path
    f.response.content = body
    for k, v in (headers or {}).items():
        f.response.headers[k] = v
    state = f.get_state()
    return i, lambda: state


def state_item(i: int, state: dict[str, Any]) -> Item:
    return i, lambda: state


def test_regex_literal_quoting_and_case() -> None:
    items = [http_item(1, b"a.c abc")]
    rx = grep(items, r"a.c", fields=["resp_body"])
    assert [m["offset"] for m in rx["matches"]] == [0, 4]
    assert rx["matches"][0]["snippet"] == "a.c abc" and rx["matches"][0]["snippet_encoding"] == "text"
    assert not rx["truncated"] and rx["next_cursor"] is None and "reason" not in rx
    literal = grep(items, r"\Qa.c\E", fields=["resp_body"])
    assert [m["offset"] for m in literal["matches"]] == [0]
    assert grep(items, "A.C", fields=["resp_body"])["matches"] == []
    assert len(grep(items, r"(?i)\QA.C\E", fields=["resp_body"])["matches"]) == 1


def test_fields_selection() -> None:
    items = [http_item(1, b"needle body", "/needle", {"X-Hdr": "needle"})]
    r = grep(items, "needle")
    assert sorted(m["field"] for m in r["matches"]) == ["resp_body", "resp_headers", "url"]
    assert [m["field"] for m in grep(items, "needle", fields=["url"])["matches"]] == ["url"]
    hdr = grep(items, "(?i)x-hdr: needle", fields=["resp_headers"])["matches"]
    assert len(hdr) == 1 and "X-Hdr: needle\r\n" in hdr[0]["snippet"]
    with pytest.raises(ValueError, match="unknown field"):
        grep(items, "x", fields=["nope"])
    assert "dns" in ALL_FIELDS


def test_body_is_decoded() -> None:
    f = tflow.tflow(resp=True)
    assert f.response
    f.response.headers["content-encoding"] = "gzip"
    f.response.raw_content = gzip.compress(b"secret-token")
    items = [state_item(1, f.get_state())]
    assert grep(items, "secret", fields=["resp_body"])["matches"][0]["offset"] == 0


def test_messages_dns_and_index() -> None:
    ws = tflow.twebsocketflow().get_state()
    r = grep([state_item(1, ws)], "it's", fields=["messages"])
    assert [(m["field"], m["index"]) for m in r["matches"]] == [("messages", 2)]
    tcp = grep([state_item(2, tflow.ttcpflow().get_state())], "hello")
    assert tcp["matches"][0]["index"] == 0
    d = grep([state_item(3, tflow.tdnsflow(resp=True).get_state())], "8.8.4.4")
    assert d["matches"][0]["field"] == "dns" and "8.8.4.4" in d["matches"][0]["snippet"]
    assert grep([state_item(3, tflow.tdnsflow(resp=True).get_state())], "dns.google")["matches"]


def test_per_field_limit_and_more_in_field() -> None:
    r = grep([http_item(1, b"ab" * 10)], "ab", fields=["resp_body"], per_field_matches=3)
    assert len(r["matches"]) == 3 and r["matches"][-1]["more_in_field"] == 7
    assert "more_in_field" not in r["matches"][0]


def test_snippet_context_and_binary_hex() -> None:
    body = b"x" * 200 + b"NEEDLE" + b"y" * 200
    m = grep([http_item(1, body)], "NEEDLE", fields=["resp_body"], context=5)["matches"][0]
    assert m["snippet"] == "xxxxxNEEDLEyyyyy" and m["offset"] == 200
    body = bytes([0xFF, 0xFE, 0x01, 0x02]) * 10 + b"NEEDLE" + bytes([0xFF, 0x01]) * 10
    m = grep([http_item(1, body)], "NEEDLE", fields=["resp_body"], context=8)["matches"][0]
    assert m["snippet_encoding"] == "hex" and "4e 45 45 44 4c 45" in m["snippet"]
    # context never cuts a multibyte character in half
    body = "é".encode() * 50 + b"N" + "é".encode() * 50
    m = grep([http_item(1, body)], "N", fields=["resp_body"], context=5)["matches"][0]
    assert "�" not in m["snippet"]


def test_pathological_regex_is_fast() -> None:
    """(a+)+$ backtracks exponentially in re/PCRE; RE2 answers 1 MB in well under a second."""
    body = b"a" * 1_000_000 + b"b"
    t = time.monotonic()
    r = grep([http_item(1, body)], r"(a+)+$", fields=["resp_body"])
    assert time.monotonic() - t < 1
    assert r["matches"] == [] and r["bytes_scanned"] == len(body)


@pytest.mark.parametrize("pattern", [r"(a)\1", r"(?=a)a", r"(?<!a)b", "(unclosed"])
def test_invalid_patterns(pattern: str) -> None:
    with pytest.raises(ValueError, match="invalid RE2 pattern") as ei:
        grep([], pattern)
    assert "backreferences or lookaround" in str(ei.value)
    with pytest.raises(ValueError, match="empty"):
        grep([], "")


def numbered(n: int, body: bytes = b"match here") -> list[Item]:
    return [http_item(i, body) for i in range(1, n + 1)]


def resume(items: list[Item], cursor: int | None) -> list[Item]:
    return [it for it in items if cursor is None or it[0] > cursor]


def test_match_limit_and_resume_covers_everything() -> None:
    items = numbered(10)
    seen: list[int] = []
    cursor = None
    for _ in range(20):
        r = grep(resume(items, cursor), "match", fields=["resp_body"], max_matches=3)
        seen += [m["id"] for m in r["matches"]]
        if not r["truncated"]:
            break
        assert r["reason"] == "match_limit" and "continue" in r["notice"]
        cursor = r["next_cursor"]
    assert seen == list(range(1, 11))


def test_scan_budget_cursor() -> None:
    items = numbered(6, b"x" * 100)
    r = grep(items, "zzz", fields=["resp_body"], scan_budget_bytes=250)
    assert r["truncated"] and r["reason"] == "scan_budget"
    assert r["flows_scanned"] == 3 and r["next_cursor"] == 3 and r["bytes_scanned"] == 300
    rest = grep(resume(items, r["next_cursor"]), "zzz", fields=["resp_body"], scan_budget_bytes=10**6)
    assert not rest["truncated"] and rest["flows_scanned"] == 3 and rest["next_cursor"] is None


def test_time_budget_with_fake_clock() -> None:
    now = [0.0]
    ticks = {"n": 0}

    def clock() -> float:
        return now[0]

    def slow(i: int) -> Item:
        _, load = http_item(i)

        def loader() -> dict[str, Any]:
            now[0] += 4.0
            ticks["n"] += 1
            return load()

        return i, loader

    items = [slow(i) for i in range(1, 6)]
    r = grep(items, "zzz", time_budget_s=10.0, clock=clock)
    assert r["truncated"] and r["reason"] == "time_budget"
    assert r["flows_scanned"] == 2 and r["next_cursor"] == 2 and ticks["n"] == 3
    # flow 3 tripped the budget while being scanned: it is dropped and rescanned on resume
    # budget already exhausted: the first flow is still processed so resuming makes progress
    now[0] = 0.0
    r = grep(items, "zzz", time_budget_s=0.0, clock=clock)
    assert r["flows_scanned"] == 1 and r["next_cursor"] == 1 and r["reason"] == "time_budget"


def test_time_budget_mid_flow_drops_partial_matches() -> None:
    now = [0.0]
    state = http_item(1, b"match", "/match")[1]()

    class Ticking(dict):  # advance the clock when the body is read (second field)
        def get(self, key: str, default: Any = None) -> Any:  # ty: ignore[incompatible-method-override]
            if key == "response":
                now[0] += 100
            return super().get(key, default)

    items = [http_item(0, b"none"), (1, lambda: Ticking(state))]
    r = grep(items, "match", time_budget_s=10, clock=lambda: now[0])
    assert r["truncated"] and r["next_cursor"] == 0 and r["matches"] == []
    assert r["flows_scanned"] == 1


def test_cancel() -> None:
    ev = threading.Event()
    loaded: list[int] = []

    def item(i: int) -> Item:
        def loader() -> dict[str, Any]:
            loaded.append(i)
            if i == 2:
                ev.set()
            return http_item(i)[1]()

        return i, loader

    r = grep([item(i) for i in range(1, 6)], "zzz", cancel=ev)
    assert r["reason"] == "cancelled" and r["truncated"] and loaded == [1, 2]
    assert r["next_cursor"] == 1  # flow 2 was cut off before completing: it is rescanned on resume
    pre = threading.Event()
    pre.set()
    r = grep(numbered(3), "zzz", cancel=pre)
    assert r["reason"] == "cancelled" and r["flows_scanned"] == 0 and r["next_cursor"] is None


def test_loader_errors_do_not_stop_the_search() -> None:
    def boom() -> dict[str, Any]:
        raise OSError("record missing")

    items = [http_item(1), (2, boom), http_item(3), (4, lambda: {"type": "bogus"})]
    r = grep(items, "match", fields=["resp_body"])
    assert [e["id"] for e in r["errors"]] == [2, 4]
    assert "record missing" in r["errors"][0]["error"]
    assert r["flows_scanned"] == 2 and not r["truncated"]
    only_err = grep([(2, boom)], "x", scan_budget_bytes=0)
    assert only_err["errors"] and not only_err["truncated"]


def test_unrecorded_and_capped_body_notes() -> None:
    unrecorded = tflow.tflow(resp=True)
    assert unrecorded.response
    unrecorded.response.content = None
    r = grep([state_item(1, unrecorded.get_state())], "message", fields=["resp_body"])
    assert r["matches"] == [] and "not available" in r["notes"][0]["note"]
    f = tflow.tflow(resp=True)
    assert f.response
    f.response.headers["content-encoding"] = "gzip"
    f.response.raw_content = gzip.compress(b"a" * 100_000)
    r = grep([state_item(1, f.get_state())], "a", fields=["resp_body"], max_decoded=1000)
    assert r["bytes_scanned"] == 1000 and "decoded_cap" in r["notes"][0]["note"]
    assert r["partial_flows"] == 1


def test_hostile_content_encoding_decoded_cap_does_not_mark_partial_flows() -> None:
    f = tflow.tflow(resp=True)
    assert f.response
    f.response.headers["content-encoding"] = "decoded_cap"
    f.response.raw_content = b"needle payload"
    r = grep([state_item(1, f.get_state())], "needle", fields=["resp_body"])
    assert len(r["matches"]) == 1
    assert "partial_flows" not in r
    assert any("unknown Content-Encoding 'decoded_cap'" in n["note"] for n in r["notes"])


def _tcp_state(n: int, payload: bytes = b"data") -> dict[str, Any]:
    f = tflow.ttcpflow()
    msg = f.messages[0]
    f.messages = [type(msg)(True, payload, msg.timestamp) for _ in range(n)]
    return f.get_state()


def test_budget_is_checked_between_messages() -> None:
    now = [0.0]
    calls = [0]

    def clock() -> float:  # a second passes per budget check
        calls[0] += 1
        now[0] += 1.0
        return now[0]

    items = [state_item(1, _tcp_state(3)), state_item(2, _tcp_state(10_000))]
    r = grep(items, "zzz", fields=["messages"], time_budget_s=30, clock=clock)
    assert r["reason"] == "time_budget" and r["next_cursor"] == 1
    assert calls[0] < 100  # stopped inside flow 2's message list, not after all 10000 messages


def test_trailers_are_searched_with_headers() -> None:
    f = tflow.tflow(resp=True)
    assert f.response is not None
    from mitmproxy import http

    f.response.trailers = http.Headers(grpc_status="13", grpc_message="boom")
    r = grep([state_item(1, f.get_state())], "grpc-message: boom", fields=["resp_headers"])
    assert [m["field"] for m in r["matches"]] == ["resp_headers"]


def test_zero_width_matches_still_honour_cancel() -> None:
    body = b"ab" * (8 * 1024 * 1024)
    ev = threading.Event()
    threading.Timer(0.2, ev.set).start()
    t = time.monotonic()
    r = grep([http_item(1, body)], "x*", fields=["resp_body"], cancel=ev)
    assert time.monotonic() - t < 2 and r["reason"] == "cancelled"


def test_cancel_before_any_flow_keeps_the_start_cursor() -> None:
    pre = threading.Event()
    pre.set()
    r = grep(numbered(3), "zzz", cancel=pre, cursor=7)
    assert r["next_cursor"] == 7 and "cursor=7" in r["notice"]


def test_errors_are_bounded() -> None:
    def boom() -> dict[str, Any]:
        raise OSError("gone " + "x" * 1000)

    r = grep([(i, boom) for i in range(1, 101)], "x")
    assert len(r["errors"]) == 20 and r["errors_omitted"] == 80
    assert len(r["errors"][0]["error"]) <= 300 and not r["truncated"]


def test_match_count_cap_stops_scanning_further_messages() -> None:
    from mitmproxy import websocket
    from wsproto.frame_protocol import Opcode

    from mitmproxy_mcp.grep import COUNT_CAP

    f = tflow.twebsocketflow()
    assert f.websocket is not None
    f.websocket.messages = [
        websocket.WebSocketMessage(Opcode.TEXT, True, b"x " * 100) for _ in range(COUNT_CAP)
    ]
    r = grep([state_item(1, f.get_state())], "x", fields=["messages"], max_matches=500)
    last = r["matches"][-1]
    assert last["more_is_lower_bound"] and last["more_in_field"] == COUNT_CAP
    assert r["bytes_scanned"] < 200 * COUNT_CAP // 2  # stopped well before the last message


def test_matches_stop_at_the_output_budget_and_resume_without_loss() -> None:
    items = [http_item(i, b"needle " * 50) for i in range(400, 0, -1)]  # newest first
    first = grep(items, "needle", max_matches=10_000, per_field_matches=3)
    assert first["reason"] == "size_limit" and first["truncated"]
    assert parts.json_size(first["matches"]) <= parts.OUTPUT_BUDGET
    rest = grep([it for it in items if it[0] < first["next_cursor"]], "needle", max_matches=10_000)
    seen = {m["id"] for m in first["matches"]} | {m["id"] for m in rest["matches"]}
    assert len(seen) == len({m["id"] for m in first["matches"]}) + len({m["id"] for m in rest["matches"]})


def test_snippet_treats_del_and_c1_controls_as_hex_and_grep_respects_escaped_budget() -> None:
    from mitmproxy_mcp.grep import snippet

    text_del, enc_del = snippet(b"\x7f" * 20 + b"OK", 20, 22, 20)
    assert enc_del == "hex" and "7f 7f" in text_del
    c1 = "\x9b".encode() * 20 + b"OK"
    _, enc_c1 = snippet(c1, len(c1) - 2, len(c1), 40)
    assert enc_c1 == "hex"

    payload = ("\u2028" * 25 + "NEEDLE" + "\u2028" * 25).encode()
    items = [http_item(i, payload) for i in range(200, 0, -1)]
    r = grep(items, "NEEDLE", fields=["resp_body"], max_matches=10_000, context=80)
    assert r["reason"] == "size_limit" and r["truncated"]
    assert len(parts.json_dumps(r["matches"])) <= parts.OUTPUT_BUDGET

    # \x7f bytes below the 30% hex threshold still stay as text and expand 6x in wire JSON
    mixed = b"a" * 30 + b"\x7f" * 8 + b"NEEDLE" + b"\x7f" * 8 + b"a" * 30
    items_del = [http_item(i, mixed) for i in range(400, 0, -1)]
    r_del = grep(items_del, "NEEDLE", fields=["resp_body"], max_matches=10_000, context=80)
    assert r_del["matches"][0]["snippet_encoding"] == "text"
    assert r_del["reason"] == "size_limit" and r_del["truncated"]
    assert len(parts.json_dumps(r_del["matches"])) <= parts.OUTPUT_BUDGET
