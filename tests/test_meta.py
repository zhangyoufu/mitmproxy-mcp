import io
from typing import Any, cast

import pytest
from mitmproxy.io import compat, tnetstring
from mitmproxy.test import tflow as tf
lazy from mitmproxy import flow as mflow

from mitmproxy_mcp.contracts import light_state
from mitmproxy_mcp.meta import extract_meta, status_of, summary


def roundtrip(state: dict[str, Any]) -> dict[str, Any]:
    raw: Any = tnetstring.load(io.BytesIO(tnetstring.dumps(state)))
    return cast("dict[str, Any]", compat.migrate_flow(raw))


def variants(f: mflow.Flow) -> dict[str, dict[str, Any]]:
    return {"full": f.get_state(), "roundtrip": roundtrip(f.get_state()), "light": light_state(f)}


def test_http_all_state_paths_agree() -> None:
    f: Any = tf.tflow(resp=True)
    f.response.headers["content-type"] = "application/json; charset=utf-8"
    metas = {k: extract_meta(s) for k, s in variants(f).items()}
    assert metas["full"] == metas["roundtrip"] == metas["light"]
    m = metas["full"]
    assert m["type"] == "http"
    assert m["method"] == "GET"
    assert m["url"] == "http://address:22/path"
    assert m["http_version"] == "HTTP/1.1"
    assert m["status"] == 200
    assert m["resp_type"] == "application/json; charset=utf-8"
    assert "req_type" not in m
    assert m["req_bytes"] == 7
    assert m["resp_bytes"] == len(f.response.content or b"")
    assert m["client"] == "127.0.0.1:22"
    assert m["server"] == "address:22"
    assert m["started"] == 946681200
    assert m["ended"] == 946681203
    assert m["duration_ms"] == 3000
    assert None not in m.values()
    assert "comment" not in m
    assert "is_replay" not in m


def test_http_default_port_omitted_and_flags() -> None:
    f = tf.tflow(resp=True)
    f.request.scheme, f.request.host, f.request.port = "https", "a.com", 443
    f.comment = "note"
    f.is_replay = "request"
    m = extract_meta(f.get_state())
    assert m["url"] == "https://a.com/path"
    assert m["comment"] == "note"
    assert m["is_replay"] == "request"


def test_http_error_and_no_response() -> None:
    f = tf.tflow(err=True)
    m = extract_meta(f.get_state())
    assert "status" not in m
    assert "resp_bytes" not in m
    assert m["error"] == "error"
    assert m["ended"] == 946681207.0
    assert summary(m).endswith("ERROR: error")


def test_websocket() -> None:
    f = tf.twebsocketflow()
    for state in variants(f).values():
        m = extract_meta(state)
        assert m["type"] == "websocket"
        assert m["messages"] == 3
        assert m["close_code"] == 1000
        assert m["status"] == 101
        assert m["ended"] == 946681205.0
    assert summary(extract_meta(f.get_state())) == "WS http://example.com/ws 3 msgs 5000ms"


@pytest.mark.parametrize("make", [tf.ttcpflow, tf.tudpflow])
def test_tcp_udp(make: Any) -> None:
    f = make()
    full = extract_meta(f.get_state())
    assert extract_meta(roundtrip(f.get_state())) == full
    assert full["type"] == f.type
    assert full["messages"] == 2
    assert full["bytes_up"] == 5
    assert full["bytes_down"] == 7
    assert full["server"] == "address:22"
    assert full["sni"] == "address"
    light = extract_meta(light_state(f))
    assert light == full  # the recorder reports light states: byte counts must survive
    assert summary(full) == f"{f.type.upper()} address:22 2 msgs ↑5B ↓7B 6000ms"


def test_light_state_explicit_byte_counts() -> None:
    state = light_state(tf.ttcpflow())
    state["bytes_up"], state["bytes_down"] = 1200, 5120
    m = extract_meta(state)
    assert (m["bytes_up"], m["bytes_down"]) == (1200, 5120)
    assert "↑1.2KB ↓5.0KB" in summary(m)


def test_dns() -> None:
    f = tf.tdnsflow(resp=True)
    for state in variants(f).values():
        m = extract_meta(state)
        assert m["type"] == "dns"
        assert m["qname"] == "dns.google"
        assert m["qtype"] == "A"
        assert m["rcode"] == "NOERROR"
        assert m["answers"] == 2
    assert summary(extract_meta(f.get_state())) == "DNS A dns.google → NOERROR 2 answers 1000ms"
    q = extract_meta(tf.tdnsflow(resp=False).get_state())
    assert "rcode" not in q
    assert summary(q) == "DNS A dns.google"


def test_summary_http() -> None:
    meta = {
        "type": "http",
        "method": "GET",
        "url": "https://a.com/x",
        "status": 200,
        "resp_type": "application/json; charset=utf-8",
        "resp_bytes": 12 * 1024,
        "duration_ms": 120,
    }
    assert summary(meta) == "GET https://a.com/x → 200 application/json 12KB 120ms"
    assert summary({"type": "http", "method": "POST", "url": "http://b/"}) == "POST http://b/"


def test_status_of() -> None:
    ok, bad = {"error": None}, {"error": {"msg": "x"}}
    assert status_of(ok, live=True, intercepted=False) == "live"
    assert status_of(ok, live=True, intercepted=True) == "intercepted"
    assert status_of(ok, live=False, intercepted=False) == "complete"
    assert status_of(bad, live=False, intercepted=False) == "error"


def test_connect_url_is_authority_form() -> None:
    f = tf.tflow(resp=True)
    f.request.method = "CONNECT"
    f.request.host, f.request.port = "example.com", 443
    assert extract_meta(f.get_state())["url"] == "example.com:443"


def test_ipv6_addresses_are_bracketed() -> None:
    from mitmproxy_mcp.meta import format_addr

    assert format_addr("::1", 8080) == "[::1]:8080"
    assert format_addr("[::1]", 8080) == "[::1]:8080"
    assert format_addr("127.0.0.1", 8080) == "127.0.0.1:8080"
    f = tf.tflow(resp=True)
    f.request.host, f.request.port = "::1", 8443
    f.request.headers["host"] = "[::1]:8443"
    assert extract_meta(f.get_state())["url"] == "http://[::1]:8443/path"
    f.request.method = "CONNECT"
    assert extract_meta(f.get_state())["url"] == "[::1]:8443"


def test_url_uses_host_header_when_connection_knows_only_an_ip() -> None:
    """Transparent/local/wireguard modes: the URL shows the name, server keeps the real address."""
    from mitmproxy_mcp import parts

    f = tf.tflow(resp=True)
    f.request.scheme, f.request.host, f.request.port = "http", "93.184.215.14", 80
    f.request.headers["host"] = "example.com"
    m = extract_meta(f.get_state())
    assert m["url"] == "http://example.com/path"
    assert m["server"] == "93.184.215.14:80"
    assert parts.request_url(f.get_state()) == m["url"]
    # a named destination is never replaced by the Host header
    f.request.host = "real.example"
    assert extract_meta(f.get_state())["url"] == "http://real.example/path"
