import pytest
from mitmproxy.test import taddons, tflow

from mitmproxy_mcp.streaming import StreamingAddon


def _flow(content_type: str | None, status: int = 200):
    f = tflow.tflow(resp=True)
    assert f.response is not None
    f.response.status_code = status
    f.response.stream = False
    if content_type is None:
        f.response.headers.pop("content-type", None)
    else:
        f.response.headers["content-type"] = content_type
    return f


@pytest.mark.parametrize(
    ("mode", "content_type", "status", "streamed"),
    [
        ("all", "application/json", 200, True),
        ("all", None, 200, True),
        ("all", "text/plain", 101, False),
        ("off", "text/event-stream", 200, False),
        ("types", "text/event-stream; charset=utf-8", 200, True),
        ("types", "Application/X-NDJSON", 200, True),
        ("types", "application/json", 200, False),
        ("types", None, 200, False),
    ],
)
def test_streaming_modes(mode: str, content_type: str | None, status: int, streamed: bool) -> None:
    addon = StreamingAddon()
    with taddons.context(addon) as tctx:
        tctx.configure(addon, mcp_response_streaming=mode)
        f = _flow(content_type, status)
        addon.responseheaders(f)
        assert f.response is not None and f.response.stream is streamed


def test_custom_content_types() -> None:
    addon = StreamingAddon()
    with taddons.context(addon) as tctx:
        tctx.configure(addon, mcp_response_streaming="types", mcp_stream_content_types=["text/csv"])
        csv, sse = _flow("text/csv"), _flow("text/event-stream")
        addon.responseheaders(csv)
        addon.responseheaders(sse)
        assert csv.response is not None and csv.response.stream is True
        assert sse.response is not None and sse.response.stream is False
