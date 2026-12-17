"""Stream responses to the client instead of buffering them (bodies are still recorded)."""

from collections.abc import Sequence

from mitmproxy import ctx, exceptions, http

DEFAULT_STREAM_CONTENT_TYPES = [
    "text/event-stream",
    "application/x-ndjson",
    "application/jsonl",
    "application/json-seq",
    "application/grpc",
    "application/vnd.amazon.eventstream",
    "multipart/x-mixed-replace",
]

_MODES = ("all", "types", "off")


class StreamingAddon:
    """Sets response.stream in responseheaders; user scripts run later and may override it."""

    @staticmethod
    def load(loader) -> None:
        loader.add_option(
            "mcp_response_streaming",
            str,
            "types",
            "Which responses are forwarded to the client as they arrive instead of buffered (bodies are "
            "recorded either way). types: responses whose content type starts with one of "
            "stream_content_types (SSE, NDJSON, gRPC...), so streaming APIs stay real time (bodies above "
            "stream_large_bodies are streamed in any mode). all: every response. off: mitmproxy's buffering "
            "(SSE arrives only when the response completes). A streamed response has already reached the "
            "client when the response hook runs: script edits to it are recorded but not sent, and holding "
            "it at response stage holds nothing back. A script may set flow.response.stream in "
            "responseheaders.",
            choices=list(_MODES),
        )
        loader.add_option(
            "mcp_stream_content_types",
            Sequence[str],
            list(DEFAULT_STREAM_CONTENT_TYPES),
            "Content-type prefixes (case-insensitive) that are streamed when response_streaming is 'types'.",
        )

    def configure(self, updated: set[str]) -> None:
        # mitmproxy checks `choices` only on the command line
        if "mcp_response_streaming" in updated and ctx.options.mcp_response_streaming not in _MODES:
            raise exceptions.OptionsError(
                f"response_streaming must be one of {', '.join(_MODES)}, "
                f"not {ctx.options.mcp_response_streaming!r}"
            )

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        response = flow.response
        if response is None or response.stream or response.status_code == 101:
            return
        mode = ctx.options.mcp_response_streaming
        if mode == "off":
            return
        if mode == "types":
            content_type = response.headers.get("content-type", "").strip().lower()
            prefixes = [p.strip().lower() for p in ctx.options.mcp_stream_content_types]
            if not any(p and content_type.startswith(p) for p in prefixes):
                return
        response.stream = True
