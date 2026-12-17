"""Entry point: ``mitmproxy-mcp`` (stdio MCP server)."""

import asyncio
import contextlib
import logging
import os
import signal
import sys

from mcp.server.stdio import stdio_server

from mitmproxy_mcp.server import build_server
from mitmproxy_mcp.tools import App


async def amain() -> None:
    app = App()
    server = build_server(app)
    loop = asyncio.get_running_loop()
    signalled = asyncio.Event()
    for sig in [
        s for name in ("SIGTERM", "SIGHUP", "SIGINT") if (s := getattr(signal, name, None)) is not None
    ]:
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, signalled.set)

    async def serve() -> None:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())

    serving = asyncio.ensure_future(serve())
    waiting = asyncio.ensure_future(signalled.wait())
    try:
        await asyncio.wait([serving, waiting], return_when=asyncio.FIRST_COMPLETED)
    finally:
        # Stop the proxy (writes still-open flows). Signals only set the event, so further signals
        # cannot interrupt this; it is bounded by stop's join timeout.
        await app.shutdown()
    if signalled.is_set():
        # Cancelling the server is not enough: its stdin reader blocks in a worker thread until the
        # client writes or closes stdin. Everything worth keeping is written: leave now.
        sys.stderr.flush()
        os._exit(0)
    waiting.cancel()
    serving.result()  # re-raise a server failure


def main() -> None:
    level = getattr(logging, os.environ.get("MITMPROXY_MCP_LOG_LEVEL", "WARNING").upper(), logging.WARNING)
    logging.basicConfig(level=level, stream=sys.stderr)
    # The runtime lowers the root logger to INFO while the proxy runs (for its log file); keep stderr at
    # the configured level by filtering on the handler itself.
    for handler in logging.getLogger().handlers:
        handler.setLevel(level)
    with contextlib.suppress(KeyboardInterrupt, asyncio.CancelledError):
        asyncio.run(amain())


if __name__ == "__main__":
    main()
