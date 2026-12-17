import asyncio
import importlib.metadata
import json

import pytest
from mcp import Client, types
from mcp.shared.exceptions import MCPError

from mitmproxy_mcp.server import build_server
from tests.a_helpers import fetch
from tests.helpers import Origin, data, text
lazy from mitmproxy_mcp.tools import App

TOOLS = {
    "workspace_open", "proxy_start", "proxy_stop", "status", "file_load", "file_unload", "file_list",
    "flows_list", "flows_wait", "flows_grep",
    "flow_get", "flow_messages", "flow_read", "flow_export", "flows_export", "flows_resume", "flows_kill",
    "options_get", "options_help", "options_set",
}  # fmt: skip


async def test_lists_exactly_the_tools_with_strict_schemas(app: App) -> None:
    async with Client(build_server(app)) as client:
        assert client.server_info is not None
        assert client.server_info.version == importlib.metadata.version("mitmproxy-mcp")
        result = await client.list_tools()
        assert len(result.model_dump_json(by_alias=True, exclude_none=True)) < 40_000
        listed = result.tools
        assert {t.name for t in listed} == TOOLS and len(listed) == 20
        for tool in listed:
            # Claude Code cuts tool descriptions at 4096 characters
            assert tool.description and 40 < len(tool.description) < 4096, tool.name
            assert tool.input_schema["type"] == "object"
            assert tool.input_schema["additionalProperties"] is False, tool.name
            assert "title" not in tool.input_schema
        by_name = {t.name: t for t in listed}
        assert by_name["workspace_open"].input_schema["required"] == ["label"]
        assert "required" not in by_name["proxy_start"].input_schema
        assert "intercept" in (by_name["proxy_start"].description or "").lower()
        assert by_name["flows_kill"].input_schema["required"] == ["ids", "reason"]
        for name in ("flows_list", "flows_wait", "flows_grep", "flow_get", "flow_read", "status"):
            ann = by_name[name].annotations
            assert ann and ann.read_only_hint, name
        ws_ann = by_name["workspace_open"].annotations
        assert ws_ann and ws_ann.read_only_hint is False and ws_ann.destructive_hint is False
        assert all(t.annotations is not None for t in listed)
        for name in (
            "flow_export",
            "flows_export",
            "flows_kill",
            "proxy_start",
            "options_set",
            "file_unload",
            "flows_resume",
        ):
            ann = by_name[name].annotations
            assert ann and ann.read_only_hint is False and ann.destructive_hint, name
        # nested objects (proxy_start options) may be free-form dicts
        assert "properties" in by_name["flows_list"].input_schema


async def test_call_over_the_protocol(app: App, origin: Origin) -> None:
    async with Client(build_server(app)) as client:
        opened = await client.call_tool("workspace_open", {"label": "srv"})
        assert not opened.is_error, text(opened)
        started = await client.call_tool("proxy_start", {"options": {"listen_port": 0}})
        assert not started.is_error, text(started)
        proxy = data(started)["proxy"]
        await asyncio.to_thread(fetch, proxy, origin.url("/hello"))
        listed = await client.call_tool("flows_list", {})
        assert data(listed)["rows"][0]["status"] == 200
        assert text(listed).lstrip().startswith("{")
        # Claude Code shows structuredContent instead of the text when both exist: send text only
        assert listed.structured_content is None and started.structured_content is None
        bad = await client.call_tool("flows_list", {"nope": 1})
        assert bad.is_error and "Invalid arguments" in text(bad)
        # an unknown tool is a JSON-RPC protocol error (-32602), not a tool result
        with pytest.raises(MCPError) as exc:
            await client.call_tool("no_such_tool", {})
        assert exc.value.code == types.INVALID_PARAMS and "no_such_tool" in exc.value.message
        stopped = await client.call_tool("proxy_stop", {})
        assert data(stopped)["stopped"] == "clean"


def test_optional_fields_are_plain_types_in_the_schema() -> None:
    # `X | None = None` is advertised as X (omitting it means None); explicit null still validates
    from mitmproxy_mcp.tools import FlowsListArgs

    for tool in App().list_tools():
        assert '{"type": "null"}' not in json.dumps(tool.input_schema), tool.name
    assert FlowsListArgs.model_validate({"ids": None, "since": None}).ids is None
