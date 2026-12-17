"""Workspaces: stable flow ids, the lock, warnings, the file set and the new proxy_start/file_* rules."""

import asyncio
import json
import os
import stat
import subprocess
import sys
import threading
from typing import Any
lazy from collections.abc import AsyncIterator
lazy from pathlib import Path

import pytest
from mitmproxy.io import FlowWriter
from mitmproxy.test import tflow

from mitmproxy_mcp import index as index_mod
from mitmproxy_mcp.tools import App
from mitmproxy_mcp.workspace import Workspace
from tests.a_helpers import fetch
from tests.helpers import Origin, cancel_like_mcp, data, err, poll


def seed(label: str, paths: list[str]) -> Path:
    """A workspace with one capture file holding one flow per path (written like the recorder does)."""
    ws = Workspace.open(label)
    _, capture = ws.new_capture()
    with open(capture, "wb") as fh:
        writer = FlowWriter(fh)
        for path in paths:
            f = tflow.tflow(resp=True)
            f.request.path = path
            writer.add(f)
    ws.close()
    return capture


def write_flows(path: Path, urls: list[str], mode: str = "wb") -> None:
    with open(path, mode) as fh:
        writer = FlowWriter(fh)
        for url in urls:
            f = tflow.tflow(resp=True)
            f.request.path = url
            writer.add(f)


@pytest.fixture
async def restarted() -> AsyncIterator[list[App]]:
    """Apps created by a test (a 'server process' each); all are shut down afterwards."""
    apps: list[App] = []
    yield apps
    for a in apps:
        await a.shutdown()


async def open_ws(app: App, label: str) -> dict[str, Any]:
    return data(await app.call("workspace_open", {"label": label}))


# ------------------------------------------------------------------------------ the workspace itself


async def test_open_creates_the_layout_and_the_json(app: App, data_dir: Path) -> None:
    opened = await open_ws(app, "demo")
    path = data_dir / "workspaces" / "demo"
    assert opened == {"workspace": "demo", "path": str(path), "created": True, "files": [], "warnings": []}
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
        assert stat.S_IMODE((path / "captures").stat().st_mode) == 0o700
        assert stat.S_IMODE((path / "workspace.json").stat().st_mode) == 0o600
        assert stat.S_IMODE((path / "workspace.lock").stat().st_mode) == 0o600
    assert json.loads((path / "workspace.json").read_text()) == {"version": 1, "next_file_id": 1, "files": {}}
    # Read only the PID prefix unbuffered (bytes 0..63); buffered reads pull past byte 64 (Windows lock).
    with (path / "workspace.lock").open("rb", buffering=0) as fh:
        assert fh.read(64).decode("ascii").strip() == str(os.getpid())
    assert (await open_ws(app, "demo"))["created"] is False  # re-opening the current one
    status = data(await app.call("status", {}))
    assert status["workspace"] == {"label": "demo", "path": str(path)}
    assert [w["label"] for w in status["workspaces"]] == ["demo"]


async def test_json_records_captures_relative_and_loaded_files_absolute(app: App, tmp_path: Path) -> None:
    old = tmp_path / "old.mitm"
    write_flows(old, ["/a", "/b"])
    opened = await open_ws(app, "j")
    loaded = data(await app.call("file_load", {"path": str(old)}))
    assert loaded["file"] == 1
    capture = Path(opened["path"]) / "captures"
    ws = app.workspace
    assert ws is not None
    fid, target = ws.new_capture(now=1_797_100_000)  # a capture entry, as proxy_start records it
    assert fid == 2 and target.parent == capture and target.name.startswith("2-2026")
    if sys.platform != "win32":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
    doc = json.loads((Path(opened["path"]) / "workspace.json").read_text())
    assert doc["version"] == 1 and doc["next_file_id"] == 3
    assert doc["files"]["1"]["kind"] == "loaded" and doc["files"]["1"]["path"] == str(old.resolve())
    assert doc["files"]["1"]["size"] == old.stat().st_size
    assert doc["files"]["1"]["mtime_ns"] == old.stat().st_mtime_ns
    assert doc["files"]["2"]["kind"] == "capture" and doc["files"]["2"]["path"] == f"captures/{target.name}"
    assert not list(Path(opened["path"]).glob(".workspace.json.*"))  # no temp file left


async def test_ids_are_stable_across_a_restart(restarted: list[App], tmp_path: Path) -> None:
    seed("keep", ["/a", "/b", "/c"])
    first = App()
    restarted.append(first)
    opened = await open_ws(first, "keep")
    assert [(f["file"], f["kind"], f["flows"]) for f in opened["files"]] == [(1, "capture", 3)]
    rows = data(await first.call("flows_list", {}))["rows"]
    assert [r["id"] for r in rows] == ["1-3", "1-2", "1-1"]
    before = {r["id"]: r["url"] for r in rows}
    old = tmp_path / "old.mitm"
    write_flows(old, ["/x"])
    assert data(await first.call("file_load", {"path": str(old)}))["file"] == 2
    await first.shutdown()  # the "server process" ends (the lock is released)

    second = App()
    restarted.append(second)
    assert data(await second.call("flows_list", {}))["rows"] == []  # nothing until the workspace is opened
    await open_ws(second, "keep")
    after = {r["id"]: r["url"] for r in data(await second.call("flows_list", {"file": 1}))["rows"]}
    assert after == before
    for fid, url in before.items():
        got = data(await second.call("flow_get", {"id": fid}))
        assert got["id"] == fid and got["request"]["url"] == url
    assert data(await second.call("flow_get", {"id": "2-1"}))["request"]["url"].endswith("/x")
    # a new capture continues the file ids, so old ids never mean anything else
    ws = second.workspace
    assert ws is not None and ws.next_file_id == 3


async def test_ids_come_from_the_file_alone_even_with_two_records_of_one_flow(
    app: App, tmp_path: Path
) -> None:
    f = tflow.tflow(resp=True)
    path = tmp_path / "dup.mitm"
    with open(path, "wb") as fh:
        FlowWriter(fh).add(f)
        FlowWriter(fh).add(f)  # the same flow uuid twice
    await open_ws(app, "dup")
    assert data(await app.call("file_load", {"path": str(path)}))["flows_added"] == 2
    assert [r["id"] for r in data(await app.call("flows_list", {}))["rows"]] == ["1-2", "1-1"]


async def test_live_id_aliases_the_written_id_and_dies_with_the_process(
    restarted: list[App], origin: Origin
) -> None:
    first = App(join_timeout=8)
    restarted.append(first)
    await open_ws(first, "live")
    proxy = data(
        await first.call("proxy_start", {"options": {"listen_port": 0, "response_streaming": "off"}})
    )["proxy"]
    client = asyncio.create_task(asyncio.to_thread(fetch, proxy, origin.url("/slow")))
    live = await poll(lambda: first.call("flows_list", {"state": ["live"]}), lambda r: data(r)["rows"])
    [row] = data(live)["rows"]
    assert row["id"] == "1-live-1"
    assert data(await first.call("flow_get", {"id": "1-live-1"}))["state"] == "live"
    origin.release.set()
    assert (await client)[0] == 200
    written = await poll(
        lambda: first.call("flow_get", {"id": "1-live-1"}), lambda r: data(r)["state"] == "complete"
    )
    assert data(written)["id"] == "1-1"  # the live id resolves to the written one, which the result names
    assert data(await first.call("flow_get", {"id": "1-1"}))["state"] == "complete"
    by_alias = data(await first.call("flows_list", {"ids": ["1-live-1"]}))["rows"]
    assert [r["id"] for r in by_alias] == ["1-1"]
    data(await first.call("proxy_stop", {}))
    await first.shutdown()

    second = App()
    restarted.append(second)
    await open_ws(second, "live")
    assert data(await second.call("flow_get", {"id": "1-1"}))["state"] == "complete"
    message = err(await second.call("flow_get", {"id": "1-live-1"}))
    assert "live ids are valid only in the server process that assigned them" in message
    assert "'1-<n>'" in message and "flows_list(file=1" in message


async def test_unknown_ids_explain_themselves(app: App) -> None:
    seed("e", ["/a", "/b"])
    await open_ws(app, "e")
    assert "file 1 has 2 records" in err(await app.call("flow_get", {"id": "1-999"}))
    missing = err(await app.call("flow_get", {"id": "9-3"}))
    assert "no file 9" in missing and "files: 1" in missing
    assert "live ids are valid only" in err(await app.call("flow_get", {"id": "1-live-12"}))


# ------------------------------------------------------------------------------ the lock


async def test_a_second_process_cannot_open_a_locked_workspace(app: App) -> None:
    holder_code = (
        "import os, sys\n"
        "from mitmproxy_mcp.workspace import Workspace\n"
        "ws = Workspace.open(sys.argv[1])\n"
        "try:\n"
        "    print(f'ready {os.getpid()}', flush=True)\n"
        "    sys.stdin.read()\n"
        "finally:\n"
        "    ws.close()\n"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", holder_code, "shared"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        line = holder.stdout.readline().strip()
        assert line.startswith("ready ")
        holder_pid = line.split()[1]
        message = err(await app.call("workspace_open", {"label": "shared"}))
        assert f"pid {holder_pid}" in message and "another server process" in message
        assert app.workspace is None
    finally:
        assert holder.stdin is not None
        holder.stdin.close()
        holder.wait(10)
    assert (await open_ws(app, "shared"))["workspace"] == "shared"  # free again once the holder is gone


async def test_a_second_app_is_refused_until_the_first_one_closes_the_workspace(
    restarted: list[App],
) -> None:
    first, second = App(), App()
    restarted.extend([first, second])
    await open_ws(first, "one")
    assert f"pid {os.getpid()}" in err(await second.call("workspace_open", {"label": "one"}))
    await open_ws(first, "two")  # switching releases "one"
    assert (await open_ws(second, "one"))["workspace"] == "one"
    assert "another server process" in err(await first.call("workspace_open", {"label": "one"}))
    assert (
        first.workspace is not None and first.workspace.label == "two"
    )  # a refused switch keeps the old one
    await second.shutdown()  # server shutdown releases the lock
    assert (await open_ws(first, "one"))["workspace"] == "one"


async def test_reopening_current_workspace_with_different_casing_rescans(app: App, tmp_path: Path) -> None:
    probe = tmp_path / "Probe"
    probe.touch()
    if not (tmp_path / "probe").exists():
        pytest.skip("case-sensitive file system")
    path = tmp_path / "x.mitm"
    write_flows(path, ["/a"])
    await open_ws(app, "CaseDemo")
    assert data(await app.call("file_load", {"path": str(path)}))["flows_added"] == 1
    write_flows(path, ["/b"], "ab")
    reopened = await open_ws(app, "casedemo")
    assert reopened["created"] is False and reopened["workspace"] == "CaseDemo"
    assert reopened["files"][0]["flows"] == 2


async def test_switching_is_refused_while_the_proxy_runs(app: App) -> None:
    await open_ws(app, "a")
    data(await app.call("proxy_start", {"options": {"listen_port": 0}}))
    assert "proxy_stop first" in err(await app.call("workspace_open", {"label": "b"}))
    assert "proxy_stop first" in err(await app.call("workspace_open", {"label": "a"}))
    data(await app.call("proxy_stop", {}))
    assert (await open_ws(app, "b"))["files"] == []
    assert data(await app.call("flows_list", {}))["rows"] == []  # the index of "a" was dropped
    assert [w["label"] for w in data(await app.call("status", {}))["workspaces"]] == ["b", "a"]


async def test_workspace_open_is_cancellable_and_commits_nothing(
    app: App, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    seed("slow", [f"/{i}" for i in range(60)])
    await open_ws(app, "other")
    real = index_mod.extract_meta
    with monkeypatch.context() as m:  # undo() would also restore HOME and the data dir
        m.setattr(index_mod, "extract_meta", lambda state: (time.sleep(0.01), real(state))[1])
        await cancel_like_mcp(app.call("workspace_open", {"label": "slow"}), after=0.1)
    assert app.workspace is not None and app.workspace.label == "other"  # still the old one
    assert (await open_ws(app, "slow"))["files"][0]["flows"] == 60  # and the lock of "slow" was released


# ------------------------------------------------------------------------------ warnings


async def test_changed_and_missing_loaded_files_warn_on_open(app: App, tmp_path: Path) -> None:
    await open_ws(app, "w")
    path = tmp_path / "x.mitm"
    write_flows(path, [f"/{i}" for i in range(4)])
    assert data(await app.call("file_load", {"path": str(path)}))["flows_added"] == 4

    # it grew: no warning, the new records take the next positions, the old ids keep their meaning
    write_flows(path, ["/new"], "ab")
    again = await open_ws(app, "w")
    assert again["warnings"] == [] and again["files"][0]["flows"] == 5
    assert data(await app.call("flow_get", {"id": "1-5"}))["request"]["url"].endswith("/new")
    assert data(await app.call("flow_get", {"id": "1-1"}))["request"]["url"].endswith("/0")

    # same size, other mtime: a warning, then the new state is the reference
    os.utime(path, ns=(1_000_000_000, 1_000_000_000))
    again = await open_ws(app, "w")
    assert len(again["warnings"]) == 1
    assert (
        "file 1 changed since it was added; ids of its flows may now refer to different flows"
        in (again["warnings"][0])
    )
    assert again["notice"].startswith("[1 warning(s)")
    assert (await open_ws(app, "w"))["warnings"] == []

    # it shrank (rewritten with fewer flows)
    write_flows(path, ["/only"])
    shrunk = await open_ws(app, "w")
    assert "file 1 changed" in shrunk["warnings"][0] and shrunk["files"][0]["flows"] == 1
    assert (await open_ws(app, "w"))["warnings"] == []

    # missing: no flows, the entry (and its id) stay; file_unload removes it
    path.unlink()
    gone = await open_ws(app, "w")
    assert "file 1 is missing" in gone["warnings"][0]
    assert gone["files"] == [
        {
            "file": 1,
            "kind": "loaded",
            "path": str(path.resolve()),
            "flows": 0,
            "live": 0,
            "recording": False,
            "missing": True,
        }
    ]
    write_flows(path, ["/back"])
    assert data(await app.call("file_load", {"path": str(path)}))["already_loaded"]  # id 1 stays reserved
    assert data(await app.call("file_unload", {"file": 1})) == {"file": 1, "flows_removed": 0}
    other = tmp_path / "y.mitm"
    write_flows(other, ["/y"])
    assert data(await app.call("file_load", {"path": str(other)}))["file"] == 2  # never reused


async def test_missing_capture_can_be_dropped_but_a_present_one_cannot(app: App) -> None:
    capture = seed("c", ["/a"])
    await open_ws(app, "c")
    refused = err(await app.call("file_unload", {"file": 1}))
    assert "captures belong to the workspace" in refused and capture.exists()
    assert (await open_ws(app, "c"))["files"][0]["flows"] == 1
    capture.unlink()
    gone = await open_ws(app, "c")
    assert "file 1 is missing" in gone["warnings"][0]
    assert data(await app.call("file_unload", {"file": 1}))["file"] == 1


async def test_unreadable_loaded_files_warn_on_open_and_can_be_unloaded(app: App, tmp_path: Path) -> None:
    await open_ws(app, "u")
    became_dir = tmp_path / "became_dir.mitm"
    write_flows(became_dir, ["/a"])
    assert data(await app.call("file_load", {"path": str(became_dir)}))["file"] == 1

    became_dir.unlink()
    became_dir.mkdir()
    reopened = await open_ws(app, "u")
    assert len(reopened["warnings"]) == 1
    assert "file 1 is unreadable" in reopened["warnings"][0] and any(
        err_name in reopened["warnings"][0] for err_name in ("IsADirectoryError", "PermissionError")
    )
    assert reopened["files"][0].get("unreadable") is True and "missing" not in reopened["files"][0]
    assert reopened["files"][0]["flows"] == 0
    assert data(await app.call("file_unload", {"file": 1})) == {"file": 1, "flows_removed": 0}

    # An unreadable capture (e.g. replaced by a directory) can also be unloaded as the warning promises.
    cap = seed("ucap", ["/c"])
    cap.unlink()
    cap.mkdir()
    opened_cap = await open_ws(app, "ucap")
    assert opened_cap["files"][0].get("unreadable") is True and "missing" not in opened_cap["files"][0]
    assert data(await app.call("file_unload", {"file": 1})) == {"file": 1, "flows_removed": 0}
    await open_ws(app, "u")

    if sys.platform == "win32" or os.geteuid() == 0:
        return
    locked = tmp_path / "noperm.mitm"
    write_flows(locked, ["/b"])
    assert data(await app.call("file_load", {"path": str(locked)}))["file"] == 2
    locked.chmod(0)
    try:
        reopened = await open_ws(app, "u")
        assert len(reopened["warnings"]) == 1
        assert (
            "file 2 is unreadable" in reopened["warnings"][0] and "PermissionError" in reopened["warnings"][0]
        )
        assert data(await app.call("file_unload", {"file": 2})) == {"file": 2, "flows_removed": 0}
    finally:
        locked.chmod(0o600)


# ------------------------------------------------------------------------------ proxy_start / exports


async def test_failed_proxy_start_removes_its_capture_but_not_the_file_id(app: App) -> None:
    import socket

    await open_ws(app, "f")
    ws = app.workspace
    assert ws is not None
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", 0))
        blocker.listen()
        port = blocker.getsockname()[1]
        message = err(await app.call("proxy_start", {"options": {"listen_port": port}}))
    assert "Failed to start" in message
    captures = ws.path / "captures"
    assert list(captures.iterdir()) == []  # no capture, no log
    assert ws.files == {} and data(await app.call("file_list", {})) == {"files": []}
    doc = json.loads((ws.path / "workspace.json").read_text())
    assert doc["files"] == {} and doc["next_file_id"] == 2  # the id was spent
    started = data(await app.call("proxy_start", {"options": {"listen_port": 0}}))
    assert started["file"] == 2
    assert [f["file"] for f in data(await app.call("file_list", {}))["files"]] == [2]
    capture = Path(started["recording"])
    assert capture.parent == captures and capture.name.startswith("2-") and capture.suffix == ".mitm"
    assert Path(started["log_file"]) == capture.with_suffix(".log") and capture.with_suffix(".log").exists()
    if sys.platform != "win32":
        assert stat.S_IMODE(capture.stat().st_mode) == 0o600


async def test_every_start_gets_a_new_capture(app: App, origin: Origin) -> None:
    await open_ws(app, "n")
    first = data(await app.call("proxy_start", {"options": {"listen_port": 0}}))
    await asyncio.to_thread(fetch, first["proxy"], origin.url("/one"))
    data(await app.call("proxy_stop", {}))
    second = data(await app.call("proxy_start", {"options": {"listen_port": 0}}))
    await asyncio.to_thread(fetch, second["proxy"], origin.url("/two"))
    data(await app.call("proxy_stop", {}))
    assert (first["file"], second["file"]) == (1, 2) and first["recording"] != second["recording"]
    rows = data(await app.call("flows_list", {}))["rows"]
    assert [(r["id"], r["url"].rsplit("/", 1)[1]) for r in rows] == [("2-1", "two"), ("1-1", "one")]
    assert [
        (f["file"], f["flows"], f["recording"]) for f in data(await app.call("file_list", {}))["files"]
    ] == [
        (1, 1, False),
        (2, 1, False),
    ]


async def test_exports_refuse_workspace_files(app: App, tmp_path: Path) -> None:
    capture = seed("x", ["/a"])
    ws_path = capture.parent.parent
    await open_ws(app, "x")
    for target in (
        capture,
        capture.with_suffix(".log"),
        ws_path / "workspace.json",
        ws_path / "workspace.lock",
        ws_path / "notes.txt",  # anything in the data dir
    ):
        for name, args in (
            ("flows_export", {}),
            ("flow_export", {"id": "1-1", "part": "response"}),
        ):
            message = err(await app.call(name, {**args, "path": str(target), "overwrite": True}))
            assert "refusing" in message or "protected" in message, (name, target)
    assert capture.stat().st_size > 0
    free = tmp_path / "out.mitm"  # outside the data dir is fine
    assert data(await app.call("flows_export", {"path": str(free)}))["flows"] == 1


async def test_read_tools_work_without_a_workspace(app: App) -> None:
    assert data(await app.call("flows_list", {}))["rows"] == []
    assert data(await app.call("file_list", {})) == {"files": []}
    assert data(await app.call("flows_grep", {"regex": "x"}))["matches"] == []
    assert data(await app.call("flows_wait", {"timeout_s": 0}))["rows"] == []


async def test_server_shutdown_releases_the_lock(restarted: list[App]) -> None:
    app = App()
    restarted.append(app)
    await open_ws(app, "s")
    await app.shutdown()
    other = App()
    restarted.append(other)
    assert (await open_ws(other, "s"))["workspace"] == "s"
    assert threading.active_count() >= 1


async def test_failed_workspace_install_does_not_rewrite_target_json(app: App, tmp_path: Path) -> None:
    keep = tmp_path / "keep.mitm"
    write_flows(keep, ["/keep"])
    await open_ws(app, "cur")
    data(await app.call("file_load", {"path": str(keep)}))

    dup = tmp_path / "dup.mitm"
    write_flows(dup, ["/a"])
    ws = Workspace.open("bad")
    # Give file 1 an outdated size so apply_updates would rewrite workspace.json if it ran first.
    ws.add_loaded(str(dup), 0, 0)
    ws.add_loaded(str(dup), 0, 0)
    json_path = ws.path / "workspace.json"
    ws.close()
    before = json_path.read_text()

    assert "already registered" in err(await app.call("workspace_open", {"label": "bad"}))
    assert json_path.read_text() == before  # target workspace.json untouched
    assert app.workspace is not None and app.workspace.label == "cur"
    assert [r["id"] for r in data(await app.call("flows_list", {}))["rows"]] == ["1-1"]
