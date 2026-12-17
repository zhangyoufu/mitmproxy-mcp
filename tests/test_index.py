import asyncio
import threading
import time
from typing import Any
lazy from pathlib import Path

import pytest
from mitmproxy.io import FlowWriter
from mitmproxy.test import tflow as tf
lazy from mitmproxy import flow as mflow

from mitmproxy_mcp import parts
from mitmproxy_mcp.contracts import Cancelled, Filters, NotFound, light_state
from mitmproxy_mcp.index import FileScan, FlowIndex, scan_file
from mitmproxy_mcp.meta import row_line


def http_flow(
    method: str = "GET",
    host: str = "a.com",
    path: str = "/x",
    status: int | None = 200,
    ctype: str | None = None,
    t: float = 1000.0,
    err: bool = False,
) -> mflow.Flow:
    f = tf.tflow(resp=status is not None, err=err)
    f.request.method, f.request.host, f.request.path = method, host, path
    f.request.scheme, f.request.port = "https", 443
    f.request.timestamp_start = t
    if status is not None:
        assert f.response
        f.response.status_code = status
        f.response.timestamp_end = t + 1
        if ctype:
            f.response.headers["content-type"] = ctype
    return f


def write(path: Path, flows: list[mflow.Flow]) -> list[tuple[int, int]]:
    spans = []
    with open(path, "wb") as fo:
        w = FlowWriter(fo)
        for f in flows:
            start = fo.tell()
            w.add(f)
            spans.append((start, fo.tell() - start))
    return spans


def fill(idx: FlowIndex, path: Path, flows: list[mflow.Flow]) -> None:
    for f, (off, ln) in zip(flows, write(path, flows), strict=True):
        idx.on_written(f.id, light_state(f), path=str(path), offset=off, length=ln)  # like the Recorder


REC = "/nonexistent/rec/rec.mitm"  # capture path of live entries (file 1 of a fresh index)


def fresh(*paths: str | Path) -> FlowIndex:
    """An index with these capture files registered as files 1, 2, ... (the default: REC)."""
    idx = FlowIndex()
    for fid, path in enumerate(paths or (REC,), start=1):
        idx.add_file(fid, "capture", str(path))
    return idx


def counts(idx: FlowIndex) -> tuple[int, int]:
    """(entries, live entries) over all loaded files."""
    files = idx.files()
    return sum(f["flows"] for f in files), sum(f["live"] for f in files)


def entry_of(idx: FlowIndex, uuid: str) -> Any:
    (e,) = (e for e in idx.select(Filters()) if e.uuid == uuid)
    return e


def uid(idx: FlowIndex, uuid: str) -> int:
    return entry_of(idx, uuid).id


def ids(res: dict[str, Any]) -> list[int]:
    """Last number of each row's id (the position, or the live number)."""
    return [int(r["id"].rsplit("-", 1)[1]) for r in res["rows"]]


def test_ids_stable_live_to_written(tmp_path: Path) -> None:
    p = tmp_path / "s1" / "1-x.mitm"
    p.parent.mkdir()
    idx = fresh(p)
    a, b = http_flow(), http_flow()
    idx.on_live(a.id, light_state(a), path=str(p), intercepted_since=None)
    idx.on_live(b.id, light_state(b), path=str(p), intercepted_since=None)
    idx.on_live(a.id, light_state(a), path=str(p), intercepted_since=None)  # unchanged: no new entry
    assert uid(idx, a.id) == 1
    assert idx.get("1-live-1").live
    assert idx.get("1-live-1").meta["state"] == "live"
    assert idx.get("1-live-1").meta["file"] == 1
    assert idx.get("1-live-2").uuid == b.id
    fill(idx, p, [b, a])  # written in this order: b is record 1, a is record 2
    assert uid(idx, a.id) == 1 and uid(idx, b.id) == 2  # the internal order does not change
    e = idx.get("1-2")
    assert e.uuid == a.id and not e.live and e.ref == "1-2" and e.live_ref == "1-live-1"
    assert e.meta["id"] == "1-2" and e.meta["state"] == "complete"
    assert e.path == str(p.resolve())
    assert idx.get("1-live-1") is e  # the live id stays an alias of the written id
    assert idx.get("1-live-2").ref == "1-1"
    assert idx.select(Filters(ids=["1-live-1"])) == [e]  # filters accept the alias too
    assert idx.select(Filters(ids=["1-2"])) == [e]
    assert counts(idx)[1] == 0
    assert [r["id"] for r in idx.list(Filters())["rows"]] == [
        "1-1",
        "1-2",
    ]  # newest first by first sight; rows show the current id


def test_unknown_id_messages(tmp_path: Path) -> None:
    p = tmp_path / "1-x.mitm"
    idx = fresh(p)
    fill(idx, p, [http_flow(), http_flow()])
    with pytest.raises(NotFound, match=r"file 1 has 2 records"):
        idx.get("1-999")
    with pytest.raises(NotFound, match=r"no file 9 .*files: 1"):
        idx.get("9-3")
    with pytest.raises(
        NotFound, match=r"live ids are valid only in the server process.*'1-<n>'.*flows_list\(file=1"
    ):
        idx.get("1-live-12")
    with pytest.raises(NotFound, match="not a flow id"):
        idx.get("nope")
    with pytest.raises(NotFound, match="none"):
        FlowIndex().get("1-1")


def test_same_uuid_twice_in_a_file_is_two_entries(tmp_path: Path) -> None:
    p = tmp_path / "1-x.mitm"
    idx = fresh(p)
    f = http_flow()
    fill(idx, p, [f, f])  # the Recorder never does this; a file can still hold it
    assert [e.ref for e in idx.select(Filters())] == ["1-1", "1-2"]
    q = tmp_path / "old.mitm"
    write(q, [f, f])
    idx2 = FlowIndex()
    idx2.install([FileScan(1, "loaded", str(q), scan_file(str(q)))], replace=False)
    assert [e.ref for e in idx2.select(Filters())] == ["1-1", "1-2"]


def test_a_replayed_flow_is_tracked_although_its_uuid_was_written(tmp_path: Path) -> None:
    # client_replay re-sends flows read from a file with their uuids: possibly one this process wrote
    p = tmp_path / "1-x.mitm"
    idx = fresh(p)
    f = http_flow()
    fill(idx, p, [f])
    idx.on_live(f.id, light_state(f), path=str(p), intercepted_since=5.0)  # the replay, held by a script
    assert idx.get("1-live-1").meta["state"] == "intercepted" and idx.get("1-1").meta["state"] == "complete"
    assert idx.attention() == {"intercepted": 1, "oldest_since": 5.0}
    fill(idx, p, [f])  # the replay is written: record 2, its live id stays an alias
    assert idx.get("1-live-1").ref == "1-2" and idx.attention() is None
    assert [e.ref for e in idx.select(Filters())] == ["1-1", "1-2"]


def test_files_and_install(tmp_path: Path) -> None:
    cap = tmp_path / "w" / "1-x.mitm"
    cap.parent.mkdir()
    idx = fresh(cap)
    f1 = http_flow()
    fill(idx, cap, [f1])
    assert idx.get("1-1").file == 1
    other = tmp_path / "y" / "y.mitm"
    other.parent.mkdir()
    write(other, [])
    assert idx.fid_of(str(other)) is None
    idx.install([FileScan(2, "loaded", str(other), scan_file(str(other)))], replace=False)
    assert idx.fid_of(str(other)) == idx.fid_of(str(tmp_path / "y" / "." / "y.mitm")) == 2
    with pytest.raises(ValueError, match="already registered"):
        idx.install([FileScan(3, "loaded", str(other), scan_file(str(other)))], replace=False)
    gone = tmp_path / "gone.mitm"
    idx.install([FileScan(3, "loaded", str(gone), None)], replace=False)
    assert [(f["file"], f["kind"], f.get("missing")) for f in idx.files()] == [
        (1, "capture", None),
        (2, "loaded", None),
        (3, "loaded", True),
    ]
    with pytest.raises(ValueError, match="not a file of this workspace"):
        idx.on_written("u", light_state(http_flow()), path=str(tmp_path / "other.mitm"), offset=0, length=1)
    assert idx.unload_file(1) == 1
    with pytest.raises(NotFound, match="no file 1"):
        idx.unload_file(1)
    with pytest.raises(NotFound, match="no file 1"):
        idx.get("1-1")


def test_install_replace_and_cancel(tmp_path: Path) -> None:
    p = tmp_path / "a.mitm"
    write(p, [http_flow(), http_flow()])
    idx = FlowIndex()
    item = FileScan(1, "loaded", str(p), scan_file(str(p)))
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(Cancelled):
        idx.install([item], replace=True, cancel=cancel)
    assert idx.files() == []
    idx.install([item], replace=True)
    assert counts(idx) == (2, 0)
    idx.install([FileScan(1, "loaded", str(p), scan_file(str(p)))], replace=True)  # rescan: same ids
    assert [e.ref for e in idx.select(Filters())] == ["1-1", "1-2"]
    with pytest.raises(Cancelled):
        scan_file(str(p), cancel)


def test_scan_invalid_trailing_and_reopen(tmp_path: Path) -> None:
    flows = [http_flow(path=f"/{i}") for i in range(3)]
    p = tmp_path / "old.mitm"
    spans = write(p, flows)
    # An invalid (but well-formed tnetstring) record between valid ones, then a truncated record.
    junk = b"3:abc,"
    good_tail = p.read_bytes()[spans[2][0] :]
    head = p.read_bytes()[: spans[2][0]]
    trunc = good_tail[: len(good_tail) // 2]
    p.write_bytes(head + junk + good_tail + trunc)
    scan = scan_file(str(p))
    assert (scan.total, len(scan.records), scan.skipped, scan.trailing) == (4, 3, 1, len(trunc))
    assert scan.size == p.stat().st_size and scan.mtime_ns == p.stat().st_mtime_ns
    idx = FlowIndex()
    idx.install([FileScan(1, "loaded", str(p), scan)], replace=False)
    # The invalid record keeps its position, so the ids of later records do not depend on it.
    assert [e.ref for e in idx.select(Filters())] == ["1-1", "1-2", "1-4"]
    assert idx.get("1-4").offset == spans[2][0] + len(junk)
    assert idx.get("1-4").meta["url"] == "https://a.com/2"
    with pytest.raises(NotFound, match="record 3 of file 1 is not a valid flow"):
        idx.get("1-3")
    with pytest.raises(NotFound, match="has 4 records"):
        idx.get("1-5")
    assert counts(idx)[0] == 3


def test_load_state_and_read_raw_roundtrip(tmp_path: Path) -> None:
    flows = [http_flow(path=f"/{i}") for i in range(3)]
    p = tmp_path / "f.mitm"
    idx = fresh(p, REC)
    fill(idx, p, flows)
    raw_all = p.read_bytes()
    for i, f in enumerate(flows, start=1):
        e = idx.get(f"1-{i}")
        state = idx.load_state(e)
        assert state["id"] == f.id
        assert state["request"]["path"] == f"/{i - 1}".encode()
        assert e.offset is not None and e.length is not None
        assert idx.read_raw(e) == raw_all[e.offset : e.offset + e.length]
    live = http_flow()
    idx.on_live(live.id, light_state(live), path=REC, intercepted_since=None)
    with pytest.raises(ValueError, match="live"):
        idx.load_state(idx.get("2-live-1"))
    with pytest.raises(ValueError, match="live"):
        idx.read_raw(idx.get("2-live-1"))


@pytest.fixture
def populated(tmp_path: Path) -> FlowIndex:
    flows = [
        http_flow("GET", "a.com", "/api/1", 200, "application/json", t=1000),  # 1
        http_flow("POST", "b.org", "/form", 404, "text/html", t=2000),  # 2
        http_flow("GET", "a.com", "/img.png", 500, "image/png", t=3000),  # 3
        http_flow("GET", "c.net", "/dead", None, t=4000, err=True),  # 4
        tf.ttcpflow(),  # 5 server address:22
        tf.tdnsflow(resp=True),  # 6 dns.google
        tf.twebsocketflow(),  # 7 example.com
    ]
    flows[4].server_conn.address = ("tcp.host", 9)
    (tmp_path / "s").mkdir()
    idx = fresh(tmp_path / "s" / "1-s.mitm")
    fill(idx, tmp_path / "s" / "1-s.mitm", flows)
    return idx


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        (Filters(), [1, 2, 3, 4, 5, 6, 7]),
        (Filters(ids=["1-2", "1-3", "1-99", "7-1"]), [2, 3]),
        (Filters(file=1), [1, 2, 3, 4, 5, 6, 7]),
        (Filters(file=9), []),
        (Filters(type=["http"]), [1, 2, 3, 4]),
        (Filters(type=["tcp", "dns"]), [5, 6]),
        (Filters(state=["error"]), [4]),
        (Filters(state=["complete"]), [1, 2, 3, 5, 6, 7]),
        (Filters(host="A.COM"), [1, 3]),
        (Filters(host="tcp.host"), [5]),
        (Filters(host="dns.goo"), [6]),
        (Filters(host="443"), []),  # port is not part of the host
        (Filters(since=2000, until=3000), [2, 3]),
        (Filters(method=["post"]), [2]),
        (Filters(method=["GET"]), [1, 3, 4, 7]),
        (Filters(url_regex=r"/(form|dead)$"), [2, 4]),
        (Filters(status_min=400), [2, 3]),
        (Filters(status_min=400, status_max=404), [2]),
        (Filters(status_max=200), [1, 7]),  # 7 is the websocket's 101
        (Filters(content_type="IMAGE/"), [3]),
        (Filters(content_type="html"), [2]),
    ],
)
def test_filters(populated: FlowIndex, filters: Filters, expected: list[int]) -> None:
    got = [e.id for e in populated.select(filters)]
    assert got == expected


def test_filter_errors(populated: FlowIndex) -> None:
    with pytest.raises(ValueError, match="url_regex"):
        populated.select(Filters(url_regex="(?<=a)b"))
    with pytest.raises(ValueError, match="url_regex"):
        populated.select(Filters(url_regex="("))


def test_list_pagination_and_notice(populated: FlowIndex) -> None:
    r = populated.list(Filters(), limit=3)
    assert ids(r) == [7, 6, 5]
    assert r["total_matching"] == 7
    assert r["truncated"] is True
    assert r["next_cursor"] == 5
    assert "truncated: 3 of 7 matching flows" in r["notice"]
    assert "cursor=5" in r["notice"]
    assert all("summary" not in row and row["id"] and row["file"] == 1 and row["state"] for row in r["rows"])
    r2 = populated.list(Filters(), limit=3, cursor=5)
    assert ids(r2) == [4, 3, 2] and r2["remaining"] == 1
    r3 = populated.list(Filters(), limit=3, cursor=2)
    assert ids(r3) == [1]
    assert r3["truncated"] is False
    assert r3["next_cursor"] is None
    assert "notice" not in r3
    f = populated.list(Filters(type=["http"]), limit=2)
    assert ids(f) == [4, 3]
    assert f["total_matching"] == 4
    with pytest.raises(ValueError, match="limit"):
        populated.list(Filters(), limit=0)


def test_rows_render_as_one_line_each(populated: FlowIndex) -> None:
    row = populated.list(Filters(ids=["1-1"]))["rows"][0]
    assert row["state"] == "complete"
    day = time.strftime("%Y-%m-%d", time.localtime(row["started"]))
    clock = time.strftime("%H:%M:%S", time.localtime(row["started"]))
    line = "1-1 {} GET https://a.com/api/1 → 200 application/json 7B 1000ms"
    assert row_line(row, today=day) == line.format(clock)
    assert row_line(row, today="1999-01-01") == line.format(f"{day} {clock}")
    held = {**row, "state": "intercepted", "url": "https://a.com/" + "x" * 300, "comment": "held by audit.py"}
    assert row_line(held, today=day) == (
        f"1-1 {clock} [intercepted] GET https://a.com/{'x' * 186}…[+114 chars] → 200 application/json 7B "
        "1000ms # held by audit.py"
    )


def test_list_pages_stop_when_their_lines_reach_the_output_budget(tmp_path: Path) -> None:
    p = str(tmp_path / "x.mitm")
    idx = fresh(p)
    for i in range(300):
        f = http_flow(path=f"/{i}/" + "u" * 3000)
        idx.on_written(f.id, light_state(f), path=p, offset=i, length=1)
    r = idx.list(Filters(), limit=500)
    assert r["reason"] == "size_limit" and 1 <= len(r["rows"]) < 300
    lines = [row_line(row) for row in r["rows"]]
    assert sum(len(line) + 1 for line in lines) <= parts.OUTPUT_BUDGET
    assert all("…[+" in line and len(line) < 400 for line in lines)  # URLs cut in the line
    assert r["rows"][0]["url"].endswith("u" * 10)  # rows (and the index) keep the full URL


def test_attention_and_stats(tmp_path: Path) -> None:
    idx = fresh()
    assert idx.attention() is None
    a, b = http_flow(status=None), http_flow(status=None)
    idx.on_live(a.id, light_state(a), path=REC, intercepted_since=50.0)
    idx.on_live(b.id, light_state(b), path=REC, intercepted_since=None)
    assert idx.get("1-live-1").meta["state"] == "intercepted"
    assert idx.get("1-live-2").meta["state"] == "live"
    assert idx.attention() == {"intercepted": 1, "oldest_since": 50.0}
    assert counts(idx) == (2, 2) and len(idx.intercepted()) == 1
    idx.on_live(a.id, light_state(a), path=REC, intercepted_since=None)  # resumed
    assert idx.attention() is None
    idx.on_gone(a.id)
    assert counts(idx)[0] == 1
    assert idx.intercepted() == []
    with pytest.raises(NotFound, match="live ids are valid only"):
        idx.get("1-live-1")
    assert idx.list(Filters())["total_matching"] == 1
    assert idx.drop_live() == 1
    assert counts(idx)[0] == 0
    idx.on_gone("unknown")  # no-op
    c = http_flow()
    idx.on_live(c.id, light_state(c), path=REC, intercepted_since=None)
    assert uid(idx, c.id) == 3  # internal ids are never reused
    assert idx.get("1-live-3").uuid == c.id  # nor live numbers


async def test_wait_immediate_and_cursor(tmp_path: Path) -> None:
    idx = fresh()
    f = http_flow(status=None)
    idx.on_live(f.id, light_state(f), path=REC, intercepted_since=None)
    r = await idx.wait(0, Filters(), 5)
    assert ids(r) == [1]
    assert r["timed_out"] is False
    assert r["seq"] == idx.seq()
    r = await idx.wait(r["seq"], Filters(), 0.05)
    assert r == {"rows": [], "seq": idx.seq(), "timed_out": True, "truncated": False}


async def test_wait_wakes_from_other_thread() -> None:
    idx = fresh()
    c0 = idx.seq()
    f = http_flow(status=None)
    other = http_flow(status=None)

    def feed() -> None:
        # A change that does not match the filter, then one that does.
        idx.on_live(other.id, light_state(other), path=REC, intercepted_since=None)
        idx.on_live(f.id, light_state(f), path=REC, intercepted_since=9.0)

    t = threading.Timer(0.1, feed)
    t.start()
    start = asyncio.get_running_loop().time()
    r = await idx.wait(c0, Filters(state=["intercepted"]), 5)
    t.join()
    assert asyncio.get_running_loop().time() - start < 3
    assert [row["state"] for row in r["rows"]] == ["intercepted"]
    assert r["timed_out"] is False
    assert r["seq"] == idx.seq()


async def test_wait_timeout_ignores_nonmatching() -> None:
    idx = fresh()
    f = http_flow(status=None)
    idx.on_live(f.id, light_state(f), path=REC, intercepted_since=None)
    r = await idx.wait(0, Filters(state=["intercepted"]), 0.1)
    assert r["timed_out"] is True
    assert r["rows"] == []
    assert r["seq"] == idx.seq()


async def test_wait_limit_resumes() -> None:
    idx = fresh()
    for _ in range(5):
        f = http_flow(status=None)
        idx.on_live(f.id, light_state(f), path=REC, intercepted_since=None)
    r = await idx.wait(0, Filters(), 1, limit=2)
    assert ids(r) == [1, 2]
    assert r["truncated"] is True
    r = await idx.wait(r["seq"], Filters(), 1, limit=10)
    assert ids(r) == [3, 4, 5]


def test_notify_without_loop_is_safe() -> None:
    idx = fresh()
    f = http_flow()
    idx.on_live(f.id, light_state(f), path=REC, intercepted_since=None)  # no loop, no waiters


def test_thread_safety_smoke(tmp_path: Path) -> None:
    p = tmp_path / "t" / "1-t.mitm"
    p.parent.mkdir()
    idx = fresh(p)
    flows = [http_flow(path=f"/{i}") for i in range(300)]
    spans = write(p, flows)
    stop = threading.Event()
    started = threading.Barrier(2)
    errors: list[BaseException] = []
    reads = 0

    def producer() -> None:
        started.wait()
        try:
            for f, (off, ln) in zip(flows, spans, strict=True):
                idx.on_live(f.id, light_state(f), path=str(p), intercepted_since=None)
                idx.on_written(f.id, f.get_state(), path=str(p), offset=off, length=ln)
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop.set()

    t = threading.Thread(target=producer)
    t.start()
    started.wait()  # read while the producer writes, not before or after it
    while not stop.is_set():
        r = idx.list(Filters(), limit=20)
        got = ids(r)
        assert got == sorted(got, reverse=True)
        idx.files()
        idx.attention()
        reads += 1
    t.join()
    assert not errors and reads > 0
    r = idx.list(Filters(state=["complete"]), limit=1)
    assert r["total_matching"] == 300
    assert counts(idx)[1] == 0


def test_unload_file_is_linear() -> None:
    import time as _time

    from mitmproxy_mcp.index import Scan

    def build(n: int) -> FlowIndex:
        records = [(i + 1, f"u{i}", {"type": "http"}, "complete", i, 1) for i in range(n)]
        idx = FlowIndex()
        idx.install([FileScan(1, "loaded", "/x", Scan(records, n, 0, 0, n, 0))], replace=False)
        return idx

    idx = build(100_000)
    t = _time.perf_counter()
    assert idx.unload_file(1) == 100_000
    # linear: tens of ms; removing ids one by one from the sorted list would take minutes
    assert _time.perf_counter() - t < 3
    idx = build(10)
    idx.unload_file(1)
    assert counts(idx)[0] == 0 and idx.seq() > 0


def test_host_filter_ignores_url_ports(tmp_path: Path) -> None:
    f = tf.tflow(resp=True)
    f.request.scheme, f.request.host, f.request.port = "http", "127.0.0.1", 8080
    g = tf.tflow(resp=True)
    g.request.scheme, g.request.host, g.request.port = "https", "::1", 8443
    idx = fresh(tmp_path / "f.mitm")
    fill(idx, tmp_path / "f.mitm", [f, g])
    assert idx.select(Filters(host="8080")) == [] and idx.select(Filters(host="8443")) == []
    assert len(idx.select(Filters(host="127.0.0.1"))) == 1
    assert len(idx.select(Filters(host="::1"))) == 1


async def test_opened_files_are_not_changes_for_wait(tmp_path: Path) -> None:
    path = tmp_path / "old.mitm"
    write(path, [http_flow(), http_flow()])
    idx = FlowIndex()
    before = idx.seq()
    idx.install([FileScan(1, "loaded", str(path), scan_file(str(path)))], replace=False)
    assert idx.list(Filters())["total_matching"] == 2
    r = await idx.wait(before, Filters(), 0)
    assert r["rows"] == [] and r["timed_out"]


async def test_list_cursor_comes_from_its_snapshot_and_wait_limit() -> None:
    idx = fresh()
    f = http_flow(status=None)
    idx.on_live(f.id, light_state(f), path=REC, intercepted_since=None)
    assert idx.list(Filters())["seq"] == idx.seq()
    with pytest.raises(ValueError, match="limit"):
        await idx.wait(0, Filters(), 0, limit=0)


def test_scan_malformed_tnetstring_tails_are_treated_as_trailing(tmp_path: Path) -> None:
    import sys

    from mitmproxy.io import tnetstring

    good = http_flow(path="/ok")
    nested = b"0:]"
    for _ in range(sys.getrecursionlimit() + 50):
        nested = f"{len(nested)}:".encode() + nested + b"]"
    with pytest.raises(RecursionError):
        tnetstring.loads(nested)

    for tail in (nested, b"6:0:]0:~}", b"2:\xff\xfe;"):
        p = tmp_path / "bad.mitm"
        write(p, [good])
        good_len = p.stat().st_size
        p.write_bytes(p.read_bytes() + tail)
        scan = scan_file(str(p))
        assert (scan.total, len(scan.records), scan.skipped, scan.trailing) == (1, 1, 0, len(tail))
        assert scan.size == good_len + len(tail)


def test_fid_of_resolves_symlink_without_holding_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import Path as _Path

    real = tmp_path / "real.mitm"
    write(real, [])
    link = tmp_path / "link.mitm"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("symlinks not permitted")
    idx = FlowIndex()

    orig_resolve = _Path.resolve
    resolve_calls = 0

    def checked_resolve(self: _Path, strict: bool = False) -> _Path:
        nonlocal resolve_calls
        resolve_calls += 1
        assert not idx._lock.locked()
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(_Path, "resolve", checked_resolve)
    idx.add_file(1, "capture", str(real))
    assert resolve_calls == 1
    assert idx.fid_of(str(real)) == 1
    assert resolve_calls == 1  # fast path hit without calling resolve()
    assert idx.fid_of(str(link)) == 1
    assert resolve_calls == 2
    assert idx.fid_of(str(tmp_path / "missing.mitm")) is None
    other = tmp_path / "other.mitm"
    write(other, [http_flow()])
    idx.install([FileScan(2, "loaded", str(other), scan_file(str(other)))], replace=False)
    assert idx.fid_of(str(other)) == 2


def test_install_cancel_during_prep_commits_nothing(tmp_path: Path) -> None:
    p1 = tmp_path / "existing.mitm"
    p2 = tmp_path / "incoming.mitm"
    write(p1, [http_flow(path="/keep")])
    write(p2, [http_flow(path="/a"), http_flow(path="/b"), http_flow(path="/c")])
    idx = FlowIndex()
    idx.install([FileScan(1, "loaded", str(p1), scan_file(str(p1)))], replace=False)

    scan2 = scan_file(str(p2))
    cancel = threading.Event()

    class CancelMidIter(list[tuple[int, str, dict[str, Any], str, int, int]]):
        def __iter__(self) -> Any:
            for i, rec in enumerate(super().__iter__()):
                if i == 1:
                    cancel.set()
                yield rec

    scan2.records = CancelMidIter(scan2.records)
    with pytest.raises(Cancelled):
        idx.install([FileScan(2, "loaded", str(p2), scan2)], replace=True, cancel=cancel)
    assert [f["file"] for f in idx.files()] == [1]
    assert [e.ref for e in idx.select(Filters())] == ["1-1"]


async def test_wait_exits_early_when_stop_when_becomes_true() -> None:
    idx = fresh()
    c0 = idx.seq()
    stopped = False

    def stop_proxy() -> None:
        nonlocal stopped
        stopped = True
        idx.wake_waiters()

    t = threading.Timer(0.1, stop_proxy)
    t.start()
    started = asyncio.get_running_loop().time()
    r = await idx.wait(c0, Filters(), 30, stop_when=lambda: stopped)
    t.join()
    assert asyncio.get_running_loop().time() - started < 3
    assert r == {"rows": [], "seq": c0, "timed_out": False, "truncated": False}

    # Final matching changes already recorded before stop_when fires are still returned.
    f = http_flow(status=None)
    idx.on_live(f.id, light_state(f), path=REC, intercepted_since=None)
    r2 = await idx.wait(c0, Filters(), 30, stop_when=lambda: True)
    assert ids(r2) == [1] and r2["timed_out"] is False


async def test_wait_warns_when_after_seq_is_ahead_of_server() -> None:
    idx = fresh()
    f = http_flow(status=None)
    idx.on_live(f.id, light_state(f), path=REC, intercepted_since=None)
    cur = idx.seq()
    assert cur < 999

    r = await idx.wait(999, Filters(), 0)
    assert r["rows"] == [] and r["seq"] == cur and r["timed_out"] is True
    assert "after_seq=999" in r["notice"]
    assert f"reset to seq={cur}" in r["notice"]
    assert "flows_list" in r["notice"]

    # When new flows arrive after reset (and truncate), both notices are preserved cleanly.
    waiter = asyncio.create_task(idx.wait(999, Filters(), 5, limit=1))
    await asyncio.sleep(0)  # let wait() register its waiter and suspend before feeding both flows
    for _ in range(2):
        nf = http_flow(status=None)
        idx.on_live(nf.id, light_state(nf), path=REC, intercepted_since=None)
    r2 = await waiter
    assert len(r2["rows"]) == 1 and r2["truncated"] is True and r2["timed_out"] is False
    assert "after_seq=999" in r2["notice"] and "truncated:" in r2["notice"]


def test_install_replace_validates_before_reset(tmp_path: Path) -> None:
    p1 = tmp_path / "existing.mitm"
    p2 = tmp_path / "a.mitm"
    p3 = tmp_path / "b.mitm"
    write(p1, [http_flow(path="/keep")])
    write(p2, [http_flow(path="/a")])
    write(p3, [http_flow(path="/b")])
    idx = FlowIndex()
    idx.install([FileScan(1, "loaded", str(p1), scan_file(str(p1)))], replace=False)

    # Duplicate resolved path within replace=True batch must not wipe the existing index.
    dup_path = [
        FileScan(1, "loaded", str(p2), scan_file(str(p2))),
        FileScan(2, "loaded", str(p2.parent / "." / p2.name), scan_file(str(p2))),
    ]
    with pytest.raises(ValueError, match="already registered"):
        idx.install(dup_path, replace=True)
    assert [f["file"] for f in idx.files()] == [1]
    assert idx.get("1-1").meta["url"] == "https://a.com/keep"

    # Duplicate fid within replace=True batch must also leave the existing index untouched.
    dup_fid = [
        FileScan(2, "loaded", str(p2), scan_file(str(p2))),
        FileScan(2, "loaded", str(p3), scan_file(str(p3))),
    ]
    with pytest.raises(ValueError, match="already registered"):
        idx.install(dup_fid, replace=True)
    assert [f["file"] for f in idx.files()] == [1]
    assert idx.get("1-1").meta["url"] == "https://a.com/keep"

    # Duplicate path within replace=False batch must also be all-or-nothing.
    with pytest.raises(ValueError, match="already registered"):
        idx.install(
            [
                FileScan(2, "loaded", str(p2), scan_file(str(p2))),
                FileScan(3, "loaded", str(p2), scan_file(str(p2))),
            ],
            replace=False,
        )
    assert [f["file"] for f in idx.files()] == [1]


def test_host_filter_matches_portless_and_ipv6_servers() -> None:
    from mitmproxy_mcp.index import Scan

    records = [
        (1, "u1", {"type": "tcp", "server": "example.com"}, "complete", 0, 1),
        (2, "u2", {"type": "tcp", "server": "[::1]:8080"}, "complete", 1, 1),
        (3, "u3", {"type": "tcp", "server": "::1"}, "complete", 2, 1),
    ]
    idx = FlowIndex()
    idx.install([FileScan(1, "loaded", "/x", Scan(records, 3, 0, 0, 3, 0))], replace=False)
    assert [e.ref for e in idx.select(Filters(host="example.com"))] == ["1-1"]
    assert [e.ref for e in idx.select(Filters(host="::1"))] == ["1-2", "1-3"]
    assert idx.select(Filters(host="8080")) == []


def test_load_state_wraps_corrupt_tnetstring_as_value_error(tmp_path: Path) -> None:
    from mitmproxy_mcp.contracts import Entry

    p = tmp_path / "corrupt.mitm"
    p.write_bytes(b"6:0:]0:~}")  # unhashable list key -> tnetstring raises TypeError
    idx = FlowIndex()
    entry = Entry(
        id=1,
        ref="1-1",
        uuid="u1",
        file=1,
        path=str(p),
        offset=0,
        length=9,
        meta={"id": "1-1", "file": 1, "state": "complete", "type": "http"},
        live=False,
    )
    with pytest.raises(ValueError, match="cannot read flow 1-1"):
        idx.load_state(entry)


def test_host_filter_ignores_url_query_fragment_and_userinfo() -> None:
    from mitmproxy_mcp.index import Scan

    records = [
        (
            1,
            "u1",
            {
                "type": "http",
                "url": "http://user:pass@example.com:8080?secret=needle#frag",
                "server": "1.2.3.4:8080",
            },
            "complete",
            0,
            1,
        ),
    ]
    idx = FlowIndex()
    idx.install([FileScan(1, "loaded", "/x", Scan(records, 1, 0, 0, 1, 0))], replace=False)
    assert [e.ref for e in idx.select(Filters(host="example.com"))] == ["1-1"]
    assert idx.select(Filters(host="needle")) == []
    assert idx.select(Filters(host="frag")) == []
    assert idx.select(Filters(host="pass")) == []
