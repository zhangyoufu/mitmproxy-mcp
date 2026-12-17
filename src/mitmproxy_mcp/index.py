"""In-memory metadata index over flows (live and on disk).

Every flow has an agent-facing id "<fid>-<n>" (the n-th record of file fid: derived from the file alone,
so it is the same after a restart or a re-scan) or, while it is only in memory, "<fid>-live-<n>". A live
id stays an alias of the written id until the server exits. Internally an integer insertion sequence
(Entry.id) is the sort key, the "newest first" order and the list/grep cursor.

Thread model: IndexSink methods are called from the proxy thread, queries from the main asyncio
thread or worker threads. A single lock guards all mutable state; entries and their meta dicts
are never mutated after creation (updates replace the entry), so filtering and summarising work
on snapshots outside the lock. File IO (scan_file, load_state, read_raw) never holds the lock.
"""

import asyncio
import contextlib
import operator
import os
import re
import threading
from bisect import bisect_left
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit
lazy import builtins

import re2
from mitmproxy.io import compat, tnetstring
from mitmproxy.net.http.url import parse_authority

from .contracts import Cancelled, Entry, Filters, FlowState, NotFound
from .meta import extract_meta, row_line, status_of
from .parts import OUTPUT_BUDGET

Predicate = Callable[[Entry], bool]
EntryList = list[Entry]  # alias: the FlowIndex.list method shadows the builtin in class scope
_HTTP_TYPES = ("http", "websocket")
_REF = re.compile(r"([0-9]{1,9})-(live-)?([0-9]{1,12})")


@dataclass
class Scan:
    """The records of one flows file, read without keeping bodies."""

    records: list[
        tuple[int, str, dict[str, Any], str, int, int]
    ]  # (position, uuid, meta, status, offset, length)
    total: int  # record positions in the file, valid or not: the last position handed out
    skipped: int  # records that are not valid flows (they keep their position)
    trailing: int  # bytes after the last complete record (a torn tail)
    size: int  # of the file when it was scanned
    mtime_ns: int


@dataclass
class FileScan:
    """One file to install: scan is None when the file is missing or unreadable."""

    fid: int
    kind: str  # "capture" | "loaded"
    path: str
    scan: Scan | None
    unreadable: bool = False


@dataclass
class _File:
    fid: int
    kind: str
    path: str  # resolved
    records: int = 0  # record positions used in the file
    live_seq: int = 0  # live ids handed out for this file
    missing: bool = False
    unreadable: bool = False


def _compile_regex(pattern: str) -> Any:
    opts = re2.Options()
    opts.log_errors = False
    try:
        return re2.compile(pattern, opts)
    except re2.error as exc:
        msg = exc.args[0] if exc.args else exc
        msg = msg.decode("utf-8", "replace") if isinstance(msg, bytes) else msg
        raise ValueError(f"invalid url_regex (RE2 syntax, no lookaround/backrefs): {msg}") from exc


def _authority_host(authority: str) -> str:
    """Host part of host[:port] / [v6][:port]: ports must not match the host filter."""
    try:
        return parse_authority(authority, check=False)[0] if authority else ""
    except ValueError:
        return authority


def _url_host(url: str) -> str:
    """Host part of a URL (ignoring userinfo, port, query, and fragment)."""
    if not url or "://" not in url:
        return ""
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def build_predicate(f: Filters) -> Predicate:
    """Compile Filters into a predicate. Raises ValueError on bad filters.

    A filter that does not apply to a flow type (e.g. method on dns) excludes that type. An id matches
    the flow's current id and, once it is written, the live id it had before.
    """
    ids = set(f.ids) if f.ids is not None else None
    types = set(f.type) if f.type is not None else None
    states = set(f.state) if f.state is not None else None
    host = f.host.casefold() if f.host else None
    methods = {m.upper() for m in f.method} if f.method is not None else None
    rx = _compile_regex(f.url_regex) if f.url_regex else None
    ctype = f.content_type.casefold() if f.content_type else None

    def match(e: Entry) -> bool:
        m = e.meta
        t = m.get("type")
        if ids is not None and e.ref not in ids and e.live_ref not in ids:
            return False
        if f.file is not None and e.file != f.file:
            return False
        if types is not None and t not in types:
            return False
        if states is not None and m.get("state") not in states:
            return False
        if f.since is not None and (m.get("started") is None or m["started"] < f.since):
            return False
        if f.until is not None and (m.get("started") is None or m["started"] > f.until):
            return False
        if host is not None:
            if t == "dns":
                hay = m.get("qname", "")
            else:  # the destination, the TLS SNI and the URL host (Host header in transparent modes)
                url_host = _url_host(m.get("url", ""))
                server_host = _authority_host(m.get("server", ""))
                hay = f"{server_host} {m.get('sni', '')} {url_host}"
            if host not in hay.casefold():
                return False
        if methods is not None and (t not in _HTTP_TYPES or m.get("method", "").upper() not in methods):
            return False
        if rx is not None and (t not in _HTTP_TYPES or not rx.search(m.get("url", ""))):
            return False
        if f.status_min is not None or f.status_max is not None:
            status = m.get("status")
            if t not in _HTTP_TYPES or status is None:
                return False
            if f.status_min is not None and status < f.status_min:
                return False
            if f.status_max is not None and status > f.status_max:
                return False
        if ctype is not None:
            hay = f"{m.get('req_type', '')}\n{m.get('resp_type', '')}".casefold()
            if t not in _HTTP_TYPES or ctype not in hay:
                return False
        return True

    return match


def _migrate(raw: Any) -> FlowState:
    return cast("FlowState", compat.migrate_flow(raw))


def _row(e: Entry) -> dict[str, Any]:
    return dict(e.meta)


def _budgeted(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The leading rows whose lines (what the result shows) fit in the output budget (at least one)."""
    used = 0
    for n, row in enumerate(rows):
        used += len(row_line(row)) + 1
        if n and used > OUTPUT_BUDGET:
            return rows[:n]
    return rows


class FlowIndex:
    """Thread-safe metadata index; implements contracts.IndexSink."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[int, Entry] = {}
        self._ids: list[int] = []  # ascending internal ids (insertion sequence) of current entries
        self._by_ref: dict[
            str, int
        ] = {}  # agent-facing id (and the live alias of a written flow) -> internal id
        self._live: dict[str, int] = {}  # uuid -> internal id of live entries
        self._changed: OrderedDict[int, int] = OrderedDict()  # internal id -> version, ascending by version
        self._next_id = 1
        self._version = 0
        self._files: dict[int, _File] = {}
        self._by_path: dict[str, int] = {}  # raw or resolved path -> fid
        self._waiters: set[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = set()

    # ---- files -------------------------------------------------------------------------

    def _add_file(self, fid: int, kind: str, path: str, resolved: str) -> _File:
        """Register a file. Caller holds the lock."""
        if fid in self._files:
            raise ValueError(f"file {fid} is already registered")
        if (other := self._by_path.get(resolved)) is not None:
            raise ValueError(f"{resolved} is already registered as file {other}")
        rec = self._files[fid] = _File(fid, kind, resolved)
        self._by_path[resolved] = fid
        self._by_path[path] = fid
        return rec

    def add_file(self, fid: int, kind: str, path: str) -> None:
        """Register a file without reading it: the capture the proxy is about to write."""
        resolved = str(Path(path).resolve())
        with self._lock:
            self._add_file(fid, kind, path, resolved)

    def fid_of(self, path: str) -> int | None:
        """The id of the registered file at this path, if any."""
        with self._lock:
            fid = self._by_path.get(path)
        if fid is not None:
            return fid
        resolved = str(Path(path).resolve())
        with self._lock:
            return self._by_path.get(resolved)

    def _file_for(self, path: str) -> _File:
        fid = self._by_path.get(path)
        if fid is None:
            fid = self._by_path.get(str(Path(path).resolve()))
        if fid is None:
            raise ValueError(f"{path} is not a file of this workspace")
        return self._files[fid]

    def _reset(self) -> None:
        self._entries.clear()
        self._ids = []
        self._by_ref.clear()
        self._live.clear()
        self._changed.clear()
        self._files.clear()
        self._by_path.clear()
        self._version += 1

    def install(
        self, items: builtins.list[FileScan], *, replace: bool, cancel: threading.Event | None = None
    ) -> None:
        """Add the scanned files and their records (kind loaded/capture); `replace` first forgets
        everything (opening a workspace). Nothing is installed if `cancel` is set. Loaded records are
        not changes for flows_wait."""
        if cancel is not None and cancel.is_set():
            raise Cancelled
        prepared: builtins.list[
            tuple[FileScan, str, builtins.list[tuple[str, str, dict[str, Any], int, int]]]
        ] = []
        for item in items:
            if cancel is not None and cancel.is_set():
                raise Cancelled
            resolved = str(Path(item.path).resolve())
            records: builtins.list[tuple[str, str, dict[str, Any], int, int]] = []
            if item.scan is not None:
                fid = item.fid
                for pos, uuid, meta, status, offset, length in item.scan.records:
                    if cancel is not None and cancel.is_set():
                        raise Cancelled
                    ref = f"{fid}-{pos}"
                    records.append(
                        (ref, uuid, {"id": ref, "file": fid, "state": status, **meta}, offset, length)
                    )
            prepared.append((item, resolved, records))
        with self._lock:
            if cancel is not None and cancel.is_set():
                raise Cancelled
            seen_fids: set[int] = set() if replace else set(self._files)
            seen_paths: set[str] = set() if replace else set(self._by_path)
            for item, resolved, _ in prepared:  # validate first: all or nothing
                if item.fid in seen_fids:
                    raise ValueError(f"file {item.fid} is already registered")
                if resolved in seen_paths:
                    raise ValueError(f"{resolved} is already registered")
                seen_fids.add(item.fid)
                seen_paths.add(resolved)
            if replace:
                self._reset()
            for item, resolved, records in prepared:
                rec = self._add_file(item.fid, item.kind, item.path, resolved)
                if item.scan is None:
                    if item.unreadable:
                        rec.unreadable = True
                    else:
                        rec.missing = True
                    continue
                rec.records = item.scan.total
                for ref, uuid, full_meta, offset, length in records:
                    entry = Entry(
                        id=self._next_id,
                        ref=ref,
                        uuid=uuid,
                        file=item.fid,
                        path=rec.path,
                        offset=offset,
                        length=length,
                        meta=full_meta,
                        live=False,
                    )
                    self._store(entry, new=True)
            self._version += 1
        self._notify()

    def unload_file(self, fid: int) -> int:
        """Forget a file and all of its entries (the file is untouched). Returns how many entries
        were removed. Raises NotFound for an unknown file."""
        with self._lock:
            if fid not in self._files:
                raise NotFound(self._unknown_file(fid))
            # One pass per structure (removing ids one by one from the sorted list is O(N^2)).
            ids = {i for i in self._ids if self._entries[i].file == fid}
            self._ids = [i for i in self._ids if i not in ids]
            for eid in ids:
                entry = self._entries.pop(eid)
                self._forget(entry)
            self._changed = OrderedDict((i, v) for i, v in self._changed.items() if i not in ids)
            rec = self._files.pop(fid)
            for path in [p for p, n in self._by_path.items() if n == rec.fid]:
                del self._by_path[path]
            self._version += 1
        self._notify()
        return len(ids)

    def _unknown_file(self, fid: int) -> str:
        known = ", ".join(str(f) for f in self._files) or "none (open a workspace with workspace_open(label))"
        return f"no file {fid} in this workspace (files: {known}); file_list shows them"

    def _bump(self, eid: int) -> None:
        self._version += 1
        self._changed[eid] = self._version
        self._changed.move_to_end(eid)

    def _notify(self) -> None:
        """Wake waiters; call after releasing the lock."""
        with self._lock:
            waiters = list(self._waiters)
        for loop, ev in waiters:
            with contextlib.suppress(RuntimeError):  # loop closed
                loop.call_soon_threadsafe(ev.set)

    def wake_waiters(self) -> None:
        """Wake any pending wait() calls (e.g. after a proxy state change)."""
        self._notify()

    def seq(self) -> int:
        """The current change sequence number."""
        with self._lock:
            return self._version

    # ---- IndexSink -------------------------------------------------------------------------

    @staticmethod
    def _entry(
        eid: int,
        ref: str,
        uuid: str,
        kw: dict[str, Any],
        meta: dict[str, Any],
        status: str,
        live: bool,
        offset: int | None = None,
        length: int | None = None,
        live_ref: str | None = None,
    ) -> Entry:
        meta = {"id": ref, "file": kw["file"], "state": status, **meta}
        return Entry(
            id=eid,
            ref=ref,
            uuid=uuid,
            file=kw["file"],
            path=kw["path"],
            offset=offset,
            length=length,
            meta=meta,
            live=live,
            intercepted_since=kw["intercepted_since"],
            live_ref=live_ref,
        )

    def _store(self, entry: Entry, *, new: bool, track: bool = False) -> None:
        """Insert or replace an entry. Lock held. `track`: a change for flows_wait."""
        eid = entry.id
        if new:
            self._next_id = max(self._next_id, eid + 1)
            self._ids.append(eid)
        self._entries[eid] = entry
        self._by_ref[entry.ref] = eid
        if entry.live_ref is not None:
            self._by_ref[entry.live_ref] = eid
        if track:
            self._bump(eid)

    def _forget(self, entry: Entry) -> None:
        """Drop the lookups of a removed entry. Lock held."""
        if self._live.get(entry.uuid) == entry.id:  # a written entry may share the uuid of a live one
            del self._live[entry.uuid]
        self._by_ref.pop(entry.ref, None)
        if entry.live_ref is not None:
            self._by_ref.pop(entry.live_ref, None)

    def on_live(self, uuid: str, state: FlowState, *, path: str, intercepted_since: float | None) -> None:
        meta = extract_meta(state)
        with self._lock:
            rec = self._file_for(path)
            kw = {"file": rec.fid, "path": None, "intercepted_since": intercepted_since}
            status = status_of(state, live=True, intercepted=intercepted_since is not None)
            # Only a live entry is updated: a written flow with this uuid is a different flow object (the
            # recorder ignores written objects), e.g. one replayed from a file by client_replay.
            existing = self._entries.get(self._live.get(uuid, 0))
            if existing is None:
                rec.live_seq += 1
                entry = self._entry(
                    self._next_id, f"{rec.fid}-live-{rec.live_seq}", uuid, kw, meta, status, True
                )
            else:
                entry = self._entry(existing.id, existing.ref, uuid, kw, meta, status, True)
                if existing == entry:
                    return
            self._store(entry, new=existing is None, track=True)
            self._live[uuid] = entry.id
        self._notify()

    def on_written(self, uuid: str, state: FlowState, *, path: str, offset: int, length: int) -> None:
        meta = extract_meta(state)
        with self._lock:
            rec = self._file_for(path)
            rec.records += 1
            ref = f"{rec.fid}-{rec.records}"
            kw = {"file": rec.fid, "path": rec.path, "intercepted_since": None}
            status = status_of(state, live=False, intercepted=False)
            existing = self._entries.get(self._live.get(uuid, 0))
            if existing is not None:  # the live entry becomes this record; its live id stays an alias
                entry = self._entry(
                    existing.id, ref, uuid, kw, meta, status, False, offset, length, existing.ref
                )
            else:
                entry = self._entry(self._next_id, ref, uuid, kw, meta, status, False, offset, length)
            self._store(entry, new=existing is None, track=True)
            self._live.pop(uuid, None)
        self._notify()

    def _remove(self, eid: int) -> None:
        entry = self._entries.pop(eid)
        self._ids.pop(bisect_left(self._ids, eid))
        self._changed.pop(eid, None)
        self._forget(entry)

    def on_gone(self, uuid: str) -> None:
        """A live flow vanished unwritten: the entry is removed entirely (its id is not reused)."""
        with self._lock:
            eid = self._live.get(uuid)
            if eid is None:
                return
            self._remove(eid)
            self._version += 1
        self._notify()

    def drop_live(self) -> int:
        """Remove every live entry (e.g. after the proxy stopped). Returns how many."""
        with self._lock:
            ids = list(self._live.values())
            for eid in ids:
                self._remove(eid)
            if ids:
                self._version += 1
        if ids:
            self._notify()
        return len(ids)

    # ---- queries ---------------------------------------------------------------------------

    def _snapshot(self) -> EntryList:
        return self._versioned_snapshot()[0]

    def _versioned_snapshot(self) -> tuple[EntryList, int]:
        with self._lock:
            return [self._entries[i] for i in self._ids], self._version

    def list(self, filters: Filters, *, cursor: int | None = None, limit: int = 50) -> dict[str, Any]:
        """Page of matching flows, newest first: internal ids below `cursor` (the previous page's
        next_cursor). total_matching ignores the cursor; remaining counts older matches beyond this
        page. `seq` is the change sequence number of the snapshot the page was taken from
        (flows_wait(after_seq=seq) misses nothing that happened after it)."""
        if limit < 1:
            raise ValueError("limit must be >= 1")
        match = build_predicate(filters)
        snapshot, seq = self._versioned_snapshot()
        matches = [e for e in snapshot if match(e)]  # ascending by internal id
        hi = bisect_left([e.id for e in matches], cursor) if cursor is not None else len(matches)
        page = matches[:hi][::-1][:limit]
        rows = _budgeted([_row(e) for e in page])
        reason = "size_limit" if len(rows) < len(page) else "page_limit"
        page = page[: len(rows)]
        remaining = hi - len(page)
        truncated = remaining > 0
        result: dict[str, Any] = {
            "rows": rows,
            "total_matching": len(matches),
            "truncated": truncated,
            "remaining": remaining,
            "next_cursor": page[-1].id if truncated else None,
            "seq": seq,
        }
        if truncated:
            result["reason"] = reason
            result["notice"] = (
                f"[truncated: {len(page)} of {len(matches)} matching flows ({remaining} older; {reason}); "
                f"continue with cursor={page[-1].id}]"
            )
        return result

    def get(self, ref: str) -> Entry:
        """The flow with this id (a live id keeps working for the flow it became)."""
        with self._lock:
            eid = self._by_ref.get(ref)
            entry = self._entries.get(eid) if eid is not None else None
            if entry is None:
                raise NotFound(self._unknown_ref(ref))
            return entry

    def _unknown_ref(self, ref: str) -> str:
        m = _REF.fullmatch(ref)
        if m is None:
            return f"{ref!r} is not a flow id; ids look like '4-17' or '4-live-3' (see flows_list)"
        fid, live, n = int(m[1]), m[2] is not None, int(m[3])
        rec = self._files.get(fid)
        if rec is None:
            return f"no flow {ref!r}: {self._unknown_file(fid)}"
        if live:
            return (
                f"no flow {ref!r}: live ids are valid only in the server process that assigned them, while "
                f"the flow is in memory; once written the flow is '{fid}-<n>' (the live id resolves to it "
                "until the server exits). It may also have been lost unwritten (proxy stop/crash). "
                f"Find it with flows_list(file={fid}, ...)"
            )
        if n > rec.records:
            return (
                f"no flow {ref!r}: file {fid} has {rec.records} records; "
                f"use flows_list(file={fid}) to find ids"
            )
        return f"no flow {ref!r}: record {n} of file {fid} is not a valid flow (skipped when scanning)"

    def by_seq(self, eid: int) -> Entry | None:
        """The current state of an entry by its internal id (None once it is gone)."""
        with self._lock:
            return self._entries.get(eid)

    def select(self, filters: Filters) -> EntryList:
        """Matching entries, ascending by internal id (oldest first)."""
        match = build_predicate(filters)
        return [e for e in self._snapshot() if match(e)]

    def load_state(self, entry: Entry) -> FlowState:
        """Read the full state from disk. Live entries have no record: use the runtime."""
        if entry.live or entry.path is None or entry.offset is None:
            raise ValueError(f"flow {entry.ref} is live; fetch its state from the proxy runtime")
        with open(entry.path, "rb") as fh:
            fh.seek(entry.offset)
            try:
                return _migrate(tnetstring.load(fh))
            except (ValueError, IndexError, TypeError, RecursionError) as exc:
                raise ValueError(f"cannot read flow {entry.ref} from {entry.path}: {exc}") from None

    def read_raw(self, entry: Entry) -> bytes:
        """Exact record bytes as stored in the file (for flows_export)."""
        if entry.live or entry.path is None or entry.offset is None or entry.length is None:
            raise ValueError(f"flow {entry.ref} is live and has no file record")
        with open(entry.path, "rb") as fh:
            fh.seek(entry.offset)
            data = fh.read(entry.length)
        if len(data) != entry.length:
            raise ValueError(f"record of flow {entry.ref} is incomplete in {entry.path}")
        return data

    # ---- long polling ----------------------------------------------------------------------

    def _changes_since(self, seq: int) -> tuple[builtins.list[tuple[int, Entry]], int]:
        """(version, entry) pairs with version > seq ascending, plus the current version."""
        with self._lock:
            out: list[tuple[int, Entry]] = []
            for eid, ver in reversed(self._changed.items()):
                if ver <= seq:
                    break
                out.append((ver, self._entries[eid]))
            out.reverse()
            return out, self._version

    async def wait(
        self,
        after_seq: int,
        filters: Filters,
        timeout: float,  # ruff: ignore[async-function-with-timeout]
        limit: int = 50,
        stop_when: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Long-poll for matching changes after ``after_seq``. Rows are ordered by change sequence
        number; if more than ``limit`` match, ``truncated`` is set and the returned seq resumes after
        the last returned row. If ``stop_when`` returns True and no matching changes remain, wait
        exits early with ``timed_out=False``."""
        if limit < 1:
            raise ValueError("limit must be >= 1")
        match = build_predicate(filters)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(timeout, 0.0)
        scanned = after_seq
        reset_notice: str | None = None

        def finish(result: dict[str, Any]) -> dict[str, Any]:
            if reset_notice is not None:
                existing = result.get("notice")
                result["notice"] = f"{reset_notice} {existing}" if existing else reset_notice
            return result

        while True:
            ev = asyncio.Event()
            key = (loop, ev)
            with self._lock:
                self._waiters.add(key)
            try:
                changes, version = self._changes_since(scanned)
                if reset_notice is None and scanned > version:
                    reset_notice = (
                        f"[note: after_seq={after_seq} is ahead of current seq={version} "
                        f"(server restarted?); reset to seq={version}, use flows_list for earlier flows]"
                    )
                hits = [(v, e) for v, e in changes if match(e)]
                if hits:
                    page = hits[:limit]
                    rows = _budgeted([_row(e) for _, e in page])
                    reason = "size_limit" if len(rows) < len(page) else "page_limit"
                    page = page[: len(rows)]
                    more = len(hits) > len(page)
                    result: dict[str, Any] = {
                        "rows": rows,
                        "seq": page[-1][0] if more else version,
                        "timed_out": False,
                        "truncated": more,
                    }
                    if more:
                        result["reason"] = reason
                        result["notice"] = (
                            f"[truncated: {len(page)} of {len(hits)} changes; call again with "
                            f"after_seq={result['seq']} for the rest]"
                        )
                    return finish(result)
                scanned = version
                if stop_when is not None and stop_when():
                    return finish({"rows": [], "seq": scanned, "timed_out": False, "truncated": False})
                remaining = deadline - loop.time()
                if remaining <= 0:
                    return finish({"rows": [], "seq": scanned, "timed_out": True, "truncated": False})
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(ev.wait(), remaining)
            finally:
                with self._lock:
                    self._waiters.discard(key)

    # ---- status ----------------------------------------------------------------------------

    def intercepted(self) -> builtins.list[tuple[str, float]]:
        """(id, held since in time.monotonic()) of the flows a script holds now, oldest first."""
        with self._lock:
            held = [
                (e.ref, e.intercepted_since or 0.0)
                for e in (self._entries[i] for i in self._live.values())
                if e.meta.get("state") == "intercepted"
            ]
        held.sort(key=operator.itemgetter(1))
        return held

    def attention(self) -> dict[str, Any] | None:
        held = self.intercepted()
        if not held:
            return None
        return {"intercepted": len(held), "oldest_since": held[0][1]}

    def files(self) -> builtins.list[dict[str, Any]]:
        """Registered files in fid order: file, kind, path, number of flows and of live flows
        (missing=true if the file was not found when the workspace was opened)."""
        with self._lock:
            counts = {n: [0, 0] for n in self._files}
            for e in self._entries.values():
                if (c := counts.get(e.file)) is not None:
                    c[0] += 1
                    c[1] += e.live
            rows = []
            for fid in sorted(self._files):
                rec = self._files[fid]
                row: dict[str, Any] = {
                    "file": fid,
                    "kind": rec.kind,
                    "path": rec.path,
                    "flows": counts[fid][0],
                    "live": counts[fid][1],
                }
                if rec.missing:
                    row["missing"] = True
                if rec.unreadable:
                    row["unreadable"] = True
                rows.append(row)
            return rows


def scan_file(path: str, cancel: threading.Event | None = None) -> Scan:
    """Read a .mitm file (read-only; raises FileNotFoundError if absent). Blocking: run in a worker
    thread. Only metadata is kept so bodies of a large file are never held in memory.

    Every complete record takes the next position (1-based), valid or not, so a record's position
    depends on the file alone. A truncated or garbled tail cannot be resynchronised and is ignored."""
    records: list[tuple[int, str, dict[str, Any], str, int, int]] = []
    skipped = pos = 0
    with open(path, "rb", buffering=1 << 20) as buf:  # sequential scan; tell() stays exact
        st = os.fstat(buf.fileno())
        size = st.st_size
        offset = 0
        while offset < size:
            if cancel is not None and cancel.is_set():
                raise Cancelled
            try:
                raw = tnetstring.load(buf)
            except ValueError, IndexError, TypeError, RecursionError:
                break  # truncated, malformed or deeply nested garbage
            end = buf.tell()
            pos += 1
            try:
                state = _migrate(raw)
                uuid = str(state["id"])
                meta = extract_meta(state)
                status = status_of(state, live=False, intercepted=False)
            except Exception:
                skipped += 1
            else:
                records.append((pos, uuid, meta, status, offset, end - offset))
            offset = end
    return Scan(records, pos, skipped, size - offset, size, st.st_mtime_ns)


__all__ = ["FileScan", "FlowIndex", "Scan", "build_predicate", "scan_file"]
