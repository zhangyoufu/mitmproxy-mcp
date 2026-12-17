"""Workspaces: a named directory of flows files with stable file ids.

    <data dir>/workspaces/<label>/        0700
        workspace.json                    the file set and the next file id (rewritten only when it changes)
        workspace.lock                    flock'ed (with our pid inside) while a server has the workspace open
        captures/<fid>-<YYYYmmdd-HHMMSS>.mitm   0600, one per proxy_start (+ the proxy log as .log)

A file id (fid) is never reused, so "<fid>-<n>" flow ids keep their meaning across restarts. The file
set is the only state stored here; flow positions come from the files themselves (see index.py).
"""

import contextlib
import json
import os
import secrets
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
lazy import threading

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from mitmproxy_mcp import recordings
from mitmproxy_mcp.index import FileScan, scan_file

VERSION = 1
CAPTURES = "captures"
_O_BINARY = getattr(os, "O_BINARY", 0)
_WIN_LOCK_OFFSET = 64


def _acquire_lock(fd: int, label: str) -> None:
    if sys.platform == "win32":
        os.lseek(fd, _WIN_LOCK_OFFSET, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                holder = os.read(fd, _WIN_LOCK_OFFSET).decode("ascii", "replace").strip() or "unknown"
            except OSError:
                holder = "unknown"
            raise WorkspaceError(
                f"workspace {label!r} is open in another server process (pid {holder}); "
                "stop that process or use another label."
            ) from None
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, f"{os.getpid()}\n".encode().ljust(_WIN_LOCK_OFFSET, b" "))
        except BaseException:
            _release_lock(fd)
            raise
    else:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            holder = os.pread(fd, 32, 0).decode("ascii", "replace").strip() or "unknown"
            raise WorkspaceError(
                f"workspace {label!r} is open in another server process (pid {holder}); "
                "stop that process or use another label."
            ) from None
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode())


def _release_lock(fd: int) -> None:
    if sys.platform == "win32":
        with contextlib.suppress(OSError):
            os.lseek(fd, _WIN_LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


class WorkspaceError(ValueError):
    """A workspace problem reported to the agent (busy, unreadable, ...)."""


@dataclass
class FileRecord:
    kind: str  # "capture" | "loaded"
    path: str  # captures: relative to the workspace directory; loaded: absolute
    added: float
    size: int | None = None  # loaded files: as last scanned
    mtime_ns: int | None = None

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind, "path": self.path, "added": self.added}
        if self.size is not None:
            out["size"] = self.size
        if self.mtime_ns is not None:
            out["mtime_ns"] = self.mtime_ns
        return out


@dataclass
class Workspace:
    label: str
    path: Path
    created: bool
    files: dict[int, FileRecord] = field(default_factory=dict)
    next_file_id: int = 1
    _lock_fd: int | None = None

    # ---- open / close ----------------------------------------------------------------------

    @classmethod
    def open(cls, label: str) -> Workspace:
        """Create or open <data dir>/workspaces/<label> and lock it. Raises WorkspaceError if another
        server process has it open or workspace.json is unusable (it is never overwritten then)."""
        root = recordings.workspaces_dir()
        path = root / label
        # Parents are created 0700 but existing (possibly user-chosen) directories are left alone.
        root.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        root.mkdir(exist_ok=True, mode=0o700)
        path.mkdir(exist_ok=True, mode=0o700)
        (path / CAPTURES).mkdir(exist_ok=True, mode=0o700)
        fd = os.open(path / "workspace.lock", os.O_RDWR | os.O_CREAT | _O_BINARY, 0o600)
        locked = False
        try:
            _acquire_lock(fd, label)
            locked = True
            ws = cls(label, path, created=False, _lock_fd=fd)
            ws._load()
        except BaseException:
            if locked:
                _release_lock(fd)
            os.close(fd)
            raise
        return ws

    def close(self) -> None:
        """Release the lock (idempotent)."""
        fd, self._lock_fd = self._lock_fd, None
        if fd is not None:
            _release_lock(fd)
            os.close(fd)

    # ---- workspace.json --------------------------------------------------------------------

    @property
    def _json(self) -> Path:
        return self.path / "workspace.json"

    def _load(self) -> None:
        try:
            raw = self._json.read_text(encoding="utf-8")
        except FileNotFoundError:
            self.created = True
            self.save()
            return
        try:
            doc = json.loads(raw)
            if doc["version"] != VERSION:
                raise WorkspaceError(f"{self._json} has unsupported version {doc['version']!r}")
            self.next_file_id = int(doc["next_file_id"])
            self.files = {
                int(fid): FileRecord(
                    kind=f["kind"],
                    path=f["path"],
                    added=f["added"],
                    size=f.get("size"),
                    mtime_ns=f.get("mtime_ns"),
                )
                for fid, f in doc["files"].items()
            }
        except WorkspaceError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise WorkspaceError(
                f"cannot read {self._json} ({type(exc).__name__}: {exc}); fix or remove it"
            ) from None
        self.files = dict(sorted(self.files.items()))
        if self.files and self.next_file_id <= max(self.files):
            raise WorkspaceError(
                f"{self._json} is inconsistent: next_file_id {self.next_file_id} is already used"
            )

    def save(self) -> None:
        """Atomically replace workspace.json (tmp file in the same directory, 0600, fsync, rename)."""
        doc = {
            "version": VERSION,
            "next_file_id": self.next_file_id,
            "files": {str(fid): f.to_json() for fid, f in sorted(self.files.items())},
        }
        data = json.dumps(doc, ensure_ascii=False, indent=1).encode()
        tmp = self.path / f".workspace.json.{secrets.token_hex(4)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._json)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        with contextlib.suppress(OSError):  # make the rename durable
            dfd = os.open(self.path, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)

    # ---- the file set ----------------------------------------------------------------------

    def abs_path(self, fid: int) -> Path:
        rec = self.files[fid]
        return self.path / rec.path if rec.kind == "capture" else Path(rec.path)

    def new_capture(self, now: float | None = None) -> tuple[int, Path]:
        """Allocate a file id and create the empty captures/<fid>-<ts>.mitm (O_EXCL, 0600); the file set
        is saved before this returns. The id is not reused even if the capture is discarded."""
        fid = self.next_file_id
        rel = f"{CAPTURES}/{fid}-{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}.mitm"
        target = self.path / rel
        os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600))
        self.next_file_id = fid + 1
        self.files[fid] = FileRecord("capture", rel, time.time())
        try:
            self.save()
        except BaseException:
            del self.files[fid]
            with contextlib.suppress(OSError):
                target.unlink()
            raise
        return fid, target

    def discard_capture(self, fid: int) -> bool:
        """Remove a capture that never recorded anything (failed start), with its log, and its entry.
        False (and nothing changed) if it holds data. The id stays used."""
        target = self.abs_path(fid)
        with contextlib.suppress(OSError):
            if target.stat().st_size:
                return False
        target.unlink(missing_ok=True)
        recordings.log_path(target).unlink(missing_ok=True)
        self.remove(fid)
        return True

    def add_loaded(self, path: str, size: int, mtime_ns: int) -> int:
        fid = self.next_file_id
        self.next_file_id = fid + 1
        self.files[fid] = FileRecord("loaded", path, time.time(), size, mtime_ns)
        try:
            self.save()
        except BaseException:
            del self.files[fid]
            raise
        return fid

    def remove(self, fid: int) -> None:
        rec = self.files.pop(fid)
        try:
            self.save()
        except BaseException:
            self.files[fid] = rec
            self.files = dict(sorted(self.files.items()))
            raise


@dataclass
class Opened:
    items: list[FileScan]
    warnings: list[str]
    updates: dict[int, tuple[int, int]]  # loaded fid -> (size, mtime_ns) to record


def scan_workspace(ws: Workspace, cancel: threading.Event | None = None) -> Opened:
    """Scan every file of the workspace in fid order (blocking: run in a worker thread). Nothing is
    modified; the caller commits the result (index.install, then ws.apply)."""
    items: list[FileScan] = []
    warnings: list[str] = []
    updates: dict[int, tuple[int, int]] = {}
    for fid, rec in ws.files.items():
        path = ws.abs_path(fid)
        try:
            scan = scan_file(str(path), cancel)
        except FileNotFoundError, NotADirectoryError:
            items.append(FileScan(fid, rec.kind, str(path), None))
            warnings.append(
                f"file {fid} is missing: {path}; its ids stay reserved "
                f"(file_unload(file={fid}) removes the entry)"
            )
            continue
        except OSError as exc:
            items.append(FileScan(fid, rec.kind, str(path), None, unreadable=True))
            warnings.append(
                f"file {fid} is unreadable ({type(exc).__name__}: {exc}): {path}; its ids stay reserved "
                f"(file_unload(file={fid}) removes the entry)"
            )
            continue
        items.append(FileScan(fid, rec.kind, str(path), scan))
        if rec.kind != "loaded" or rec.size is None:
            continue
        shrunk = scan.size < rec.size or (scan.size == rec.size and scan.mtime_ns != rec.mtime_ns)
        if shrunk:
            warnings.append(
                f"file {fid} changed since it was added; ids of its flows may now refer to different flows "
                f"({path})"
            )
        if (scan.size, scan.mtime_ns) != (rec.size, rec.mtime_ns):
            updates[fid] = (scan.size, scan.mtime_ns)
    return Opened(items, warnings, updates)


def apply_updates(ws: Workspace, updates: dict[int, tuple[int, int]]) -> None:
    """Record the sizes seen by a scan (saves workspace.json if any changed)."""
    if not updates:
        return
    before = {fid: (ws.files[fid].size, ws.files[fid].mtime_ns) for fid in updates}
    for fid, (size, mtime_ns) in updates.items():
        ws.files[fid].size, ws.files[fid].mtime_ns = size, mtime_ns
    try:
        ws.save()
    except BaseException:
        for fid, (size, mtime_ns) in before.items():
            ws.files[fid].size, ws.files[fid].mtime_ns = size, mtime_ns
        raise


def list_workspaces(limit: int = 50) -> tuple[list[dict[str, Any]], int]:
    """(workspaces, total): existing workspaces (label, modified = when workspace.json last changed,
    i.e. a file was added or removed), newest first, at most `limit`, plus total count."""
    found: list[tuple[float, str]] = []
    try:
        with os.scandir(recordings.workspaces_dir()) as it:
            for entry in it:
                with contextlib.suppress(OSError):
                    found.append((os.stat(Path(entry.path) / "workspace.json").st_mtime, entry.name))
    except OSError:
        return [], 0
    found.sort(reverse=True)
    rows = [
        {"label": label, "modified": time.strftime("%Y-%m-%d %H:%M:%S%z", time.localtime(mtime))}
        for mtime, label in found[:limit]
    ]
    return rows, len(found)
