"""Writing files: private (0600) appends for recordings and atomic writes for agent-chosen outputs."""

import contextlib
import errno
import hashlib
import os
import secrets
from pathlib import Path
from typing import IO, Any, Literal, overload
lazy from collections.abc import Callable, Iterable
lazy from threading import Event

from mitmproxy_mcp.contracts import Cancelled

_O_BINARY = getattr(os, "O_BINARY", 0)
_NO_HARDLINK_ERRNOS = frozenset(
    {
        errno.EPERM,
        errno.ENOTSUP,
        errno.EXDEV,
        getattr(errno, "EOPNOTSUPP", -1),
    }
)


@overload
def open_private_append(path: Path, *, text: Literal[True]) -> IO[str]: ...


@overload
def open_private_append(path: Path, *, text: Literal[False] = False) -> IO[bytes]: ...
def open_private_append(path: Path, *, text: bool = False) -> IO[Any]:
    """Open for appending, creating the file 0600 (recordings are unredacted traffic)."""
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | (0 if text else _O_BINARY)
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, "a", encoding="utf-8") if text else os.fdopen(fd, "ab")


def atomic_write(
    path: str,
    chunks: Iterable[bytes],
    *,
    overwrite: bool,
    forbidden: Callable[[Path], bool],
    cancel: Event | None = None,
) -> dict[str, Any]:
    """Write chunks to a new 0600 file at the absolute `path` via a temp file in the same directory.

    Refuses forbidden paths (checked before and after resolving symlinks), missing parents,
    directories and - unless overwrite - existing files (atomically: link() fails if one appears
    meanwhile). Any error (e.g. disk full) or `cancel` being set removes the temp file; once the
    final rename/link happened the write stands. Returns path, bytes and sha256.
    """
    target = Path(path).expanduser()
    if not target.is_absolute():
        raise ValueError(f"path must be absolute: {path}")
    resolved = target.resolve()
    if forbidden(target) or forbidden(resolved):
        raise ValueError(
            f"refusing to write to a protected path (server data dir, ~/.mitmproxy, a workspace file): "
            f"{resolved}"
        )
    if not resolved.parent.is_dir():
        raise ValueError(f"parent directory does not exist: {resolved.parent}")
    if resolved.is_dir():
        raise ValueError(f"path is a directory: {resolved}")
    if resolved.exists() and not overwrite:
        raise ValueError(f"file already exists: {resolved} (pass overwrite=true to replace it)")
    tmp = resolved.with_name(f".{resolved.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
    size = 0
    digest = hashlib.sha256()
    try:
        with os.fdopen(fd, "wb") as fh:
            for chunk in chunks:
                if cancel is not None and cancel.is_set():
                    raise Cancelled
                fh.write(chunk)
                digest.update(chunk)
                size += len(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        if cancel is not None and cancel.is_set():
            raise Cancelled
        if overwrite:
            os.replace(tmp, resolved)
        else:
            try:
                os.link(tmp, resolved)  # atomic "create only if absent"
            except FileExistsError:
                raise ValueError(f"file already exists: {resolved}") from None
            except OSError as exc:
                if exc.errno not in _NO_HARDLINK_ERRNOS:
                    raise
                if resolved.exists():
                    raise ValueError(f"file already exists: {resolved}") from None
                os.replace(tmp, resolved)
            else:
                os.unlink(tmp)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return {"path": str(resolved), "bytes": size, "sha256": digest.hexdigest()}
