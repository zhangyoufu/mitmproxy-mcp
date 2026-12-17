"""Where server data lives (data dir, workspaces), label rules and the paths exports must not touch."""

import ntpath
import os
import re
import unicodedata
from pathlib import Path

LABEL_MAX_LENGTH = 48
_LABEL_RE = re.compile(r"[\w][\w.-]*")


class LabelError(ValueError):
    pass


def mitmproxy_home() -> Path:
    """~/.mitmproxy: mitmproxy's default confdir, used for the CA."""
    return Path("~/.mitmproxy").expanduser()


def data_dir() -> Path:
    """Root directory for server data (overridable with MITMPROXY_MCP_DATA_DIR)."""
    if override := os.environ.get("MITMPROXY_MCP_DATA_DIR"):
        return Path(override).expanduser()
    if xdg := os.environ.get("XDG_STATE_HOME"):
        return Path(xdg).expanduser() / "mitmproxy-mcp"
    if os.name == "nt" and (local_app_data := os.environ.get("LOCALAPPDATA")):
        return Path(local_app_data) / "mitmproxy-mcp"
    return Path("~/.local/state").expanduser() / "mitmproxy-mcp"


def workspaces_dir() -> Path:
    return data_dir() / "workspaces"


def validate_label(label: str | None) -> str:
    """Return the normalized label or raise LabelError with a message for the agent."""
    if label is None or not label.strip():
        raise LabelError("label is required (a short name for the workspace).")
    normalized = unicodedata.normalize("NFC", label.strip())
    if len(normalized) > LABEL_MAX_LENGTH:
        raise LabelError(f"label is too long ({len(normalized)} > {LABEL_MAX_LENGTH} characters).")
    if not _LABEL_RE.fullmatch(normalized) or ".." in normalized:
        raise LabelError(
            "label may only contain letters, digits, '_', '-' and '.', must start with a letter, "
            "digit or '_', and must not contain '..' (no spaces or slashes). "
            f"Got: {label!r}"
        )
    if ntpath.isreserved(normalized):
        raise LabelError(
            f"label {label!r} is a reserved filename (e.g. Windows device name or trailing '.')."
        )
    return normalized


def log_path(recording: Path) -> Path:
    return recording.with_suffix(".log")


def is_protected_path(path: Path) -> bool:
    """True if path (absolute) is below the data dir (workspaces: captures, logs, bookkeeping) or
    ~/.mitmproxy (the CA). Exports must not overwrite a capture or a file whose offsets the index
    holds: flow ids would silently point at other data.

    Guards against accidents, not a sandbox: scripts loaded into the proxy can write anywhere."""
    resolved = path.resolve(strict=False)
    for root in (data_dir(), mitmproxy_home()):
        # Existing directories are compared by identity too: on a case-insensitive file system (macOS
        # default) ~/.MITMPROXY names the same directory without comparing equal.
        if resolved.is_relative_to(root.resolve(strict=False)) or any(
            same_file(p, root) for p in (resolved, *resolved.parents)
        ):
            return True
    return False


def same_file(a: Path, b: Path) -> bool:
    """Both exist and are the same file or directory (same device and inode)."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False
