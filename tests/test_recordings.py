lazy from pathlib import Path

import pytest

from mitmproxy_mcp import recordings
from mitmproxy_mcp.workspace import Workspace


@pytest.mark.parametrize("label", ["checkout-api", "abc_1.2", "抓包测试", "_x", "a" * 48])
def test_valid_labels(label: str) -> None:
    assert recordings.validate_label(label) == label


def test_label_is_nfc_normalized_and_stripped() -> None:
    decomposed = "café"
    assert recordings.validate_label(f"  {decomposed} ") == "café"


@pytest.mark.parametrize(
    "label",
    [
        None,
        "",
        "   ",
        "has space",
        "a/b",
        "../x",
        "a..b",
        ".hidden",
        "-x",
        "a" * 49,
        "x\ny",
        "a\\b",
        "tab\tx",
        "CON",
        "con.1",
        "nul",
        "AUX.txt",
        "COM1",
        "LPT9",
        "test.",
    ],
)
def test_invalid_labels(label: str | None) -> None:
    with pytest.raises(recordings.LabelError):
        recordings.validate_label(label)


def test_log_path_and_dirs(data_dir: Path) -> None:
    assert recordings.log_path(Path("/x/captures/1-a.mitm")) == Path("/x/captures/1-a.log")
    assert recordings.workspaces_dir() == data_dir / "workspaces"
    assert not hasattr(recordings, "create_recording")


def test_data_dir_fallbacks(tmp_path: Path, isolated_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MITMPROXY_MCP_DATA_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert recordings.data_dir() == tmp_path / "xdg" / "mitmproxy-mcp"

    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert recordings.data_dir() == isolated_home / ".local" / "state" / "mitmproxy-mcp"


def test_label_error_does_not_mention_save_flows() -> None:
    with pytest.raises(recordings.LabelError) as e:
        recordings.validate_label(None)
    assert "save_flows" not in str(e.value)


def _capture(label: str = "guard") -> tuple[Workspace, Path]:
    ws = Workspace.open(label)
    _, rec = ws.new_capture()
    recordings.log_path(rec).touch()
    return ws, rec


def test_protected_paths(data_dir: Path, tmp_path: Path, isolated_home: Path) -> None:
    ws, rec = _capture()
    try:
        for path in (
            data_dir,
            rec,
            recordings.log_path(rec),
            rec.parent / "sub" / ".." / rec.name,
            ws.path / "workspace.json",
            ws.path / "notes.txt",  # anything in the data dir
            data_dir / "elsewhere.bin",
            isolated_home / ".mitmproxy",
            isolated_home / ".mitmproxy" / "mitmproxy-ca.pem",
        ):
            assert recordings.is_protected_path(path), path
        for path in (tmp_path / "flows.mitm", tmp_path / "workspace.json"):
            assert not recordings.is_protected_path(path), path
        link = tmp_path / "link"
        try:
            link.symlink_to(ws.path)  # a symlink elsewhere into the data dir
        except OSError:
            pytest.skip("symlinks not permitted")
        assert recordings.is_protected_path(link / "workspace.json")
    finally:
        ws.close()


def test_protected_paths_ignore_case_on_case_insensitive_file_systems(
    data_dir: Path, tmp_path: Path, isolated_home: Path
) -> None:
    probe = tmp_path / "Probe"
    probe.touch()
    if not (tmp_path / "probe").exists():
        pytest.skip("case-sensitive file system")
    ws, rec = _capture("t")
    try:
        variant = data_dir.with_name(data_dir.name.swapcase())  # the data dir under another spelling
        assert recordings.is_protected_path(variant)
        assert recordings.is_protected_path(variant / "workspaces" / "t" / "captures" / rec.name)
        (isolated_home / ".mitmproxy").mkdir(exist_ok=True)
        assert recordings.is_protected_path(isolated_home / ".MITMPROXY")
        assert recordings.is_protected_path(isolated_home / ".MITMPROXY" / "mitmproxy-ca.pem")
    finally:
        ws.close()
