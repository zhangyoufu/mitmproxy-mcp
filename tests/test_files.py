import errno
import hashlib
import os
import stat
import sys
lazy from pathlib import Path

import pytest

from mitmproxy_mcp.files import atomic_write


def test_atomic_write(tmp_path: Path) -> None:
    target = tmp_path / "out.bin"
    r = atomic_write(str(target), [b"data"], overwrite=False, forbidden=lambda p: False)
    assert r == {"path": str(target.resolve()), "bytes": 4, "sha256": hashlib.sha256(b"data").hexdigest()}
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(target).st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["out.bin"]  # no temp left behind
    with pytest.raises(ValueError, match="already exists"):
        atomic_write(str(target), [b"x"], overwrite=False, forbidden=lambda p: False)
    assert target.read_bytes() == b"data"
    atomic_write(str(target), [b"new"], overwrite=True, forbidden=lambda p: False)
    assert target.read_bytes() == b"new"
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(target).st_mode) == 0o600


def test_atomic_write_fallback_without_hardlinks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_link(src: object, dst: object) -> None:
        raise OSError(errno.ENOTSUP, "hard links unsupported")

    monkeypatch.setattr(os, "link", no_link)
    target = tmp_path / "out.bin"
    r = atomic_write(str(target), [b"hello"], overwrite=False, forbidden=lambda p: False)
    assert r["bytes"] == 5 and target.read_bytes() == b"hello"
    assert [p.name for p in tmp_path.iterdir()] == ["out.bin"]

    raced = tmp_path / "raced.bin"

    def racing_no_link(src: object, dst: Path) -> None:
        Path(dst).write_bytes(b"winner")
        raise OSError(errno.ENOTSUP, "hard links unsupported")

    monkeypatch.setattr(os, "link", racing_no_link)
    with pytest.raises(ValueError, match="already exists"):
        atomic_write(str(raced), [b"loser"], overwrite=False, forbidden=lambda p: False)
    assert raced.read_bytes() == b"winner"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.bin", "raced.bin"]


def test_atomic_write_refusals(tmp_path: Path) -> None:
    rec = tmp_path / "flows.mitm"
    rec.write_bytes(b"orig")
    with pytest.raises(ValueError, match="protected"):
        atomic_write(str(rec), [b"x"], overwrite=True, forbidden=lambda p: p.name == "flows.mitm")
    with pytest.raises(ValueError, match="parent directory"):
        atomic_write(str(tmp_path / "no" / "such" / "f"), [b"x"], overwrite=False, forbidden=lambda p: False)
    with pytest.raises(ValueError, match="absolute"):
        atomic_write("rel.bin", [b"x"], overwrite=False, forbidden=lambda p: False)
    with pytest.raises(ValueError, match="directory"):
        atomic_write(str(tmp_path), [b"x"], overwrite=True, forbidden=lambda p: False)
    assert not (tmp_path / "no").exists()
    link = tmp_path / "link"
    try:
        link.symlink_to(rec)
    except OSError:
        pytest.skip("symlinks not permitted")
    with pytest.raises(ValueError, match="protected"):  # protection applies to the resolved path
        atomic_write(str(link), [b"x"], overwrite=True, forbidden=lambda p: p.name == "flows.mitm")
    assert rec.read_bytes() == b"orig"
